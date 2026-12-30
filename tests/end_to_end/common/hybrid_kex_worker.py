#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

import json
import os
import secrets
import sys
import time
import traceback

from pathlib import Path
from typing import Any, Callable, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from src.common.crypto.hybrid_key_exchange import user_uses_ml_kem_public_key
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.window_uid import WindowUID
from src.common.launch_args import LaunchArgumentsLocalTest
from src.common.statics import B58Alphabet, CryptoVarLength, OnionAddress, PublicKeyEncoding
from src.common.types_custom import BoolDataDiodeSockets, IntLocalTestProfile
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.gui.common.theme.colors import STATUS_ONLINE, TEXT_ERROR
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.relay.main_window.address_panel import AddressRevealPopover, RelayAddressPanel
from src.gui.relay.main_window.onion_service_status import popover_onion_service_status, setup_status_percent
from src.gui.relay.main_window.tabs.contact_requests_tab import INCORRECT_ACCOUNT_MARK
from src.gui.relay.main_window.tabs.public_keys_tab import INCORRECT_KEY_MARK
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import MLKEM1024X448KeyExchangeDialog
from src.gui.transmitter.statics import PUBLIC_KEY_CHUNK_SIZE
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.e2e_settings import (
    ACTION_TIMEOUT_SECONDS,
    KEY_EXCHANGE_WORKER_TIMEOUT_SECONDS,
    STAGE_TIMEOUT_SECONDS,
    configure_qt_platform,
    run_e2e_local_test_gui,
)
from tests.end_to_end.common.network_reconnect import PEER_RETRY_DELAYS, PEER_SETTLE_SECONDS, ReconnectSchedule, TOR_RETRY_DELAYS, TOR_SETTLE_SECONDS
from tests.end_to_end.common.statics import User


def publish(path: Path, value: dict[str, str]) -> None:
    """Publish one complete IPC record without exposing a partial JSON write."""
    temporary = path.with_suffix('.writing')
    temporary.write_text(json.dumps(value), encoding='utf-8')
    temporary.replace(path)


def read_record(path: Path) -> O[dict[str, str]]:
    """Read the other process's latest complete record if it exists."""
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding='utf-8'))


# noinspection PyProtectedMember
def reveal_relay_address(panel: RelayAddressPanel) -> str:
    """Approve the Relay reveal warning, read the visible account, and hide it."""
    QTest.mouseClick(panel._show_address_button, Qt.MouseButton.LeftButton)
    confirmation = panel._reveal_handle.popover
    if not isinstance(confirmation, AddressRevealPopover) or not confirmation.isVisible():
        raise AssertionError('Relay did not show the address reveal warning')
    QTest.mouseClick(confirmation.show_button, Qt.MouseButton.LeftButton)
    address = panel._address.text()
    if not panel._address_visible or address != panel._address_value:
        raise AssertionError('Relay did not reveal the complete address')
    QTest.mouseClick(panel._show_address_button, Qt.MouseButton.LeftButton)
    return address


# This GUI end-to-end driver inspects widget state after user-level Qt actions.
# noinspection PyProtectedMember
class HybridJourney:
    """Advance the application through real GUI pages with nonblocking waits."""

    def __init__(self,
                 side            : User,
                 shared          : Path,
                 deadline        : float,
                 *,
                 manual_feedback : bool  = False,
                 ) -> None:
        self.side = side
        self.other: str = User.Bob if side == User.Alice else User.Alice
        self.shared = shared
        self.deadline = deadline
        self.relay_setup_deadline: O[float] = None
        self.window: Any = None
        self.stage = 'window startup'
        self.peer_address = ''
        self.own_address = ''
        self.initial_key = ''
        self.pending_contact_code = ''
        self.responder = False
        self.manual_feedback = manual_feedback
        self.done = False
        self.error: O[BaseException] = None
        self.tor_schedule = ReconnectSchedule(TOR_RETRY_DELAYS, TOR_SETTLE_SECONDS, 'Tor')
        self.peer_schedules: dict[str, ReconnectSchedule] = {}

    def file(self, side: str, kind: str) -> Path:
        """Return one side's handoff path in the shared temporary directory."""
        return self.shared / f'{side}.{kind}.json'

    def later(self, callback: Callable[[], None]) -> None:
        """Continue after Qt has processed socket, backend, and render events."""
        QTimer.singleShot(100, lambda: self.guarded(callback))

    def guarded(self, callback: Callable[[], None]) -> None:
        """Surface callback failures to the parent and close the real application."""
        if self.error is not None:
            return
        try:
            callback()
        except BaseException as error:
            self.error = error
            publish(self.file(self.side, 'error'), {
                'stage': self.stage, 'traceback': traceback.format_exc()})
            if self.window is not None:
                self.window.close()

    def wait(self,
             stage        : str,
             predicate    : Callable[[], bool],
             continuation : Callable[[], None],
             *,
             deadline     : O[float] = None,
             ) -> None:
        """Poll an app or peer condition within both the stage and journey deadlines."""
        if deadline is None:
            deadline = time.monotonic() + STAGE_TIMEOUT_SECONDS
        if stage != self.stage:
            publish(self.file(self.side, 'stage'), {'stage': stage})
        self.stage = stage
        if predicate():
            continuation()
            return
        if time.monotonic() >= min(deadline, self.deadline):
            raise TimeoutError(f'{self.side}: timed out during {stage}')
        self.monitor_peer_connections()
        self.later(lambda: self.wait(stage, predicate, continuation, deadline=deadline))

    def monitor_peer_connections(self) -> None:
        """Retry each peer until its Relay route has delivered a response."""
        if self.peer_address:
            self._peer_reconnect_schedule(self.peer_address)
        for address, schedule in self.peer_schedules.items():
            attempt = schedule.check(time.monotonic(), connected=self.peer_online(address))
            if attempt is not None:
                self.press_reconnect(f'peer URL token {address[:5]}', attempt)

    def _peer_reconnect_schedule(self, address: str) -> ReconnectSchedule:
        """Return the initial connection schedule for this peer."""
        if address not in self.peer_schedules:
            self.peer_schedules[address] = ReconnectSchedule(
                PEER_RETRY_DELAYS, PEER_SETTLE_SECONDS, f'Peer {address[:5]}')
        return self.peer_schedules[address]

    def peer_online(self, address: str) -> bool:
        """Read the Receiver status set after an authenticated URL-token response."""
        state = self.window.receiver._conversation_page._conversation_state
        return any(state.contact_online_by_uid.get(uid, False)
                   for uid, contact in state.conversations_by_uid.items()
                   if contact.kind == 'contact' and contact.identifier == address)

    def press_reconnect(self, phase: str, attempt: int) -> None:
        """Press Relay Setup's real Reconnect control and report the attempt."""
        relay = self.window.relay
        if relay._onion_status_dialog is None:
            relay._open_onion_status_dialog()
        dialog = relay._onion_status_dialog
        if dialog is None or not dialog._reconnect_button.isEnabled():
            raise AssertionError('Relay Reconnect control was unavailable')
        QTest.mouseClick(dialog._reconnect_button, Qt.MouseButton.LeftButton)
        print(f'{self.side}: requested Relay reconnect {attempt} for {phase}', file=sys.stderr, flush=True)
        publish(self.file(self.side, 'stage'), {
            'stage': self.stage, 'reconnect_phase': phase,
            'reconnect_attempt': str(attempt)})

    def ready(self, window: Any) -> None:
        """Register Transmitter and Receiver through their password widgets."""
        self.window = window
        self.guarded(self.register)

    def register(self) -> None:
        """Use the ordinary first-run password submission controls."""
        self.stage = 'registration'
        password = f'test-only-hybrid-{self.side}-password'
        for endpoint in (self.window.transmitter, self.window.receiver):
            page = endpoint._login_page
            if not page._password_confirm.isVisible():
                raise AssertionError(f'{self.side}: expected fresh registration')
            QTest.keyClicks(page._password, password)
            QTest.keyClicks(page._password_confirm, password)
            QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
        self.later(self.relay_setup)

    def relay_setup(self) -> None:
        """Wait for Relay's Onion Service code and enter it in Transmitter."""
        deadline = self.relay_setup_deadline
        if deadline is None:
            deadline = min(self.deadline, time.monotonic() + STAGE_TIMEOUT_SECONDS)
            self.relay_setup_deadline = deadline
        self.stage = 'Relay setup'
        for name, endpoint in (('transmitter', self.window.transmitter),
                               ('receiver', self.window.receiver)):
            status = endpoint._login_page._status.text()
            if status.startswith('Backend startup failed:'):
                raise AssertionError(f'{self.side} {name}: {status}')
        tx = self.window.transmitter
        dialog = self.window.relay._onion_status_dialog
        if tx._stack.currentWidget() is tx._relay_setup_page and dialog is not None \
                and dialog._confirmation_code.isVisible():
            self.tor_schedule.check(time.monotonic(), connected=True)
            code = dialog._confirmation_code.text()
            if len(code) != 2:
                raise AssertionError('Relay confirmation code was incomplete')
            QTest.keyClicks(tx._relay_setup_page._confirmation_code, code)
            self.relay_setup_deadline = None
            self.later(self.dismiss_help)
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f'{self.side}: Relay setup did not finish')
        attempt = self.tor_schedule.check(time.monotonic())
        if attempt is not None:
            self.press_reconnect('Tor setup', attempt)
        self.later(self.relay_setup)

    def dismiss_help(self) -> None:
        """Close the first-run help popover before starting local-key setup."""
        self.stage = 'first-run help'
        popover = self.window.transmitter._conversation_page._help_popover
        if popover is None:
            self.wait('first-run help', lambda: self.window.transmitter._conversation_page._help_popover is not None,
                      self.dismiss_help)
            return
        buttons = [button for button in popover.findChildren(QPushButton) if button.text() == 'Close']
        if len(buttons) != 1:
            raise AssertionError('First-run help Close button was missing')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        self.later(self.send_local_key)

    def send_local_key(self) -> None:
        """Reveal and send the authentic local key from Transmitter."""
        self.stage = 'Transmitter local key'
        tx = self.window.transmitter
        if tx._stack.currentWidget() is not tx._local_key_page:
            self.wait(self.stage, lambda: tx._stack.currentWidget() is tx._local_key_page, self.send_local_key)
            return
        page = tx._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
        self.initial_key = ''.join(label.text() for label in page._key_display._chunk_labels)
        if len(self.initial_key) != CryptoVarLength.ENCODED_B10_LKPK:
            raise AssertionError('Local key display was incomplete')
        self.later(self.receive_local_key)

    def receive_local_key(self) -> None:
        """Enter the key in Receiver and confirm its two-character code."""
        self.stage = 'Receiver local key'
        receiver = self.window.receiver
        if receiver._stack.currentWidget() is not receiver._local_key_page:
            self.wait(self.stage, lambda: receiver._stack.currentWidget() is receiver._local_key_page,
                      self.receive_local_key)
            return
        page = receiver._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        for index, box in enumerate(page._key_input._boxes):
            QTest.keyClicks(box, self.initial_key[index * 3:(index + 1) * 3])
        if not page._success_panel.isVisible():
            raise AssertionError('Receiver did not accept the local key')
        QTest.keyClicks(self.window.transmitter._local_key_page._confirmation_code,
                        page._confirmation_code.text())
        self.later(self.exchange_addresses)

    def exchange_addresses(self) -> None:
        """Publish the Relay account after its Tor service and conversation screen are ready."""
        self.stage = 'TFC address availability'

        tx      = self.window.transmitter
        panel   = self.window.relay._address_panel
        backend = self.window.relay._backend
        if backend is None:
            raise AssertionError('Address exchange requires the live Relay backend')

        def ready() -> bool:
            """Wait for publication because setup confirmation precedes Tor connectivity."""
            profiles = tuple(backend.profiles)
            return bool(len(profiles) == 1 and profiles[0].online
                        and panel._address_value == profiles[0].address
                        and tx._stack.currentWidget() is tx._conversation_page
                        and setup_status_percent(popover_onion_service_status(backend.tor_status, profiles)) == 100)

        if not ready():
            self.wait(self.stage, ready, self.exchange_addresses)
            return
        self.own_address = reveal_relay_address(panel)
        publish(self.file(self.side, 'address'), {'address': self.own_address})
        self.wait('peer TFC address availability',
                  lambda: read_record(self.file(self.other, 'address')) is not None,
                  self.choose_contact_order)

    def choose_contact_order(self) -> None:
        """Let the request sender start; require Tor contact-request delivery first."""
        peer = read_record(self.file(self.other, 'address'))
        if peer is None:
            raise AssertionError('Peer address disappeared')
        self.peer_address = peer['address']
        own_key = OnionPublicKeyContact.from_onion_address(self.own_address)
        peer_key = OnionPublicKeyContact.from_onion_address(self.peer_address)
        sends_request_key = user_uses_ml_kem_public_key(
            own_key.public_bytes_raw, peer_key.public_bytes_raw)
        self.responder = not sends_request_key
        if sends_request_key:
            self.add_contact()
        else:
            self.wait('contact request delivered to Relay',
                      self.contact_request_received, self.add_contact)

    def contact_request_received(self) -> bool:
        """Observe a peer-owned request card created by the Relay network path."""
        relay = self.window.relay
        card = relay._contact_request_cards_by_address.get((self.own_address, self.peer_address))
        return card is not None and not card.is_existing_contact_notice

    def add_contact(self) -> None:
        """Select the existing profile, enter the peer account, and start hybrid KEX."""
        self.stage = 'add contact screens'
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.add_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._add_menu
        if menu is None:
            raise AssertionError('Add menu did not open')
        QTest.mouseClick(menu.add_contact_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_start_key_exchange:
            self.wait('key-exchange authentication',
                      lambda: tx._action_authentication_popover is not None,
                      self.authenticate_key_exchange)
            return
        self.wait('Select Profile For New Contact',
                  lambda: tx._profile_selection_dialog is not None,
                  self.enter_contact_details)

    def authenticate_key_exchange(self) -> None:
        """Authenticate contact creation through the normal password prompt."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('Select Profile For New Contact',
                  lambda: tx._profile_selection_dialog is not None,
                  self.enter_contact_details)

    def enter_contact_details(self) -> None:
        """Complete the profile and account forms with the peer's TFC identity."""
        self.stage = 'contact profile and address forms'
        tx = self.window.transmitter._conversation_page
        selection = tx._profile_selection_dialog
        if selection is None or selection.profile_combo.count() < 2:
            raise AssertionError('Profile selection did not open')
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        selection.profile_combo.setCurrentIndex(1)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Add Contact Address did not open')
        if self.manual_feedback and self.responder:
            relay = self.window.relay
            identity = (self.own_address, self.peer_address)
            card = relay._contact_request_cards_by_address.get(identity)
            if card is None or card.is_existing_contact_notice or card.address != self.peer_address:
                raise AssertionError('The incoming request did not match this profile and peer')
            relay._activate_scoped_tab(relay.TAB_CONTACT_REQUESTS)
            if not card.isVisible():
                raise AssertionError('The incoming request was hidden on its owner profile')
            QTest.mouseClick(card, Qt.MouseButton.LeftButton)
            if relay._selected_contact_request_address != identity:
                raise AssertionError('Relay did not select the incoming address for comparison')
            self.type_address_with_typo(form, card)
            return
        QApplication.clipboard().setText(self.peer_address)
        QTest.keyClick(form._address._fields[0], Qt.Key.Key_V,
                       Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(form._nick, 'Bob' if self.side == User.Alice else 'Alice')
        if not form.can_submit:
            raise AssertionError(f'Peer address was rejected: {form._address_status.text()}')
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('hybrid key-exchange screen', lambda: tx.active_key_exchange_dialog is not None,
                  self.exchange_keys)

    def type_address_with_typo(self, form: Any, card: Any) -> None:
        """Type the request account, pause on a wrong character, then correct it."""
        self.stage = 'address typo feedback'
        address = card.address
        typo_index = 24 + secrets.randbelow(3)
        alphabet = OnionAddress.CHARSET
        wrong = secrets.choice([char for char in alphabet if char != address[typo_index]])
        fields = form._address._fields
        for start in range(0, typo_index, 7):
            QTest.keyClicks(fields[start // 7], address[start:min(start + 7, typo_index)])
        QTest.keyClicks(fields[typo_index // 7], wrong)
        if form.address != address[:typo_index] + wrong:
            raise AssertionError('Address typo was not present in Transmitter input')
        self.wait('Relay address mismatch feedback',
                  lambda: (self.window.relay._partial_tfc_address_by_profile.get(self.own_address)
                           == address[:typo_index] + wrong
                           and f'{INCORRECT_ACCOUNT_MARK}{address[typo_index]}'
                           in card._chunk_labels[typo_index // 7].text()
                           and f'color:{TEXT_ERROR};' in card._chunk_labels[typo_index // 7].text()),
                  lambda: self.correct_address_typo(form, card, typo_index))

    def correct_address_typo(self, form: Any, card: Any, typo_index: int) -> None:
        """Delete the wrong character and finish the account shown by Relay."""
        field = form._address._fields[typo_index // 7]
        QTest.keyClick(field, Qt.Key.Key_Backspace)
        if form.address != card.address[:typo_index]:
            raise AssertionError('Backspace did not remove the address typo')
        start = typo_index
        while start < len(card.address):
            end = min(((start // 7) + 1) * 7, len(card.address))
            QTest.keyClicks(form._address._fields[start // 7], card.address[start:end])
            start = end
        if form.address != card.address or not form.can_submit:
            raise AssertionError('Corrected address differs from the incoming request')
        self.wait('Relay corrected address feedback',
                  lambda: (self.window.relay._partial_tfc_address_by_profile.get(self.own_address)
                           == card.address
                           and all(INCORRECT_ACCOUNT_MARK not in label.text()
                                   and f'color:{STATUS_ONLINE};' in label.text()
                                   for label in card._chunk_labels)),
                  lambda: self.submit_typed_address(form))

    def submit_typed_address(self, form: Any) -> None:
        """Submit the corrected account after Relay shows the same value."""
        tx = self.window.transmitter._conversation_page
        QTest.keyClicks(form._nick, 'Bob' if self.side == User.Alice else 'Alice')
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('hybrid key-exchange screen', lambda: tx.active_key_exchange_dialog is not None,
                  self.exchange_keys)

    def exchange_keys(self) -> None:
        """Confirm the pending contact, then wait for the peer's key on Relay."""
        self.stage = 'hybrid public-key exchange'
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if not isinstance(dialog, MLKEM1024X448KeyExchangeDialog):
            raise AssertionError('The hybrid key exchange did not open')
        if dialog._stack.currentWidget() is dialog._receiver_page:
            def confirm_and_enter_public_key() -> None:
                """Proceed to the peer's public key after confirming the pending contact."""
                self.confirm_pending_contact(dialog)
                self.exchange_keys()

            self.wait('pending contact code on Receiver', lambda: self.hybrid_confirmation() is not None,
                      confirm_and_enter_public_key)
            return

        pending = self.window.transmitter.backend._pending_mlkem1024x448
        if pending is None or pending.hybrid_key_store is None:
            raise AssertionError('Hybrid exchange has no pending key state')
        if self.responder == pending.hybrid_key_store.use_user_pubkey_and_contact_ct:
            raise AssertionError('The two application instances disagreed about hybrid KEM roles')
        if self.manual_feedback and not self.responder:
            key = self.window.transmitter.backend._format_public_key_exchange_key(
                pending.x448_public_key_user, pending.hybrid_key_store,
                self.own_address, self.peer_address)
            publish(self.file(self.side, 'first_public_key'), {
                'owner': self.own_address, 'recipient': self.peer_address, 'key': key})
        if self.manual_feedback:
            QTest.mouseClick(dialog._public_key_menu_button, Qt.MouseButton.LeftButton)
            QTest.mouseClick(dialog._switch_encoding_button, Qt.MouseButton.LeftButton)
        self.wait('peer public key delivered to Relay',
                  lambda: (self.peer_key_received()
                           and (not self.manual_feedback or not self.responder
                                or read_record(self.file(self.other, 'first_public_key')) is not None)
                           and (not self.manual_feedback
                                or self.window.relay._partial_public_key_encoding_by_address.get(
                                    (self.own_address, self.peer_address)) == PublicKeyEncoding.BASE58.value)),
                  self.input_relay_key)

    def hybrid_confirmation(self) -> O[MessageDisplay]:
        """Read the confirmation Receiver displays for this profile and peer."""
        window: LocalTestMainWindow = self.window
        profile = OnionPublicKeyProfile.from_onion_address(self.own_address)
        peer    = OnionPublicKeyContact.from_onion_address(self.peer_address)
        uid     = WindowUID.for_profile_contact(profile, peer).raw_bytes.hex()

        state   = window.receiver._conversation_page._conversation_state
        message = state.confirmation_code_by_uid.get(uid)
        if message is None or not message.content.startswith('Confirmation code (to Transmitter):'):
            return None
        return message

    def confirm_pending_contact(self, dialog: MLKEM1024X448KeyExchangeDialog) -> None:
        """Enter Receiver's first confirmation before proceeding to public-key entry."""
        message = self.hybrid_confirmation()
        if message is None:
            raise AssertionError('Receiver no longer displayed the pending contact code')
        code = message.content.rsplit(':', 1)[1].strip()
        if dialog._receiver_title.text() != 'Pending Contact Delivery' or dialog._contact_public_key.isEnabled():
            raise AssertionError('Add Contact opened public-key entry before Receiver confirmation')
        self.reject_receiver_code(dialog, '00' if code != '00' else 'ff')
        QTest.keyClicks(dialog._receiver_confirmation_code, code)
        if dialog._stack.currentWidget() is not dialog._public_key_page or not dialog._contact_public_key.isEnabled():
            raise AssertionError(f'Pending contact confirmation failed: {dialog._receiver_status.text()}')
        self.pending_contact_code = code

    def reject_receiver_code(self, dialog: MLKEM1024X448KeyExchangeDialog, code: str) -> None:
        """Keep the current Receiver confirmation open and allow a retry."""
        QTest.keyClicks(dialog._receiver_confirmation_code, code)
        if (dialog._stack.currentWidget() is not dialog._receiver_page
                or dialog._closing_after_confirm
                or self.window.transmitter._conversation_page.active_key_exchange_dialog is not dialog
                or 'Incorrect Receiver confirmation code' not in dialog._receiver_status.text()):
            raise AssertionError(f'{dialog._receiver_title.text()} did not reject the Receiver code')

    def peer_key_received(self) -> bool:
        """Require a real received-key card for this profile and peer account."""
        relay = self.window.relay
        identity = (self.own_address, self.peer_address)
        key = relay._public_key_by_address.get(identity, '')
        return bool(key) and relay._public_key_tab_index(identity) >= 0

    def input_relay_key(self) -> None:
        """Copy the Relay card and paste its displayed key into Transmitter."""
        relay = self.window.relay
        identity = (self.own_address, self.peer_address)
        relay._activate_public_key_tab(self.peer_address, self.own_address)
        tab_index = relay._public_key_tab_index(identity)
        page = relay._public_key_tabs.widget(tab_index)
        if page is None or not page.isVisible():
            raise AssertionError('Received public-key card is not visible in Relay')
        copy_buttons = [button for button in page.findChildren(QPushButton)
                        if button.text() == 'Copy']
        if len(copy_buttons) != 1:
            raise AssertionError('Relay public-key Copy button was missing')
        QTest.mouseClick(copy_buttons[0], Qt.MouseButton.LeftButton)
        key = QApplication.clipboard().text()
        if not key:
            raise AssertionError('Relay did not copy its received public key')
        # A key received by Relay proves the initial peer route worked even if Receiver's status event is absent.
        self._peer_reconnect_schedule(self.peer_address).check(time.monotonic(), connected=True)
        if self.manual_feedback and self.responder:
            record = read_record(self.file(self.other, 'first_public_key'))
            if record is None or record['owner'] != self.peer_address or record['recipient'] != self.own_address:
                raise AssertionError('First public-key handoff was bound to the wrong addresses')
            if record['key'] != key:
                raise AssertionError('Off-band first public key differs from the received Relay card')
            key = record['key']
        encoding = relay._partial_public_key_encoding_by_address.get(
            identity, bytes(PublicKeyEncoding.BASE58))
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('Key-exchange dialog closed early')
        if encoding not in (PublicKeyEncoding.BASE58.value, PublicKeyEncoding.BASE32.value):
            raise AssertionError(f'Unexpected Relay public-key encoding: {encoding!r}')
        if dialog._contact_public_key.encoding != encoding:
            QTest.mouseClick(dialog._public_key_menu_button, Qt.MouseButton.LeftButton)
            QTest.mouseClick(dialog._switch_encoding_button, Qt.MouseButton.LeftButton)
        if self.manual_feedback:
            self.type_public_key_with_typo(dialog, key, page)
        else:
            QApplication.clipboard().setText(key)
            QTest.keyClick(dialog._contact_public_key._fields[0], Qt.Key.Key_V,
                           Qt.KeyboardModifier.ControlModifier)
            self.wait('pasted peer public key validated',
                      lambda: dialog._public_key_ok_button.isEnabled(),
                      lambda: self.submit_public_key(dialog))

    def type_public_key_with_typo(self, dialog: Any, key: str, page: Any) -> None:
        """Type the key chunks and make a valid-alphabet typo in its last character."""
        self.stage = 'public-key typo feedback'
        wrong = secrets.choice([char for char in B58Alphabet.B58_ALPHABET if char != key[-1]])
        for index, field in enumerate(dialog._contact_public_key._fields):
            start = index * PUBLIC_KEY_CHUNK_SIZE
            QTest.keyClicks(field, key[:-1][start:start + PUBLIC_KEY_CHUNK_SIZE])
        QTest.keyClicks(dialog._contact_public_key._fields[-1], wrong)
        if dialog._contact_public_key.public_key_text() != key[:-1] + wrong:
            raise AssertionError('Public-key typo was not present in Transmitter input')
        if dialog._public_key_ok_button.isEnabled():
            raise AssertionError('Transmitter accepted a mistyped public key')
        identity = (self.own_address, self.peer_address)
        self.wait('Relay public-key mismatch feedback',
                  lambda: (self.window.relay._partial_public_key_by_address.get(identity, '').rstrip()
                           == key[:-1] + wrong
                           and f'{INCORRECT_KEY_MARK}{key[-1]}' in page.chunk_labels[-1].text()
                           and f'color:{TEXT_ERROR};' in page.chunk_labels[-1].text()),
                  lambda: self.correct_public_key_typo(dialog, key, page))

    def correct_public_key_typo(self, dialog: Any, key: str, page: Any) -> None:
        """Correct the last key character and require green Relay feedback."""
        field = dialog._contact_public_key._fields[-1]
        QTest.keyClick(field, Qt.Key.Key_Backspace)
        QTest.keyClicks(field, key[-1])
        if dialog._contact_public_key.public_key_text() != key:
            raise AssertionError('Corrected public key differs from the received key')
        identity = (self.own_address, self.peer_address)
        self.wait('Relay corrected public-key feedback',
                  lambda: (self.window.relay._partial_public_key_by_address.get(identity, '').rstrip() == key
                           and INCORRECT_KEY_MARK not in page.chunk_labels[-1].text()
                           and f'color:{STATUS_ONLINE};' in page.chunk_labels[-1].text()
                           and dialog._public_key_ok_button.isEnabled()),
                  lambda: self.submit_public_key(dialog))

    def submit_public_key(self, dialog: MLKEM1024X448KeyExchangeDialog) -> None:
        """Commit the validated key and wait for Receiver's confirmation."""
        if not dialog._public_key_ok_button.isEnabled():
            raise AssertionError(f'Peer key did not validate: {dialog._status.text()}')
        pending_code = self.pending_contact_code
        self.pending_contact_code = ''

        previous_confirmation = self.hybrid_confirmation()
        delivery_code         = None
        if pending_code:
            # Keep the two single-byte values distinct so the stale-code check is deterministic.
            delivery_code = ConfirmationCode.from_hex('00' if pending_code != '00' else '01')
            with patch.object(ConfirmationCode, 'generate', return_value=delivery_code):
                QTest.mouseClick(dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
        else:
            QTest.mouseClick(dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
        if dialog._stack.currentWidget() is not dialog._receiver_page:
            raise AssertionError(f'Contact key delivery failed: {dialog._status.text()}')

        confirmation_deadline = time.monotonic() + ACTION_TIMEOUT_SECONDS

        def new_confirmation() -> bool:
            """Wait for a new visible code for the same contact."""
            message = self.hybrid_confirmation()
            if message is not None:
                expected_code = delivery_code is None or message.content.endswith(f': {delivery_code.hr_code}')
                if expected_code and message != previous_confirmation and self.receiver_confirmation_ready():
                    return True
            if time.monotonic() >= confirmation_deadline:
                raise TimeoutError(f'{self.side}: Receiver did not display a fresh Contact Key Delivery confirmation '
                                   f'within {ACTION_TIMEOUT_SECONDS}s of accepting the peer key')
            return False

        def confirm_key_delivery() -> None:
            """Reject the Pending Contact Delivery code before confirming installed keys."""
            if dialog._receiver_title.text() != 'Contact Key Delivery':
                raise AssertionError('Accepting the public key did not open Contact Key Delivery')
            if pending_code:
                self.reject_receiver_code(dialog, pending_code)
                dialog._receiver_confirmation_code.clear()
                publish(self.file(self.side, 'pending_contact_confirmed'), {'address': self.own_address,
                                                                           'peer': self.peer_address})
            self.finish_contact()

        self.wait('Receiver contact confirmation', new_confirmation, confirm_key_delivery)

    def receiver_confirmation_ready(self) -> bool:
        """Detect the confirmation emitted only after Receiver installed contact keys."""
        state = self.window.receiver._conversation_page._conversation_state
        return any('Confirmation code (to Transmitter):' in message.content
                   for message in state.confirmation_code_by_uid.values())

    def finish_contact(self) -> None:
        """Confirm Receiver delivery before opening fingerprint verification."""
        self.stage = 'contact commitment and fingerprints'
        state = self.window.receiver._conversation_page._conversation_state
        contents = [message.content for message in state.confirmation_code_by_uid.values()
                    if 'Confirmation code (to Transmitter):' in message.content]
        if len(contents) != 1:
            raise AssertionError(f'Expected one Receiver confirmation, found {len(contents)}')
        code = contents[0].rsplit(':', 1)[1].strip()
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('Key-exchange dialog closed before confirmation')
        wrong_code = '00' if code.lower() != '00' else 'ff'
        QTest.keyClicks(dialog._receiver_confirmation_code, wrong_code)
        if (dialog._closing_after_confirm
                or 'Incorrect Receiver confirmation code' not in dialog._receiver_status.text()
                or self.window.transmitter._conversation_page.active_key_exchange_dialog is not dialog):
            raise AssertionError('Wrong Receiver confirmation did not leave the exchange recoverable')
        contact = self.window.transmitter._conversation_page.contacts_by_address.get(self.peer_address)
        if contact is not None and contact.fingerprints_visible:
            raise AssertionError('Wrong Receiver confirmation created a trusted contact')
        QTest.keyClicks(dialog._receiver_confirmation_code, code)
        if not dialog._closing_after_confirm:
            raise AssertionError(f'Contact was not committed: {dialog._receiver_status.text()}')
        self.wait('fingerprint verification control', self.fingerprints_ready,
                  self.publish_fingerprints)

    def fingerprints_ready(self) -> bool:
        """Wait for the committed contact's verification button to appear."""
        tx = self.window.transmitter._conversation_page
        return (tx.selected_address == self.peer_address
                and tx.active_key_exchange_dialog is None
                and tx.verification_button.isVisible()
                and tx.verification_button.isEnabled())

    def publish_fingerprints(self) -> None:
        """Read the same two fingerprint labels the user would compare aloud."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Fingerprint verification popover did not open')
        if popover._user_fingerprint is None or popover._contact_fingerprint is None:
            raise AssertionError('Fingerprint values were missing from verification view')
        tx_fp = popover._user_fingerprint.text()
        rx_fp = popover._contact_fingerprint.text()
        contact = tx.contacts_by_address[self.peer_address]
        # Decimal fingerprints have variable width; the UI caps them at 75 digits.
        for fingerprint, value in ((tx_fp, contact.user_fingerprint_value),
                                   (rx_fp, contact.contact_fingerprint_value)):
            digits = ''.join(fingerprint.split())
            if value == 0 or digits != str(value)[:75]:
                raise AssertionError(f'Displayed fingerprint was empty or invalid: '
                                     f'{fingerprint!r} ({len(digits)} digits)')
        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        publish(self.file(self.side, 'fingerprint'), {'address': self.own_address,
                                                      'peer': self.peer_address,
                                                      'tx': tx_fp, 'rx': rx_fp})
        self.wait('peer fingerprint available out of band',
                  lambda: read_record(self.file(self.other, 'fingerprint')) is not None,
                  self.compare_fingerprints)

    def compare_fingerprints(self) -> None:
        """Compare the directional fingerprints through the out-of-band files."""
        ours = read_record(self.file(self.side, 'fingerprint'))
        theirs = read_record(self.file(self.other, 'fingerprint'))
        if ours is None or theirs is None:
            raise AssertionError('Both fingerprint records are required')
        if (ours['peer'] != theirs['address'] or theirs['peer'] != ours['address']
                or ours['tx'] != theirs['rx'] or ours['rx'] != theirs['tx']):
            raise AssertionError('Alice and Bob have different hybrid key fingerprints')
        self.wait('message composer ready after key exchange',
                  self.message_composer_ready, self.send_greeting)

    def message_composer_ready(self) -> bool:
        """Require the real selected contact and enabled Transmitter send controls."""
        tx = self.window.transmitter._conversation_page
        return (tx.selected_address == self.peer_address
                and tx.message_input.isEnabled() and tx.send_button.isEnabled())

    def send_greeting(self) -> None:
        """Send one ordinary encrypted chat message through Transmitter."""
        self.stage = 'send greeting'
        tx = self.window.transmitter._conversation_page
        greeting = 'Hi Bob' if self.side == User.Alice else 'Hi Alice'
        QTest.keyClicks(tx.message_input, greeting)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_message_send(f'test-only-hybrid-{self.side}-password')
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError(f'Transmitter did not queue {greeting!r}')
        self.wait('both outgoing and incoming greetings in Receiver',
                  self.receiver_has_both_greetings, self.publish_completion)

    def authenticate_message_send(self, password: str) -> None:
        """Approve the visible message prompt when the send policy requires it."""
        window: LocalTestMainWindow = self.window
        tx      = window.transmitter._conversation_page
        backend = tx.backend
        if backend is None:
            raise AssertionError('Sending a message requires an unlocked Transmitter')
        if backend.settings.auth_send_message:
            auth = tx._action_authentication_popover
            if auth is None or not auth.isVisible():
                raise AssertionError('Sending a message did not request the master password')
            QTest.keyClicks(auth.password_input, password)
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

    def receiver_has_both_greetings(self) -> bool:
        """Require this Receiver to display its sent copy and peer's Tor-delivered copy."""
        state = self.window.receiver._conversation_page._conversation_state
        contact_uids = [uid for uid, conversation in state.conversations_by_uid.items()
                        if conversation.kind == 'contact'
                        and conversation.identifier == self.peer_address]
        if len(contact_uids) != 1:
            return False
        messages = state.live_messages_by_uid.get(contact_uids[0], [])
        outgoing = 'Hi Bob' if self.side == User.Alice else 'Hi Alice'
        incoming = 'Hi Alice' if self.side == User.Alice else 'Hi Bob'
        saw_outgoing = any(message.content == outgoing and message.is_from_user and not message.system
                           for message in messages)
        saw_incoming = any(message.content == incoming and not message.is_from_user and not message.system
                           for message in messages)
        return saw_outgoing and saw_incoming

    def publish_completion(self) -> None:
        """Keep this endpoint online until both Receivers passed the message check."""
        publish(self.file(self.side, 'complete'), {
            'address': self.own_address,
            'outgoing': 'Hi Bob' if self.side == User.Alice else 'Hi Alice',
            'incoming': 'Hi Alice' if self.side == User.Alice else 'Hi Bob'})
        self.wait('both testing complete files',
                  lambda: all(self.file(side, 'complete').exists()
                              for side in (User.Alice, User.Bob)),
                  self.close_after_both_complete)

    def close_after_both_complete(self) -> None:
        """Exit only after the peer has also received both chat messages."""
        self.done = True
        self.window.close()


# This journey checks the GUI widgets against Relay's backend state.
# noinspection PyProtectedMember
class TorConnectionJourney(HybridJourney):
    """Finish after real Tor setup and the local-key exchange, before adding a contact."""

    def exchange_addresses(self) -> None:
        """Require the published profile and completed Relay status on the normal conversation screen."""
        window: LocalTestMainWindow = self.window
        backend = window.relay._backend
        if backend is None:
            raise AssertionError('Tor connection check requires the live Relay backend')

        def connected() -> bool:
            """Wait for Relay to publish the account and for the GUI to show completion."""
            profiles = tuple(backend.profiles)
            return bool(len(profiles) == 1 and profiles[0].online
                        and window.relay._address_panel._address_value == profiles[0].address
                        and window.transmitter._stack.currentWidget() is window.transmitter._conversation_page
                        and setup_status_percent(popover_onion_service_status(backend.tor_status, profiles)) == 100)

        def finish() -> None:
            """Report the real published account and close all local programs cleanly."""
            profiles = tuple(backend.profiles)
            status   = popover_onion_service_status(backend.tor_status, profiles)
            publish(self.file(self.side, 'tor_connected'), {
                'address': profiles[0].address,
                'online': str(profiles[0].online),
                'progress': str(setup_status_percent(status))})
            self.done = True
            window.close()

        self.wait('real Tor profile publication and completed Relay setup', connected, finish)


# Worker boundaries must turn any application failure into an IPC error record.
# noinspection PyBroadException
def main(side            : User,
         shared          : Path,
         working         : Path,
         profile         : int,
         *,
         connection_only : bool = False,
         ) -> int:
    """Launch a full local-testing installation in an isolated worker process."""
    configure_qt_platform()
    journey_type = TorConnectionJourney if connection_only else HybridJourney
    deadline     = time.monotonic() + KEY_EXCHANGE_WORKER_TIMEOUT_SECONDS
    journey      = journey_type(side, shared, deadline, manual_feedback=True)
    previous_cwd = Path.cwd()
    try:
        with small_argon2_costs(), \
             patch.dict(os.environ, {TFC_WORKING_DIR_ENV: str(working)}), \
             patch('src.gui.local_testing.local_testing.setup_working_dir'), \
             patch('src.gui.local_testing.local_testing.print_terminal_banner'), \
             patch('src.gui.local_testing.local_testing.process_arguments_local_test',
                   return_value=LaunchArgumentsLocalTest(
                       local_test_profile=IntLocalTestProfile(profile),
                       data_diode_sockets=BoolDataDiodeSockets(False),
                       local_test_user=f'e2e-{side}')):
            os.chdir(working)
            run_e2e_local_test_gui(on_window_ready=journey.ready)
    except Exception:
        publish(journey.file(side, 'error'), {'stage': journey.stage,
                                               'traceback': traceback.format_exc()})
        return 1
    finally:
        os.chdir(previous_cwd)
    if not journey.done and journey.error is None:
        publish(journey.file(side, 'error'), {
            'stage': journey.stage,
            'traceback': 'Local-testing application exited before both Receivers completed.'})
    return 0 if journey.done else 1


if __name__ == '__main__':
    sys.exit(main(User(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]),
                  connection_only='--connection-only' in sys.argv[5:]))
