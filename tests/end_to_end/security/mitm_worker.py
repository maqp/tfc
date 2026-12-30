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

import os
import sys
import time
import traceback

from pathlib import Path
from typing import Any, Callable, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.launch_args import LaunchArgumentsLocalTest
from src.common.types_custom import BoolDataDiodeSockets, IntLocalTestProfile
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.gui.local_testing.local_testing import run_local_test_gui
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.e2e_settings import WORKER_SESSION_TIMEOUT_SECONDS, configure_qt_platform, show_e2e_windows
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney, publish, read_record
from tests.end_to_end.common.statics import User


ORIGINALS    = {User.Alice : 'Alice secret for Bob',
                User.Bob   : 'Bob secret for Alice'}
REPLACEMENTS = {User.Alice : 'Changed by Mallory for Alice',
                User.Bob   : 'Changed by Mallory for Bob'}


# The attacker journey checks real GUI widget state on all three installations.
# noinspection PyProtectedMember
class MitmJourney(HybridJourney):
    """Keep both encrypted Mallory sessions active while victims compare keys."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.other        = User.Alice if side == User.Mallory else User.Mallory
        self.current_peer = User.Alice if side == User.Mallory else User.Mallory
        self.show_window  = show_e2e_windows()

    def pause_for_display(self, milliseconds: int, continuation: Callable[[], None]) -> None:
        """Give viewers time to inspect each step without slowing headless runs."""
        if self.show_window:
            QTimer.singleShot(milliseconds, lambda: self.guarded(continuation))
        else:
            continuation()

    def choose_contact_order(self) -> None:
        """Wait for all fresh accounts, then start the two hybrid legs in order."""
        self.wait('all three TFC addresses available',
                  lambda: (self.shared / 'addresses-ready').exists(),
                  self.start_first_pair)

    def start_first_pair(self) -> None:
        """Pair Alice with Mallory first; Bob joins after that leg is ready."""
        if self.side == User.Bob:
            self.wait('first Mallory hybrid leg complete',
                      lambda: self.file(User.Mallory, 'alice.fingerprint').exists(),
                      self.start_pair)
        else:
            self.start_pair()

    def start_pair(self) -> None:
        """Use the app's real hybrid contact-request and public-key flow."""
        super().choose_contact_order()

    def enter_contact_details(self) -> None:
        """Show Mallory's address under the expected contact's nick."""
        self.stage = 'contact profile and address forms'
        tx         = self.window.transmitter._conversation_page
        selection  = tx._profile_selection_dialog

        if selection is None or selection.profile_combo.count() < 2:
            raise AssertionError('Profile selection did not open')

        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        selection.profile_combo.setCurrentIndex(1)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)

        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Add Contact Address did not open')

        QApplication.clipboard().setText(self.peer_address)
        QTest.keyClick(form._address._fields[0], Qt.Key.Key_V,
                       Qt.KeyboardModifier.ControlModifier)
        nickname = 'Bob' if self.side == User.Alice else 'Alice' if self.side == User.Bob else self.current_peer.capitalize()

        QTest.keyClicks(form._nick, nickname)
        if not form.can_submit:
            raise AssertionError(f'Peer address was rejected: {form._address_status.text()}')

        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('hybrid key-exchange screen',
                  lambda: tx.active_key_exchange_dialog is not None,
                  self.exchange_keys)

    def _contact_uid(self, address: str) -> O[str]:
        """Find one Receiver conversation by its true network account."""
        state   = self.window.receiver._conversation_page._conversation_state
        matches = [uid for uid, conversation in state.conversations_by_uid.items()
                   if conversation.kind == 'contact' and conversation.identifier == address]

        if len(matches) > 1:
            raise AssertionError(f'Duplicate Receiver contact for {address}')

        return matches[0] if matches else None

    def receiver_confirmation_ready(self) -> bool:
        """Require the confirmation for the current Mallory leg specifically."""
        uid = self._contact_uid(self.peer_address)
        if uid is None:
            return False

        state    = self.window.receiver._conversation_page._conversation_state
        message = state.confirmation_code_by_uid.get(uid)

        return message is not None and 'Confirmation code (to Transmitter):' in message.content

    def finish_contact(self) -> None:
        """Confirm the current contact's Receiver key delivery."""
        uid = self._contact_uid(self.peer_address)
        if uid is None:
            raise AssertionError('Current contact was absent from Receiver')

        state   = self.window.receiver._conversation_page._conversation_state
        message = state.confirmation_code_by_uid.get(uid)
        dialog  = self.window.transmitter._conversation_page.active_key_exchange_dialog

        if message is None or dialog is None:
            raise AssertionError('Current contact confirmation was unavailable')

        QTest.keyClicks(dialog._receiver_confirmation_code, message.content.rsplit(':', 1)[1].strip())
        if not dialog._closing_after_confirm:
            raise AssertionError(f'Contact was not committed: {dialog._receiver_status.text()}')

        self.wait('fingerprint verification control', self.fingerprints_ready, self.publish_fingerprints)

    def publish_fingerprints(self) -> None:
        """Capture the values shown in the current contact's verification view."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover

        if popover is None or not popover.isVisible():
            raise AssertionError('Fingerprint verification popover did not open')
        if popover._user_fingerprint is None or popover._contact_fingerprint is None:
            raise AssertionError('Displayed fingerprints were missing')

        own_fingerprint  = popover._user_fingerprint.text()
        peer_fingerprint = popover._contact_fingerprint.text()

        contact = tx.contacts_by_address[self.peer_address]
        # Decimal fingerprints have variable width; the UI caps them at 75 digits.
        for fingerprint, value in ((own_fingerprint, contact.user_fingerprint_value),
                                   (peer_fingerprint, contact.contact_fingerprint_value)):
            digits = ''.join(fingerprint.split())
            if value == 0 or digits != str(value)[:75]:
                raise AssertionError('Displayed fingerprint was invalid')

        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        kind = ('fingerprint' if self.side != User.Mallory
                else f'{self.current_peer}.fingerprint')
        publish(self.file(self.side, kind), {
            'address': self.own_address, 'peer': self.peer_address,
            'tx': own_fingerprint, 'rx': peer_fingerprint})

        if self.side == User.Mallory and self.current_peer == User.Alice:
            self.current_peer = User.Bob
            self.other        = User.Bob
            self.start_pair()
        elif self.side == User.Mallory:
            publish(self.file(User.Mallory, 'ready'), {'address': self.own_address})
            self.wait('Mallory receives both original messages',
                      self.both_originals_received, self.forward_replacements)
        else:
            self.wait('both Mallory hybrid legs ready',
                      lambda: self.file(User.Mallory, 'ready').exists(),
                      self.send_original)

    def messages_from(self, address: str) -> list[Any]:
        """Return contact-scoped live messages shown in this Receiver."""
        uid = self._contact_uid(address)
        if uid is None:
            return []
        state = self.window.receiver._conversation_page._conversation_state
        return state.live_messages_by_uid.get(uid, [])

    def send_text(self, address: str, message: str) -> None:
        """Select a visible contact and send ordinary encrypted text via UI."""
        tx = self.window.transmitter._conversation_page
        if not tx.select_contact_address(address):
            raise AssertionError('Contact row could not be selected')
        if not (tx.selected_address == address and tx.message_input.isEnabled() and tx.send_button.isEnabled()):
            raise AssertionError('Contact message composer was unavailable')
        QTest.keyClicks(tx.message_input, message)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError(f'Message was not queued: {message!r}')

    def send_original(self) -> None:
        """Send a private message intended for the other victim, via Mallory."""
        self.send_text(self.peer_address, ORIGINALS[self.side])
        self.wait('victim Receiver shows sent original and altered incoming',
                  self.victim_received_replacement, self.victim_complete)

    def both_originals_received(self) -> bool:
        """Show that Mallory decrypted both victim messages in her Receiver."""
        return all(any(message.content == ORIGINALS[side]
                       and not message.is_from_user and not message.system
                       for message in self.messages_from(self._address_of(side)))
                   for side in (User.Alice, User.Bob))

    def _address_of(self, side: str) -> str:
        """Read an authenticated test handoff for a real Relay account."""
        record = read_record(self.file(side, 'address'))
        if record is None:
            raise AssertionError(f'{side} address record was missing')
        return record['address']

    def forward_replacements(self) -> None:
        """Substitute chosen plaintexts instead of forwarding either original."""
        publish(self.file(User.Mallory, 'observed'), {User.Alice: ORIGINALS[User.Alice], User.Bob: ORIGINALS[User.Bob]})
        for side in (User.Alice, User.Bob):
            self.send_text(self._address_of(side), REPLACEMENTS[side])
        self.wait('both victims received Mallory replacements',
                  lambda: all(self.file(victim, 'delivered').exists()
                              for victim in (User.Alice, User.Bob)),
                  self.mallory_complete)

    def victim_received_replacement(self) -> bool:
        """Require this Receiver's own original and only Mallory's altered reply."""
        messages    = self.messages_from(self.peer_address)
        original    = ORIGINALS[self.side]
        replacement = REPLACEMENTS[self.side]
        other       = User.Bob if self.side == User.Alice else User.Alice

        own_sent         = any(message.content == original         and     message.is_from_user and not message.system for message in messages)
        altered_received = any(message.content == replacement      and not message.is_from_user and not message.system for message in messages)
        leaked_original  = any(message.content == ORIGINALS[other] and not message.is_from_user and not message.system for message in messages)

        if leaked_original:
            raise AssertionError('Victim received the other victim\'s original message')

        return own_sent and altered_received

    def victim_complete(self) -> None:
        """Keep both victims online until Mallory has finished her substitutions."""
        publish(self.file(self.side, 'delivered'), {'address': self.own_address})
        self.wait('both altered messages delivered and Mallory complete',
                  lambda: self.file(User.Alice, 'delivered').exists()
                  and self.file(User.Bob, 'delivered').exists()
                  and self.file(User.Mallory, 'complete').exists(),
                  self.open_final_fingerprints)

    def open_final_fingerprints(self) -> None:
        """Show both victims the mismatched fingerprints at the end of the attack."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Wrong contact selected for final fingerprint check')
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Final fingerprint verification did not open')
        if popover._user_fingerprint is None or popover._contact_fingerprint is None:
            raise AssertionError('Final fingerprints were missing')
        own = read_record(self.file(self.side, 'fingerprint'))
        peer_side = User.Bob if self.side == User.Alice else User.Alice
        peer = read_record(self.file(peer_side, 'fingerprint'))
        if own is None or peer is None:
            raise AssertionError('Victim fingerprint records were missing')
        if (popover._user_fingerprint.text() != own['tx']
                or popover._contact_fingerprint.text() != own['rx']
                or own['tx'] == peer['rx'] or own['rx'] == peer['tx']):
            raise AssertionError('Victim fingerprint modal did not show the MITM mismatch')
        publish(self.file(self.side, 'fingerprints-open'), {'address': self.own_address})
        self.wait('both victim fingerprint modals open',
                  lambda: all(self.file(side, 'fingerprints-open').exists()
                              for side in (User.Alice, User.Bob)),
                  self.show_final_fingerprints)

    def show_final_fingerprints(self) -> None:
        """Leave the fingerprints on screen for five seconds when visible."""
        self.stage = 'showing mismatched fingerprints'
        self.pause_for_display(5_000, self.mark_contact_compromised)

    def mark_contact_compromised(self) -> None:
        """Move the visible trust slider to -1 through its keyboard control."""
        tx = self.window.transmitter._conversation_page
        popover = tx._key_verification_popover
        if popover is None or not popover.isVisible() or popover._trust_selector is None:
            raise AssertionError('Fingerprint trust slider was unavailable')
        slider = popover._trust_selector._slider
        QTest.keyClick(slider, Qt.Key.Key_Home)
        if popover.trust_level != TrustLevel.COMPROMISED or slider.value() != -1:
            raise AssertionError('Fingerprint trust slider did not reach -1')
        self.stage = 'showing compromised trust level'
        self.pause_for_display(2_000, self.save_compromised_contact)

    def save_compromised_contact(self) -> None:
        """Save the compromised level and close the fingerprint modal."""
        tx = self.window.transmitter._conversation_page
        popover = tx._key_verification_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Fingerprint modal closed before trust was saved')
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is not None:
            QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('compromised trust saved and fingerprint modal closed',
                  lambda: tx._key_verification_popover is None
                  and tx.contacts_by_address[self.peer_address].trust_level == TrustLevel.COMPROMISED,
                  self.finish_victim_display)

    def finish_victim_display(self) -> None:
        """Leave the closed modal visible for two seconds before reporting success."""
        self.stage = 'showing closed fingerprint modal'
        self.pause_for_display(2_000, self.publish_victim_completion)

    def publish_victim_completion(self) -> None:
        """Complete only after the final fingerprint presentation has finished."""
        publish(self.file(self.side, 'complete'), {'address'  : self.own_address,
                                                   'peer'     : self.peer_address,
                                                   'outgoing' : ORIGINALS[self.side],
                                                   'incoming' : REPLACEMENTS[self.side]})
        self.close_after_both_complete()

    def mallory_complete(self) -> None:
        """Report both substitutions after the victims acknowledged their copies."""
        for side in (User.Alice, User.Bob):
            address = self._address_of(side)
            if not any(message.content == REPLACEMENTS[side] and message.is_from_user
                       and not message.system for message in self.messages_from(address)):
                raise AssertionError(f'Mallory Receiver lacked its outgoing copy to {side}')

        publish(self.file(User.Mallory, 'complete'), {'address'    : self.own_address,
                                                   'read_alice' : ORIGINALS[User.Alice],
                                                   'read_bob'   : ORIGINALS[User.Bob],
                                                   'sent_alice' : REPLACEMENTS[User.Alice],
                                                   'sent_bob'   : REPLACEMENTS[User.Bob]})
        self.close_after_both_complete()


# Worker boundaries must turn any application failure into an IPC error record.
# noinspection PyBroadException
def main(side    : User,
         shared  : Path,
         working : Path,
         profile : int,
         e2e_test_port_number : int,
         ) -> int:
    """Launch one isolated GUI/backend/Relay stack through the local router."""
    configure_qt_platform()
    journey = MitmJourney(side, shared, time.monotonic() + WORKER_SESSION_TIMEOUT_SECONDS)
    previous_cwd = Path.cwd()
    try:
        with small_argon2_costs(), \
             patch.dict(os.environ, {TFC_WORKING_DIR_ENV: str(working)}), \
             patch('src.gui.local_testing.local_testing.setup_working_dir'), \
             patch('src.gui.local_testing.local_testing.print_terminal_banner'), \
             patch('src.gui.local_testing.local_testing.process_arguments_local_test',
                   return_value=LaunchArgumentsLocalTest(local_test_profile = IntLocalTestProfile(profile),
                                                         data_diode_sockets = BoolDataDiodeSockets(False),
                                                         local_test_user    = f'e2e-{side}',
                                                         e2e_test_port_number = e2e_test_port_number)):
            os.chdir(working)
            run_local_test_gui(on_window_ready=journey.ready)
    except Exception:
        publish(journey.file(side, 'error'), {'stage': journey.stage,
                                               'traceback': traceback.format_exc()})
        return 1
    finally:
        os.chdir(previous_cwd)
    if not journey.done and journey.error is None:
        publish(journey.file(side, 'error'), {
            'stage': journey.stage,
            'traceback': 'Local-testing application exited before all three workers completed.'})
    return 0 if journey.done else 1


if __name__ == '__main__':
    sys.exit(main(User(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])))
