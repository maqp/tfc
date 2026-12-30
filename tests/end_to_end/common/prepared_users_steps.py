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

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from contextlib import ExitStack
from pathlib import Path
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from PySide6.QtCore import QRect, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QLabel, QLineEdit, QPushButton, QWidget

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.crypto.hybrid_key_exchange import user_uses_ml_kem_public_key
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.psk_printable import decode_printable_psk, printable_psk_encoded_length, printable_psk_groups
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.window_uid import WindowUID
from src.common.statics import CompoundFieldLength, FieldLength, KexType, KeyLength
from src.database.db_emoji_favorites import EmojiFavorites
from src.database.db_logs import MessageLog
from src.gui.common.widgets.resend_countdown import RESEND_INTERVAL_MS
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange import psk_import_backend
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverProfileListDelegate
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from src.gui.relay.main_window.address_panel import AddressRevealPopover
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_popovers import KeyVerificationPopover
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import MLKEM1024X448KeyExchangeDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.statics import PSK_IMPORT_CLEANUP_WARNING_TEXT
from src.gui.transmitter.group_management.group_member_selection import GroupMemberCard
from src.gui.transmitter.group_management.join_group_dialog import JoinGroupDialog
from tests.end_to_end.common.e2e_settings import (
    PDF_IMPORT_TIMEOUT_SECONDS,
    PSK_IMPORT_REQUEST_RETRY_INTERVALS,
    RESUME_LOGIN_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.statics import User
from tests.end_to_end.profile_migration.profile_migration_steps import ProfileMigrationJourney
from tests.end_to_end.common.confirmation_delivery import drop_first_local_key, drop_first_receiver_command
from tests.end_to_end.common.gui_input import check_action_password, reject_overlong_confirmation
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record, reveal_relay_address
from tests.end_to_end.common.psk_worker import PSKJourney
from tests.end_to_end.key_exchanges.public_key_comparison_steps import PublicKeyComparisonSteps
from tests.end_to_end.key_exchanges.psk_exchange_steps import check_psk_delivery_type
from tests.end_to_end.help.help_steps import browse_help, declassification_help, local_key_help, migration_help, psk_help
from tests.end_to_end.settings.application_settings_steps import exercise_application_settings
from tests.end_to_end.settings.display_name_steps import check_forwarding_name, select_named_recipient
from tests.end_to_end.settings.settings_cancel_steps import exercise_settings_cancel
from tests.end_to_end.settings.database_padding_steps import exercise_database_padding
from tests.end_to_end.settings.serial_correction_steps import exercise_serial_correction
from tests.end_to_end.security.system_alert_steps import (
    check_danger_priority,
    check_locked_alerts,
    check_warning_alert,
    read_error_alert,
)
from tests.end_to_end.group_setup.relay_group_view_steps import (
    copy_group_id,
    group_log_cards,
    inspect_group_views,
    inspect_large_group,
    publish_large_claim,
    show_group_log,
    switch_group_and_profile,
)
from tests.end_to_end.settings.on_screen_keyboard_steps import (
    authenticate_with_keyboard,
    check_keyboard_after_restart,
    compose_with_keyboard,
    exercise_keyboard_options,
)
from tests.end_to_end.profile_migration.notice_steps import (
    cancel_notice_request,
    check_no_canceled_notice,
    check_notice,
    check_notice_expired,
    check_pending_notice_scope,
    resend_notice_request,
)


# noinspection PyProtectedMember
class PreparedUsersJourney(ProfileMigrationJourney):
    """Build the four saved installations and unlock their isolated copies."""

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 working     : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Retain the installation path and any active PSK workflow."""
        super().__init__(side, shared, deadline, router_port)
        self.installation = working
        self.psk_exchange: O[PreparedPSKJourney] = None

        self.confirmation_patches    : ExitStack              = ExitStack()
        self.confirmation_deliveries : dict[str, list[bytes]] = {}

    def ready(self, window: LocalTestMainWindow) -> None:
        """Unlock the saved setup with its original registration passwords."""
        if os.environ.get('TFC_E2E_LOAD_USERS') != '1':
            super().ready(window)
            return
        self.window = window
        self.guarded(self.unlock_saved_users)

    def unlock_saved_users(self) -> None:
        """Use the ordinary login screens before restoring worker expectations."""
        for endpoint in ('transmitter', 'receiver'):
            self.stage = f'unlocking saved {endpoint}'
            publish(self.file(self.side, 'stage'), {'stage': self.stage})
            if self.login_page(endpoint)._password_confirm.isVisible():
                raise AssertionError('Saved E2E users reopened as fresh installations')
            self.submit_login(endpoint, self.password_old)
        self.stage = 'waiting for saved endpoint conversations'
        publish(self.file(self.side, 'stage'), {'stage': self.stage})
        self.resume_navigation_deadline = time.monotonic() + RESUME_LOGIN_TIMEOUT_SECONDS
        self.later(self.resume_navigation)

    def resume_state(self) -> None:
        """Restore the original profile and local key without repeating any exchange."""
        if os.environ.get('TFC_E2E_LOAD_USERS') != '1':
            super().resume_state()
            return
        self.stage = 'checking saved profiles and contacts'
        publish(self.file(self.side, 'stage'), {'stage': self.stage})
        tx = self.window.transmitter._conversation_page

        self.own_address  = self.required_record(self.side, 'address')['address']
        self.peer_address = self.required_record(self.other, 'address')['address']

        profiles = tx.backend.list_profiles()
        if len(profiles) != 1 or profiles[0].onion_address != self.own_address:
            raise AssertionError('Saved E2E profile identity changed')
        self.main_profile_id      = profiles[0].profile_pub_key
        self.private_profile_id   = ''
        self.initial_own_address  = self.own_address
        self.initial_peer_address = self.peer_address

        local_key = self.required_record(self.side, 'local_key_digest')

        self.initial_key        = local_key['key']
        self.initial_key_digest = local_key['sha256']

        expected = {self.required_record(side, 'address')['address']
                    for side in (User.Alice, User.Bob, User.Chuck, User.David) if side != self.side}
        receiver = self.window.receiver._conversation_page._conversation_state
        if (set(tx.contacts_by_address) != expected
                or {entry.identifier for entry in receiver.conversations_by_uid.values() if entry.kind == 'contact'} != expected):
            raise AssertionError('Saved E2E users lost an established contact')
        publish(self.file(self.side, 'ready'), {'address': self.own_address})
        self.poll_commands()

    def run_command(self, command: dict[str, str]) -> None:
        """Run a PSK exchange when building the setup, otherwise retain feature actions."""
        actions = {'exercise_help': self.exercise_help,
                   'exercise_application_settings': self.exercise_application_settings,
                   'exercise_settings_cancel': self.exercise_settings_cancel,
                   'exercise_database_padding': self.exercise_database_padding,
                   'exercise_serial_correction': self.exercise_serial_correction,
                   'check_psk_delivery_type': self.check_psk_delivery_type,
                   'inspect_display_name': self.inspect_display_name,
                   'exercise_system_alerts': self.exercise_system_alerts,
                   'exercise_migration_notice': self.exercise_migration_notice,
                   'exercise_on_screen_keyboard': self.exercise_on_screen_keyboard,
                   'inspect_relay_group_views': self.inspect_relay_group_views,
                   'miss_first_confirmation_delivery': self.miss_first_confirmation_delivery,
                   'check_confirmation_retries_stopped': self.check_confirmation_retries_stopped,
                   'resume_pending_psk': self.resume_pending_psk,
                   'replace_pending_psk': self.replace_pending_psk,
                   'check_fresh_wipe_state': self.check_fresh_wipe_state,
                   'copy_own_address': self.copy_own_address,
                   'reject_unauthenticated_key_exchange': self.reject_unauthenticated_key_exchange,
                   'check_contact_profiles': self.check_contact_profiles,
                   'inspect_contact_fingerprints': self.inspect_contact_fingerprints,
                   'compare_contact_fingerprints': self.compare_contact_fingerprints,
                   'create_group_with_members': self.create_group_with_members,
                   'join_invited_group': self.join_invited_group,
                   'inspect_group_members': self.inspect_group_members,
                   'check_group_settings': self.check_group_settings,
                   'scroll_to_latest_message': self.scroll_to_latest_message,
                   'check_whisper_log_unchanged': self.check_whisper_log_unchanged}
        if command['action'] in actions:
            self.last_command     = command['id']
            self.pending_id       = command['id']
            self.expected_profile = command.get('profile', '')
            self.expected_method  = command.get('method', '')
            self.expected_value   = command.get('value', '')
            self.expected_target  = command.get('which', '')
            self.expected_text    = command.get('text', '')
            self.expected_keep    = command.get('keep', '')

            if command['action'] == 'inspect_relay_group_views':
                self.expected_count           = int(command.get('count', 0))
                self.expected_members         = cast(list[str], command.get('members', []))
                self.expected_member_profiles = {}

            enabled = command.get('enabled', False)
            if not isinstance(enabled, bool):
                raise AssertionError('Group settings require an explicit boolean value')
            self.expected_enabled = enabled
            actions[command['action']]()
            return
        if command['action'] != 'add_peer_psk':
            super().run_command(command)
            return
        peer   = command['which']
        method = command['method']
        if peer not in (User.Alice, User.Bob, User.Chuck, User.David) or peer == self.side or method not in ('file', 'paper'):
            raise AssertionError('Invalid saved-user PSK exchange')
        self.last_command   = command['id']
        self.pending_id     = command['id']
        self.other          = peer
        self.peer_address   = self.required_record(peer, 'address')['address']
        self.expected_value = command.get('value', '')

        exchange = PreparedPSKJourney(self, method)
        self.psk_exchange = exchange
        exchange.add_contact()

    def miss_first_confirmation_delivery(self) -> None:
        """Drop the next matching Receiver delivery from this user's Transmitter."""
        delivery = self.expected_method
        if delivery in self.confirmation_deliveries:
            raise AssertionError(f'Already watching {delivery} delivery')
        if delivery == 'local-key':
            self.confirmation_deliveries[delivery] = drop_first_local_key(self.confirmation_patches)
        else:
            self.confirmation_deliveries[delivery] = drop_first_receiver_command(self.confirmation_patches, delivery)
        self.finish_command()

    def check_confirmation_retries_stopped(self) -> None:
        """Require a retry of the original delivery and a quiet countdown interval after leaving."""
        deliveries = self.confirmation_deliveries
        if not deliveries:
            raise AssertionError('No confirmation deliveries were watched')
        for delivery, fingerprints in deliveries.items():
            if len(fingerprints) < 2 or len(set(fingerprints)) != 1:
                raise AssertionError(f'{delivery} did not retry the original missed delivery')

        counts   = {name: len(attempts) for name, attempts in deliveries.items()}
        deadline = time.monotonic() + RESEND_INTERVAL_MS / 1000 + 0.5

        def quiet_interval_elapsed() -> bool:
            """Fail if the retired attempt queues anything during its next retry interval."""
            for name, attempts in deliveries.items():
                if len(attempts) != counts[name]:
                    raise AssertionError(f'{name} retried after leaving confirmation')
            return time.monotonic() >= deadline

        def stop_watching() -> None:
            """Restore normal queueing for the following user actions."""
            self.confirmation_patches.close()
            deliveries.clear()
            self.finish_command()

        self.wait('old Receiver confirmations stay quiet', quiet_interval_elapsed, stop_watching)

    def exercise_serial_correction(self) -> None:
        """Exercise correction drafts, saved Gateway choices, and actual serial traffic."""
        exercise_serial_correction(self)

    def exercise_database_padding(self) -> None:
        """Exercise capacity validation and preservation through the real settings workflow."""
        exercise_database_padding(self)

    def exercise_settings_cancel(self) -> None:
        """Inspect and answer the real unsaved-settings confirmation."""
        exercise_settings_cancel(self.window, self.expected_method)
        self.finish_command()

    def exercise_application_settings(self) -> None:
        """Inspect and exercise the new and renamed application settings."""
        exercise_application_settings(self)

    def exercise_help(self) -> None:
        """Browse Help through the requested workflow's visible controls."""
        actions = {'browse': browse_help,
                   'installed-wiki': browse_help,
                   'migration': migration_help,
                   'psk': psk_help,
                   'local-key': local_key_help,
                   'declassification': declassification_help}
        if self.expected_method == 'start-declassification':
            QTest.keyClicks(self.window.transmitter._conversation_page.message_input, self.expected_text)
            self.open_declassification()
            return
        actions[self.expected_method](self)

    def select_pending_psk_contact(self) -> None:
        """Select the requested Main contact without requiring its unfinished composer to be enabled."""
        self.other        = self.expected_target
        self.own_address  = self.required_record(self.side, 'address')['address']
        self.peer_address = self.required_record(self.other, 'address')['address']
        self.click_profile(self.main_profile_id)
        view = self.window.transmitter._conversation_page.contacts_widget
        item = next(view.item(index) for index in range(view.count())
                    if view.item(index).data(Qt.ItemDataRole.UserRole) == self.peer_address)
        view.scrollToItem(item)
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(item).center())

    def check_psk_delivery_type(self) -> None:
        """Require the expected PSK medium in both live endpoints and their encrypted databases."""
        self.select_pending_psk_contact()
        expected = {'file': KexType.PSK_THUMB_DRIVE,
                    'paper': KexType.PSK_PRINTOUT,
                    'hybrid': KexType.HYBRID}[self.expected_method]
        rx = self.window.receiver._conversation_page

        def checked() -> None:
            """Assert stored delivery type and pending composer restrictions after Receiver refreshes."""
            check_psk_delivery_type(self.window, self.peer_address, self.expected_method,
                                    pending=self.expected_enabled)
            self.finish_command()

        self.wait('Receiver to show the requested PSK delivery type',
                  lambda: any(row.identifier == self.peer_address and row.kex_type == expected
                              for row in rx._conversation_state.conversations_by_uid.values()), checked)

    def inspect_display_name(self) -> None:
        """Check full saved names behind shortened navigation, title, and forwarding labels."""
        if self.expected_method == 'forwarding':
            check_forwarding_name(self)
            self.finish_command()
        else:
            select_named_recipient(self)

    def exercise_system_alerts(self) -> None:
        """Exercise Receiver warnings through actual dispatcher events and visible controls."""
        if self.expected_method == 'warning':
            check_warning_alert(self)
        elif self.expected_method == 'danger':
            check_danger_priority(self)
        elif self.expected_method == 'locked':
            check_locked_alerts(self)
        elif self.expected_method == 'read-error':
            read_error_alert(self)
        else:
            raise AssertionError('Unknown Receiver system-alert scenario')

    def exercise_migration_notice(self) -> None:
        """Exercise automatic notices without bypassing migration approval or normal message delivery."""
        if self.expected_method in ('check', 'saved'):
            check_notice(self, saved_only=self.expected_method == 'saved')
            return
        if self.expected_method == 'absent':
            check_no_canceled_notice(self)
            return
        if self.expected_method == 'expired':
            check_notice_expired(self)
            return
        if self.expected_method == 'cancel':
            cancel_notice_request(self)
        elif self.expected_method == 'resend':
            resend_notice_request(self)
        elif self.expected_method == 'scope':
            check_pending_notice_scope(self)
        else:
            raise AssertionError('Unknown automatic migration notice scenario')
        self.finish_command()

    def exercise_on_screen_keyboard(self) -> None:
        """Exercise the floating keyboard against real message and authentication workflows."""
        if self.expected_method == 'message':
            compose_with_keyboard(self)
        elif self.expected_method == 'password':
            authenticate_with_keyboard(self)
        elif self.expected_method == 'options':
            exercise_keyboard_options(self)
        elif self.expected_method == 'restart':
            check_keyboard_after_restart(self)
        else:
            raise AssertionError('Unknown on-screen keyboard scenario')
        self.finish_command()

    def inspect_relay_group_views(self) -> None:
        """Exercise the selected Relay group's list/map controls without changing endpoint membership."""
        if self.expected_method == 'publish-large':
            publish_large_claim(self)
        elif self.expected_method == 'large':
            inspect_large_group(self)
        elif self.expected_method == 'switch':
            switch_group_and_profile(self)
        else:
            inspect_group_views(self)
        self.finish_command()

    def resume_pending_psk(self) -> None:
        """Continue importing the same peer media after closing or restarting the pending exchange."""
        self.select_pending_psk_contact()
        check_psk_delivery_type(self.window, self.peer_address, self.expected_method, pending=True)
        exchange = PreparedPSKJourney(self, self.expected_method)
        self.psk_exchange = exchange
        exchange.first_receiver_message = self.contact_confirmation_message()
        exchange.start_peer_import()

    def replace_pending_psk(self) -> None:
        """Replace a pending PSK through the authenticated New Key Exchange menu."""
        self.select_pending_psk_contact()
        self.open_replacement_method()
        tx     = self.window.transmitter._conversation_page
        method = tx._key_exchange_method_popover
        if method is None:
            raise AssertionError('New Key Exchange did not offer an exchange method')
        if self.expected_method == 'hybrid':
            self.extra_peer     = self.other
            self.expected_value = 'psk-to-hybrid'

            self.prior_receiver_message = super().hybrid_confirmation()

            own  = OnionPublicKeyContact.from_onion_address(self.own_address)
            peer = OnionPublicKeyContact.from_onion_address(self.peer_address)

            self.responder = not user_uses_ml_kem_public_key(own.public_bytes_raw, peer.public_bytes_raw)
            QTest.mouseClick(method.public_key_button, Qt.MouseButton.LeftButton)
            self.wait('hybrid exchange replacing the pending PSK',
                      lambda: isinstance(tx.active_key_exchange_dialog, MLKEM1024X448KeyExchangeDialog),
                      self.exchange_keys)
            return
        exchange = PreparedPSKJourney(self, self.expected_method)
        self.psk_exchange = exchange
        QTest.mouseClick(method.psk_button, Qt.MouseButton.LeftButton)
        self.wait('replacement PSK export screen',
                  lambda: isinstance(tx.active_key_exchange_dialog, PSKKeyExchangeDialog), exchange.export_psk)

    def hybrid_confirmation(self) -> O[MessageDisplay]:
        """Ignore the old PSK confirmation while replacing its pending exchange with hybrid keys."""
        message = super().hybrid_confirmation()
        if self.expected_value == 'psk-to-hybrid' and message == self.prior_receiver_message:
            return None
        return message

    def select_group_contact(self) -> None:
        """Bind message expectations to the selected saved friendship before clicking it."""
        self.other        = self.expected_target
        self.peer_address = self.required_record(self.other, 'address')['address']
        super().select_group_contact()

    def create_group_with_members(self) -> None:
        """Create Alice's Friends group by choosing all three contacts through their cards."""
        if self.side != User.Alice:
            raise AssertionError('The four-person group must be created by Alice')
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        if tx.groups_by_id:
            raise AssertionError('Group creation requires an installation without existing groups')
        self.expected_name    = 'Friends'
        self.expected_members = [User.Bob, User.Chuck, User.David]

        addresses = [self.required_record(side, 'address')['address'] for side in self.expected_members]

        def fill() -> None:
            """Require fresh fields and reject a named group without selected members."""
            dialog = tx.active_group_dialog
            if dialog is None or dialog._name.text() or dialog._selected_addresses or dialog.can_submit:
                raise AssertionError('Create Group did not open with an empty, disabled draft')
            QTest.keyClicks(dialog._name, 'Friends')
            if dialog.can_submit or tx.conversation_pane.group_submit_button.isEnabled():
                raise AssertionError('Create Group accepted a name without selected members')
            select(0)

        def select(index: int) -> None:
            """Select each peer card after the previous animation settles."""
            if index < len(addresses):
                self.select_member(addresses[index], lambda: select(index + 1))
                return
            dialog = tx.active_group_dialog
            if dialog is None or dialog._selected_addresses != set(addresses):
                raise AssertionError('Group creation did not select exactly the requested three contacts')
            card = next(card for card in dialog._member_cards if card._address == addresses[0])
            QTest.mouseClick(card, Qt.MouseButton.LeftButton)
            self.wait('Bob deselected from the group draft', lambda: addresses[0] not in dialog._selected_addresses,
                      lambda: self.select_member(addresses[0], submit))

        def submit() -> None:
            """Submit the exact chosen membership through the visible Create Group action."""
            dialog = tx.active_group_dialog
            if (dialog is None or dialog._selected_addresses != set(addresses) or not dialog.can_submit
                    or not tx.conversation_pane.group_submit_button.isEnabled()):
                raise AssertionError('Group creation lost selected contacts or its enabled submit control')
            self.submit_group_form()
            self.wait('created Friends group in Transmitter',
                      lambda: len([group for group in tx.groups_by_id.values() if group.name == 'Friends']) == 1,
                      published)

        def published() -> None:
            """Record the real group ID and require both endpoints and Relay to retain its membership."""
            group = next(group for group in tx.groups_by_id.values() if group.name == 'Friends')
            publish(self.file(User.Alice, 'group'), {'id': group.group_id, 'name': group.name})

            def ready() -> bool:
                """Require the selected group and its actual profile-owned Relay publication."""
                relay_group = window.relay._groups_page._groups.get((self.own_address, group.group_id))
                return (self.group_membership_matches() and tx.active_group_dialog is None
                        and tx.selected_address == tx.group_selector(group.group_id)
                        and relay_group is not None and relay_group.local_members == set(addresses))

            self.wait('chosen group members on Transmitter, Receiver, and Relay', ready, self.finish_command)

        self.open_group_form(join=False, continuation=fill)

    def join_invited_group(self) -> None:
        """Join Friends using its actual received Relay invitation and displayed group ID."""
        if self.side not in (User.Bob, User.Chuck, User.David):
            raise AssertionError('Alice creates the group; only its invited peers join it')
        window: LocalTestMainWindow = self.window

        tx    = window.transmitter._conversation_page
        relay = window.relay

        group_id = self.required_record(User.Alice, 'group')['id']
        creator  = self.required_record(User.Alice, 'address')['address']
        others   = {self.required_record(side, 'address')['address']
                    for side in (User.Bob, User.Chuck, User.David) if side != self.side}
        self.expected_name    = 'Friends'
        self.expected_members = [side for side in (User.Alice, User.Bob, User.Chuck, User.David) if side != self.side]

        def received() -> bool:
            """Require the real creator claim before selecting the invitation."""
            group = relay._groups_page._groups.get((self.own_address, group_id))
            return group is not None and group.claims.get(creator) == others

        def open_form() -> None:
            """Read the public ID from the received invitation's actual selected Relay row."""
            if group_id in tx.groups_by_id:
                raise AssertionError('Receiving an invitation silently joined its group')
            page = self.open_relay_group()
            if page._group_id_label.text() != group_id or not page._group_id_label.isVisible():
                raise AssertionError('Relay did not display the invited group ID')
            show_group_log(page)
            if not any('invited you to group' in card.text() and f'whois:{creator}">' in card.text()
                       for card in group_log_cards(page)):
                raise AssertionError('Relay Log did not show the creator’s invitation for this group')
            copied_id = copy_group_id(page, group_id) if self.expected_method == 'validate' else page._group_id_label.text()
            self.open_group_form(join=True, continuation=lambda: fill(copied_id))

        def fill(copied_id: str) -> None:
            """Enter the received identity and explicitly select the three other participants."""
            dialog = tx.active_group_dialog
            if (not isinstance(dialog, JoinGroupDialog) or dialog._name.text() or dialog._group_id.text()
                    or dialog._selected_addresses or dialog.can_submit):
                raise AssertionError('Join Group did not open with an empty, disabled draft')
            QTest.keyClicks(dialog._name, 'Friends')
            button = tx.conversation_pane.group_submit_button
            if self.expected_method == 'validate':
                QTest.keyClicks(dialog._group_id, 'invalid!')
                if button.isEnabled() or dialog._status.text() != 'Error: Invalid group ID.':
                    raise AssertionError('Join accepted a malformed group ID')
                QTest.keyClick(dialog._group_id, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
                QTest.keyClick(dialog._group_id, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                if dialog._group_id.text() != copied_id:
                    raise AssertionError('Pasting the Relay group ID changed its value')
                if button.isEnabled() or dialog._status.text() != 'Error: Select at least one contact for the group.':
                    raise AssertionError('Join accepted a valid ID without a selected contact')
            else:
                QTest.keyClicks(dialog._group_id, copied_id)
            if dialog._selected_addresses or group_id in tx.groups_by_id:
                raise AssertionError('Entering the received group ID silently chose members or joined the group')
            self._select_expanded_member(0)

        self.wait('received profile-owned Friends invitation', received, open_form)

    def inspect_group_members(self) -> None:
        """Check that the member cards, Receiver row, and Relay graph refer to the same group."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        rx = window.receiver._conversation_page

        group_id = self.required_record(User.Alice, 'group')['id']
        wanted   = {self.required_record(side, 'address')['address']
                    for side in (User.Alice, User.Bob, User.Chuck, User.David) if side != self.side}
        group = tx.groups_by_id[group_id]
        if set(group.member_addresses) != wanted or not self.group_selected():
            raise AssertionError('Member inspection requires the exact selected four-person group')
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        dialog = tx._group_details_popover
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Group Details did not open for member inspection')
        cards = dialog._member_scroll.findChildren(GroupMemberCard)
        if {card._address for card in cards if card._selected} != wanted or dialog._selected_addresses != wanted:
            raise AssertionError('Transmitter displayed the wrong selected member cards')
        row = rx._conversations.currentItem()
        if (row is None or row.data(Qt.ItemDataRole.UserRole) != self.group_uid()
                or row.data(ReceiverProfileListDelegate.META_ROLE) != group_id
                or rx._conversation_state.conversations_by_uid[self.group_uid()].detail != f'{group_id} · 3 member(s)'):
            raise AssertionError('Receiver did not retain the same visible group ID and stored member count')
        buttons = [button for button in dialog.findChildren(QPushButton) if button.text() == 'Cancel']
        if len(buttons) != 1:
            raise AssertionError('Group member inspection had no unique Cancel button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        page = self.open_relay_group()

        def displayed() -> bool:
            """Wait for the complete graph to be painted without changing either trusted endpoint."""
            everyone    = wanted | {self.own_address}
            relay_group = page._groups.get((self.own_address, group_id))
            return (page._group_id_label.isVisible() and page._group_id_label.text() == group_id
                    and relay_group is not None and relay_group.local_members == wanted
                    and set(page._graph._addresses()) == everyone and set(page._graph._node_positions) == everyone)

        def checked() -> None:
            """Keep both endpoint selections and stored membership unchanged after browsing."""
            if tx.groups_by_id[group_id] != group or not self.group_selected() or tx._group_details_popover is not None:
                raise AssertionError('Browsing group members changed the trusted group state')
            self.finish_command()

        self.wait('profile-owned group graph shows exactly the four participants', displayed, checked)

    def check_group_settings(self) -> None:
        """Require the selected main or control group's exact logging and notification flags on both endpoints."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        rx = window.receiver._conversation_page

        if rx._backend is None:
            raise AssertionError('Group settings require an active Receiver backend')
        group_id = self.target_group_id()
        group    = tx.groups_by_id[group_id]
        uid      = self.target_group_uid()
        saved    = rx._backend.group_list.get_group_by_window_uid(WindowUID(bytes.fromhex(uid)))
        row      = rx._conversation_state.conversations_by_uid[uid]
        expected = self.expected_enabled
        if (group.log_messages != expected or group.notifications != expected
                or bool(saved.log_messages) != expected or bool(saved.notifications) != expected
                or row.show_unread_counter != expected):
            raise AssertionError('The group did not retain its own logging and notification settings')
        self.finish_command()

    def check_whisper_log_unchanged(self) -> None:
        """Keep both authenticated packet logs identical to their pre-whisper records."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page.backend
        rx = window.receiver._conversation_page._backend
        if tx is None or rx is None:
            raise AssertionError('Whisper privacy checks require both active backends')
        baseline = self.required_record(self.side, 'private_log_baseline')
        for name, backend in (('tx_packets', tx), ('rx_packets', rx)):
            hashes = [hashlib.sha256(entry).hexdigest() for entry in MessageLog(backend.master_key, backend.settings)]
            if hashes != json.loads(baseline[name]):
                raise AssertionError('Whisper traffic changed the authenticated message-log records')
        self.finish_command()

    def check_unread_count(self) -> None:
        """Check that the contact-row badge matches the Receiver backend's unread count."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        rx = window.receiver._conversation_page

        uid = self.contact_uid()

        def displayed() -> bool:
            """Wait for the requested badge without selecting the contact or changing its counter."""
            state   = rx._conversation_state
            contact = tx.contacts_by_address[self.peer_address]
            entry   = state.conversations_by_uid[uid]
            rows    = [rx._conversations.item(index) for index in range(rx._conversations.count())
                       if rx._conversations.item(index).data(Qt.ItemDataRole.UserRole) == uid]
            title = contact.nick + (f' ({self.expected_count})' if self.expected_count else '')
            return (state.unread_by_uid.get(uid, 0) == self.expected_count and len(rows) == 1
                    and contact.notifications == entry.show_unread_counter
                    and rows[0].data(ReceiverProfileListDelegate.TITLE_ROLE) == title)

        self.wait('Receiver unread count and visible contact badge', displayed, self.finish_command)

    def scroll_to_latest_message(self) -> None:
        """Scroll both real conversation panes to their latest messages without changing the chat."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        rx = window.receiver._conversation_page

        def rendered() -> bool:
            """Wait for the last outbound Source message and the last received copy to be rendered."""
            return (self.expected_text in tx.message_view.toPlainText()
                    and self.expected_keep in rx._messages.toPlainText())

        def scroll() -> None:
            """Use the visible scrollbars' Home and End keys to reach the first and latest rows."""
            before = self.forwarding_state()
            draft  = tx.message_input.toPlainText()
            uid    = rx._conversation_state.active_uid

            views = ((tx.message_view, self.expected_text), (rx._messages, self.expected_keep))
            for view, marker in views:
                bar = view.verticalScrollBar()
                if bar.maximum() <= 0:
                    raise AssertionError('The direct conversation is too short to exercise scrolling')
                QTest.keyClick(bar, Qt.Key.Key_Home)
                if bar.value() != 0:
                    raise AssertionError('Home did not move the direct conversation to the top')
                QTest.keyClick(bar, Qt.Key.Key_End)
                if bar.value() != bar.maximum():
                    raise AssertionError('End did not return the direct conversation to its latest message')
                cursor = view.document().find(marker)
                if cursor.isNull() or not view.cursorRect(cursor).intersects(view.viewport().rect()):
                    raise AssertionError('The latest direct message remained outside the visible transcript')

            def checked() -> None:
                """Keep the latest rows visible and retain both selections, the draft, and authenticated histories."""
                if (self.forwarding_state() != before or tx.message_input.toPlainText() != draft
                        or not self.selected_peer() or rx._conversation_state.active_uid != uid):
                    raise AssertionError('Scrolling the conversation changed messages, the draft, or selection')
                for checked_view, checked_marker in views:
                    checked_bar    = checked_view.verticalScrollBar()
                    checked_cursor = checked_view.document().find(checked_marker)
                    if (checked_bar.value() != checked_bar.maximum()
                            or not checked_view.cursorRect(checked_cursor).intersects(checked_view.viewport().rect())):
                        raise AssertionError('The latest direct message moved out of view after scrolling settled')
                self.finish_command()

            self.later(checked)

        self.wait('latest direct messages rendered on both endpoints', rendered, scroll)

    def open_contact_fingerprints(self, via_command: bool = False) -> KeyVerificationPopover:
        """Open the selected contact's fingerprints and compare them with the stored values."""
        window: LocalTestMainWindow = self.window

        tx      = window.transmitter._conversation_page
        contact = tx.contacts_by_address[self.peer_address]
        if tx.selected_address != self.peer_address or contact.uses_psk or not contact.fingerprints_visible:
            raise AssertionError('Fingerprint checks require a selected confirmed public-key contact')
        if via_command:
            tx.message_input.clear()
            QTest.keyClicks(tx.message_input, '/verify')
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        else:
            QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        if (popover is None or not popover.isVisible() or popover._user_fingerprint is None
                or popover._contact_fingerprint is None or popover._trust_selector is None
                or popover._user_address != self.own_address or popover._contact_address != self.peer_address):
            raise AssertionError('Fingerprint popover did not open for the exact selected addresses')
        for label, text, value in ((popover._user_fingerprint, contact.user_fingerprint, contact.user_fingerprint_value),
                                   (popover._contact_fingerprint, contact.contact_fingerprint,
                                    contact.contact_fingerprint_value)):
            if not label.isVisible() or label.text() != text or value == 0 or ''.join(text.split()) != str(value)[:75]:
                raise AssertionError('Fingerprint popover did not display the full stored numeric fingerprint')
        return popover

    def inspect_contact_fingerprints(self) -> None:
        """Read and close fingerprints without changing trust, keys, or the selected conversation."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        rx = window.receiver._conversation_page

        before = tx.contacts_by_address[self.peer_address]
        uid    = rx._conversation_state.active_uid
        if self.expected_method not in ('button', 'command'):
            raise AssertionError('Fingerprint inspection requires its button or command entry point')
        if self.expected_value and int(before.trust_level) != int(self.expected_value):
            raise AssertionError('Fingerprint inspection found an unexpected persisted trust level')
        popover = self.open_contact_fingerprints(via_command=self.expected_method == 'command')
        publish(self.file(self.side, f'contact_fingerprints_{self.other}'),
                {'address': self.own_address, 'peer': self.peer_address,
                 'tx': before.user_fingerprint, 'rx': before.contact_fingerprint, 'trust': str(int(before.trust_level))})
        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)

        def closed() -> None:
            """Keep the immutable contact data and both endpoint selections unchanged."""
            if (tx.contacts_by_address[self.peer_address] != before or tx.selected_address != self.peer_address
                    or rx._conversation_state.active_uid != uid):
                raise AssertionError('Opening and closing fingerprints changed contact state or selection')
            self.finish_command()

        self.wait('fingerprint popover closed', lambda: tx._key_verification_popover is None, closed)

    def compare_contact_fingerprints(self) -> None:
        """Compare a real peer's displayed pair before saving verified or compromised trust."""
        window: LocalTestMainWindow = self.window

        tx      = window.transmitter._conversation_page
        contact = tx.contacts_by_address[self.peer_address]
        peer    = self.required_record(self.other, f'contact_fingerprints_{self.expected_target}')
        if peer['address'] != self.peer_address:
            raise AssertionError('Fingerprint reference came from the wrong peer')
        if self.expected_method == 'match':
            if (peer['peer'] != self.own_address or contact.user_fingerprint != peer['rx']
                    or contact.contact_fingerprint != peer['tx']):
                raise AssertionError('Matching contact fingerprints differ across the two actual endpoints')
            target = TrustLevel.LEVEL_1
        elif self.expected_method == 'mismatch':
            if (peer['peer'] == self.own_address or contact.user_fingerprint == peer['rx']
                    or contact.contact_fingerprint == peer['tx']):
                raise AssertionError('The mismatched reference did not contain a different real contact pair')
            target = TrustLevel.COMPROMISED
        else:
            raise AssertionError('Fingerprint comparison requires match or mismatch')
        popover  = self.open_contact_fingerprints()
        selector = popover._trust_selector
        if selector is None:
            raise AssertionError('Fingerprint comparison did not offer its trust selector')
        QTest.keyClick(selector._slider, Qt.Key.Key_Home)
        if target == TrustLevel.LEVEL_1:
            QTest.keyClick(selector._slider, Qt.Key.Key_Right)
            QTest.keyClick(selector._slider, Qt.Key.Key_Right)
        if popover.trust_level != target:
            raise AssertionError('Fingerprint comparison selected the wrong trust level')
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Fingerprint trust change did not require master-password authentication')
        QTest.keyClicks(auth.password_input, self.password_old)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

        def saved() -> None:
            """Keep the stored keys and fingerprints when changing their trust level."""
            after = tx.contacts_by_address[self.peer_address]
            if (after.user_fingerprint != contact.user_fingerprint
                    or after.contact_fingerprint != contact.contact_fingerprint):
                raise AssertionError('Fingerprint trust classification replaced the contact fingerprints')
            self.finish_command()

        self.wait('fingerprint trust saved in the contact record and shown in the header',
                  lambda: tx._key_verification_popover is None
                  and tx.contacts_by_address[self.peer_address].trust_level == target
                  and tx.verification_button.text() == str(int(target)), saved)

    def exchange_keys(self) -> None:
        """Retain Relay typo checks when the test requests manual public-key entry."""
        self.manual_feedback = self.expected_value == 'manual-feedback' or self.expected_value.startswith('comparison-')
        super().exchange_keys()

    def reject_unauthenticated_key_exchange(self) -> None:
        """Reject a wrong password and Cancel before showing any new-contact workflow."""
        tx   = self.window.transmitter._conversation_page
        menu = self.open_add_menu()
        QTest.mouseClick(menu.add_contact_button, Qt.MouseButton.LeftButton)

        def reject_password() -> None:
            """Keep authentication open after denial and leave contacts unchanged on Cancel."""
            auth     = tx._action_authentication_popover
            contacts = tx.backend.list_contacts()
            QTest.keyClicks(auth.password_input, 'wrong-key-exchange-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
            if tx._action_authentication_popover is not auth or not auth.status_label.text():
                raise AssertionError('Add Contact accepted a wrong password or omitted the error')
            QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
            if (tx._profile_selection_dialog is not None or tx.active_add_contact_dialog is not None
                    or tx.active_key_exchange_dialog is not None or tx.backend.list_contacts() != contacts):
                raise AssertionError('Canceling authentication opened Add Contact or changed contacts')
            self.finish_command()

        self.wait('Add Contact asks for the password',
                  lambda: tx._action_authentication_popover is not None, reject_password)

    def reopen_work_exchange(self) -> None:
        """Ignore a late callback from the old view and wait for the reopened exchange's code."""
        original_code = self.extra_confirmation()

        tx     = self.window.transmitter._conversation_page
        dialog = tx.active_key_exchange_dialog
        if not isinstance(dialog, MLKEM1024X448KeyExchangeDialog):
            raise AssertionError('Work did not have a pending key exchange')
        if dialog._stack.currentWidget() is not dialog._receiver_page or not original_code:
            raise AssertionError('Work did not reach Contact Key Delivery with a Receiver code')
        if not dialog._receiver_delivery_countdown._timer.isActive():
            raise AssertionError('Contact Key Delivery did not start its retry countdown')
        key = dialog._contact_public_key.public_key_text()

        self.click_profile(self.main_profile_id)
        if tx.active_key_exchange_dialog is dialog or dialog.isEnabled():
            raise AssertionError('Switching to Main left the Work exchange active')
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_command',
                   wraps=queue_command) as resend:
            # Simulate a ticking Receiver-delivery timer whose callback was already queued.
            dialog._resend_receiver_contact_data()
            resend.assert_not_called()
            QTest.qWait(RESEND_INTERVAL_MS + 500)
            resend.assert_not_called()
        self.click_recipient(self.peer_address)
        if not tx.send_button.isEnabled():
            raise AssertionError('Work key exchange interrupted the Main conversation')

        self.click_profile(self.work_profile_id)
        self.click_recipient(self.peer_address)
        resumed = tx.active_key_exchange_dialog
        if not isinstance(resumed, MLKEM1024X448KeyExchangeDialog) or resumed is dialog:
            raise AssertionError('Selecting the pending Work contact did not reopen its exchange')
        if (resumed._stack.currentWidget() is not resumed._public_key_page
                or resumed._contact_public_key.public_key_text() != key or tx.send_button.isEnabled()):
            raise AssertionError('Resuming Work lost the accepted key or skipped its delivery')
        self.wait('the restored Work key can be accepted', resumed._public_key_ok_button.isEnabled,
                  lambda: self.deliver_reopened_work_key(resumed, original_code))

    def deliver_reopened_work_key(self, dialog: MLKEM1024X448KeyExchangeDialog, original_code: str) -> None:
        """Require another key delivery after a queue failure on the reopened exchange."""
        key = dialog._contact_public_key.public_key_text()
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_command',
                   side_effect=OSError('Receiver delivery interrupted')) as delivery:
            QTest.mouseClick(dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
            delivery.assert_called_once()
        tx = self.window.transmitter._conversation_page
        if (dialog._stack.currentWidget() is not dialog._public_key_page
                or dialog._contact_public_key.public_key_text() != key
                or 'Receiver delivery interrupted' not in dialog._status.text()
                or tx.send_button.isEnabled()):
            raise AssertionError('Failed Receiver delivery lost the public key or advanced confirmation')

        # The codes have one byte. Avoid a chance collision between two real deliveries.
        next_code = ConfirmationCode.from_hex('00' if original_code != '00' else '01')
        with patch.object(ConfirmationCode, 'generate', return_value=next_code):
            QTest.mouseClick(dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
        if dialog._stack.currentWidget() is not dialog._receiver_page:
            raise AssertionError(f'Retrying Contact Key Delivery failed: {dialog._status.text()}')
        self.wait('Receiver shows the reopened Work key delivery code',
                  lambda: self.extra_confirmation() == next_code.hr_code,
                  lambda: self.confirm_reopened_work_key(dialog, original_code))

    def confirm_reopened_work_key(self, dialog: MLKEM1024X448KeyExchangeDialog, original_code: str) -> None:
        """Reject the first key delivery code and confirm with the newly delivered one."""
        QTest.keyClicks(dialog._receiver_confirmation_code, original_code)
        if dialog._closing_after_confirm or 'Incorrect Receiver confirmation code' not in dialog._receiver_status.text():
            raise AssertionError('Work accepted the Receiver code from the closed exchange')
        self.confirm_hybrid_contact()

    def type_public_key_with_typo(self,
                                  dialog : QDialog,
                                  key    : str,
                                  page   : QWidget,
                                  ) -> None:
        """Run the requested live comparison edits before completing the normal hybrid exchange."""
        if not self.expected_value.startswith('comparison-'):
            super().type_public_key_with_typo(dialog, key, page)
            return
        steps = PublicKeyComparisonSteps(self.window, cast(MLKEM1024X448KeyExchangeDialog, dialog))
        if self.expected_value == 'comparison-edits':
            steps.edit_early_chunks(key)
        elif self.expected_value == 'comparison-recovery':
            steps.recover_lost_feedback(key)
        elif self.expected_value == 'comparison-invalid':
            steps.reject_invalid_keys(key)
        elif self.expected_value == 'comparison-oversized':
            steps.reject_oversized_keys(key)
        elif self.expected_value == 'comparison-reopen':
            steps.reopen_after_switching(key)
        else:
            raise AssertionError('Unknown public-key comparison scenario')
        steps.wait_for('the authentic key to enable acceptance', lambda: steps.dialog._public_key_ok_button.isEnabled())
        self.submit_public_key(steps.dialog)

    def finish_contact(self) -> None:
        """Complete the exchange or interrupt at Contact Key Delivery to test resuming it."""
        if self.expected_value == 'switch-before-confirming-keys':
            self.reopen_work_exchange()
            return
        self.confirm_hybrid_contact()

    def confirm_pending_contact(self, dialog: MLKEM1024X448KeyExchangeDialog) -> None:
        """Keep Add Contact pending until its exact Receiver confirmation is entered."""
        if self.expected_value == 'comparison-oversized':
            message = self.hybrid_confirmation()
            if message is None:
                raise AssertionError('Receiver did not show a pending contact code')
            field = dialog._receiver_confirmation_code
            reject_overlong_confirmation(field, message.content.rsplit(':', 1)[1].strip())
            QTest.keyClick(field, Qt.Key.Key_Return)
            if dialog._stack.currentWidget() is not dialog._receiver_page:
                raise AssertionError('An oversized confirmation advanced to public-key entry')
            field.selectAll()
        super().confirm_pending_contact(dialog)
        if self.expected_value == 'reopen-before-entering-public-key':
            self.reopen_confirmed_pending_contact(dialog)

    def reopen_confirmed_pending_contact(self, dialog: MLKEM1024X448KeyExchangeDialog) -> None:
        """Close public-key entry and return to it without another pending-contact prompt."""
        tx = self.window.transmitter._conversation_page
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
        closed = tx.active_key_exchange_dialog is None
        if not closed:
            raise AssertionError('Escape did not close public-key entry')
        self.click_recipient(self.peer_address)
        resumed = tx.active_key_exchange_dialog
        if (not isinstance(resumed, MLKEM1024X448KeyExchangeDialog)
                or resumed is dialog or resumed._stack.currentWidget() is not resumed._public_key_page
                or not resumed._contact_public_key.isEnabled() or tx.send_button.isEnabled()):
            raise AssertionError('Reopening the confirmed pending contact did not resume public-key entry')

    def confirm_hybrid_contact(self) -> None:
        """Reject an incorrect Receiver code before committing an additional contact."""
        if self.extra_peer:
            tx = self.window.transmitter._conversation_page

            dialog = tx.active_key_exchange_dialog
            code   = self.extra_confirmation()
            if dialog is None or not code:
                raise AssertionError('Additional exchange has no Receiver confirmation')
            if self.expected_value == 'comparison-oversized':
                field = dialog._receiver_confirmation_code
                reject_overlong_confirmation(field, code)
                QTest.keyClick(field, Qt.Key.Key_Return)
                if dialog._closing_after_confirm or tx.active_key_exchange_dialog is not dialog:
                    raise AssertionError('An oversized confirmation completed Contact Key Delivery')
                field.selectAll()
            wrong_code = '00' if code.lower() != '00' else 'ff'
            QTest.keyClicks(dialog._receiver_confirmation_code, wrong_code)
            if (dialog._closing_after_confirm
                    or 'Incorrect Receiver confirmation code' not in dialog._receiver_status.text()
                    or tx.active_key_exchange_dialog is not dialog):
                raise AssertionError('Wrong Receiver confirmation did not leave the exchange recoverable')
            contact = tx.contacts_by_address.get(self.peer_address)
            if contact is not None and contact.fingerprints_visible:
                raise AssertionError('Wrong Receiver confirmation committed the contact')
        super().finish_contact()

    def publish_fingerprints(self) -> None:
        """Check that the stored fingerprints are nonzero before comparing endpoints."""
        if self.extra_peer:
            tx = self.window.transmitter._conversation_page
            QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
            popover = tx._key_verification_popover
            if popover is None or popover._user_fingerprint is None or popover._contact_fingerprint is None:
                raise AssertionError('Additional contact fingerprints were missing')
            contact = tx.contacts_by_address[self.peer_address]
            for label, value in ((popover._user_fingerprint, contact.user_fingerprint_value),
                                 (popover._contact_fingerprint, contact.contact_fingerprint_value)):
                if value == 0 or ''.join(label.text().split()) != str(value)[:75]:
                    raise AssertionError('Additional contact displayed an invalid fingerprint')
            QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        super().publish_fingerprints()

    def exchange_addresses(self) -> None:
        """Finish fresh setup after wipe without recreating any old friendships."""
        if os.environ.get('TFC_E2E_AFTER_WIPE') != '1':
            super().exchange_addresses()
            return
        tx    = self.window.transmitter
        panel = self.window.relay._address_panel
        if tx._stack.currentWidget() is not tx._conversation_page or len(panel._address_value) != 56:
            self.wait('fresh address after wipe',
                      lambda: tx._stack.currentWidget() is tx._conversation_page and len(panel._address_value) == 56,
                      self.exchange_addresses)
            return
        self.own_address = reveal_relay_address(panel)
        if len(self.own_address) != 56:
            raise AssertionError('Fresh registration did not create a complete address')
        publish(self.file(self.side, 'address'), {'address': self.own_address})
        self.publish_ready()

    def check_fresh_wipe_state(self) -> None:
        """Require empty contacts, groups, transcripts, encrypted logs, and favorites after fresh registration."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if (tx.backend.list_contacts() or tx.backend.list_groups() or rx._backend.list_conversations()
                or rx._conversation_state.conversations_by_uid or tx.backend.get_emoji_favorites()
                or any(rx._conversation_state.live_messages_by_uid.values())):
            raise AssertionError('Fresh registration retained conversations or favorites from before wipe')
        for backend in (tx.backend, rx._backend):
            if list(MessageLog(backend.master_key, backend.settings)):
                raise AssertionError('Fresh registration retained encrypted message history')
        saved = EmojiFavorites(tx.backend.master_key, tx.backend.settings.program_id).get_favorites()
        if saved:
            raise AssertionError('Fresh registration retained saved emoji favorites')
        profiles = tx.backend.list_profiles()
        if len(profiles) != 1 or profiles[0].onion_address != self.own_address:
            raise AssertionError('Fresh registration retained an old profile')
        self.finish_command()

    def copy_own_address(self) -> None:
        """Copy the full Main or Work account from Relay without changing the selected chat."""
        window: LocalTestMainWindow = self.window

        tx    = window.transmitter._conversation_page
        rx    = window.receiver._conversation_page
        relay = window.relay

        backend = tx.backend
        if backend is None:
            raise AssertionError('Own-address copying requires the active Transmitter backend')
        if self.expected_profile not in ('main', 'work'):
            raise AssertionError('Own-address copying requires an explicit Main or Work profile')
        record  = 'address' if self.expected_profile == 'main' else 'ordering_Work'
        address = self.required_record(self.side, record)['address']
        if len(address) != 56 or address not in {profile.onion_address for profile in backend.list_profiles()}:
            raise AssertionError('The address to copy does not match a stored local profile')
        other_record  = 'ordering_Work' if self.expected_profile == 'main' else 'address'
        other_address = self.required_record(self.side, other_record)['address']
        tabs          = relay._profile_tabs
        index         = tabs.profile_index(address)
        other_index   = tabs.profile_index(other_address)
        if index < 0 or other_index < 0:
            raise AssertionError('Relay did not offer both local profiles')

        profile = next(profile.profile_pub_key for profile in backend.list_profiles() if profile.active)
        contact = tx.selected_address
        uid     = rx._conversation_state.active_uid
        QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
        panel = relay._address_panel

        def check_masked() -> None:
            """Require Relay to conceal the profile account in its display."""
            if (panel._address.text() != panel.ACCOUNT_MASK_TEXT or panel._address_visible
                    or panel._address.echoMode() != QLineEdit.EchoMode.Password):
                raise AssertionError('Relay exposed the address while it should be masked')

        def request_reveal() -> AddressRevealPopover:
            """Open the visible warning while keeping the account masked."""
            QTest.mouseClick(panel._show_address_button, Qt.MouseButton.LeftButton)
            confirmation = panel._reveal_handle.popover
            if not isinstance(confirmation, AddressRevealPopover) or not confirmation.isVisible():
                raise AssertionError('Relay did not ask before revealing the address')
            check_masked()
            return confirmation

        def copied() -> None:
            """Cancel or approve disclosure, verify exact clipboard text, and mask when leaving the profile."""
            check_masked()
            confirmation = request_reveal()
            QTest.mouseClick(confirmation.cancel_button, Qt.MouseButton.LeftButton)
            if panel._reveal_handle.is_open():
                raise AssertionError('Cancel left the Relay reveal warning open')
            check_masked()
            request_reveal()
            QTest.mouseClick(panel._show_address_button, Qt.MouseButton.LeftButton)
            if panel._reveal_handle.is_open():
                raise AssertionError('Closing the Relay reveal warning left it open')
            check_masked()

            for revealed in (False, True):
                if revealed:
                    confirmation = request_reveal()
                    QTest.mouseClick(confirmation.show_button, Qt.MouseButton.LeftButton)
                QApplication.clipboard().setText('own-address copy sentinel')
                QTest.mouseClick(panel._copy_button, Qt.MouseButton.LeftButton)
                if QApplication.clipboard().text() != address:
                    raise AssertionError('Relay Copy did not copy the complete current profile address')
                if revealed:
                    if panel._address.text() != address or panel._address.echoMode() != QLineEdit.EchoMode.Normal:
                        raise AssertionError('Relay did not reveal the address it copied')
                else:
                    check_masked()
            QTest.mouseClick(panel._show_address_button, Qt.MouseButton.LeftButton)
            check_masked()
            confirmation = request_reveal()
            QTest.mouseClick(confirmation.show_button, Qt.MouseButton.LeftButton)
            if panel._address.text() != address:
                raise AssertionError('Relay did not reveal the address before switching profiles')
            QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(other_index).center())
            if panel._address_value != other_address:
                raise AssertionError('Relay did not switch to the other profile')
            check_masked()
            QTest.mouseClick(panel._copy_button, Qt.MouseButton.LeftButton)
            if QApplication.clipboard().text() != other_address:
                raise AssertionError('Relay copied an outdated address after switching profiles')
            check_masked()
            active = next(row.profile_pub_key for row in backend.list_profiles() if row.active)
            if active != profile or tx.selected_address != contact or rx._conversation_state.active_uid != uid:
                raise AssertionError('Copying a Relay address changed the trusted profile or conversation')
            QApplication.clipboard().clear()
            self.finish_command()

        self.wait('requested own address in Relay', lambda: panel._address_value == address, copied)

    def check_contact_profiles(self) -> None:
        """Keep the exact profile identities across contact creation and restart."""
        window: LocalTestMainWindow = self.window

        tx    = window.transmitter._conversation_page.backend
        rx    = window.receiver._conversation_page._backend
        relay = window.relay._backend
        if tx is None or rx is None or relay is None:
            raise AssertionError('Contact profile checks require all three live backends')
        profiles = {profile.profile_pub_key: profile.onion_address for profile in tx.list_profiles()}

        def synchronized() -> bool:
            """Require Receiver identities and Relay accounts to match the existing Transmitter profiles."""
            return ({profile.profile_pub_key: profile.onion_address for profile in rx.list_profiles()} == profiles
                    and {profile.address for profile in relay.profiles} == set(profiles.values()))

        def checked() -> None:
            """Keep the original profile keys and accounts; adding a contact must not allocate a profile."""
            path = self.file(self.side, 'contact_creation_profiles')
            if self.expected_method == 'before':
                publish(path, profiles)
            elif self.expected_method == 'after':
                if profiles != self.required_record(self.side, 'contact_creation_profiles'):
                    raise AssertionError('Adding a contact changed the exact existing local profiles')
            else:
                raise AssertionError('Contact profile checks require before or after')
            self.finish_command()

        self.wait('contact-creation profiles synchronized on all programs', synchronized, checked)


# noinspection PyProtectedMember
class PreparedPSKJourney(PSKJourney):
    """Reuse the real PSK workflow for a named pair in the four-user setup."""

    def __init__(self,
                 controller : PreparedUsersJourney,
                 method     : str,
                 ) -> None:
        """Share the live GUI with its existing controller until this exchange finishes."""
        working = Path(tempfile.mkdtemp(prefix='psk-exchange-', dir=controller.installation))
        super().__init__(controller.side, controller.shared, working, controller.deadline)
        self.controller   = controller
        self.method       = method
        self.window       = controller.window
        self.other        = controller.other
        self.own_address  = controller.own_address
        self.peer_address = controller.peer_address

        self.pause_before_import = controller.expected_value in ('pause', 'export-collisions', 'pause-oversized')
        self.check_import_errors = controller.expected_value == 'errors'

        self.previous_receiver_message = controller.contact_confirmation_message()

    def accept_disclaimer(self) -> None:
        """Require a visible PSK disclaimer before proceeding with key export."""
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if dialog is None or not dialog._disclaimer.toPlainText().strip():
            raise AssertionError('PSK setup omitted its readable security disclaimer')
        super().accept_disclaimer()

    def open_import(self) -> None:
        """Keep composition disabled while requesting the stored Receiver import method."""
        check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
        scenario = self.controller.expected_value
        if scenario == 'resize-password-prompt':
            # Leave room to widen Receiver without forcing Relay below its minimum width.
            self.window.showNormal()
            self.window.resize(self.window.minimumSizeHint().width() + 320, 900)
            QApplication.processEvents()
        if scenario not in ('protected-import', 'unprotected-import'):
            super().open_import()
            return

        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if tx.verification_button.text() != 'Start Contact PSK Import':
            raise AssertionError('Contact was not awaiting a PSK import')
        profile = tx.backend.onion_service.profiles.active_profile_pub_key

        def import_is_pending() -> bool:
            """Keep the pending friendship selected without opening Receiver import."""
            check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
            return (tx._contact_psk_import_popover is None and not rx._printed_psk_import.isVisible()
                    and not self.controller.visible_file_pickers()
                    and tx.selected_address == self.peer_address
                    and tx.backend.onion_service.profiles.active_profile_pub_key == profile)

        short_address = self.peer_address[:FieldLength.ONION_ADDRESS_TRUNC]
        check_action_password(tx, lambda: QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton),
                              import_is_pending, self.controller.authenticate_history_action,
                              scenario == 'protected-import', f'Start Receiver PSK import for U:{short_address}.')
        if tx._contact_psk_import_popover is None:
            raise AssertionError('Approved PSK import did not open')
        self.wait_for_receiver_import()

    def export_psk(self, *, check_collisions: bool = False) -> None:
        """Generate a real encrypted PSK file or printable PDF from Transmitter."""
        if self.method == 'file':
            check_collisions = check_collisions or self.controller.expected_value == 'export-collisions'
            super().export_psk(check_collisions=check_collisions)
            return
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('PSK export screen was missing')
        if not dialog._print_export_radio.isChecked() or dialog._file_export_radio.isChecked():
            raise AssertionError('Printable PDF was not the default PSK export choice')
        if dialog._print_export_radio.x() >= dialog._file_export_radio.x():
            raise AssertionError('Printable PDF was not to the left of Removable media')
        self.export_password = f'test-only-PSK-{self.side}-passphrase-2026'
        QTest.keyClicks(dialog._password, self.export_password)
        QTest.keyClicks(dialog._password_confirm, self.export_password)
        if self.controller.expected_value == 'desktop-pdf':
            self.open_pdf_with_desktop_handler(dialog)
            return

        pdf_paths: list[Path] = []

        def open_pdf(program: str, arguments: list[str]) -> tuple[bool, int]:
            """Keep the generated PDF for the peer instead of opening a desktop viewer."""
            if program != 'xdg-open':
                raise AssertionError('Transmitter did not use the default desktop PDF handler')
            pdf_paths.append(Path(arguments[0]))
            return True, 1

        with patch('src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup.QProcess.startDetached',
                   side_effect=open_pdf):
            QTest.mouseClick(dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        if len(pdf_paths) != 1 or not pdf_paths[0].read_bytes().startswith(b'%PDF-'):
            raise AssertionError('Transmitter did not create a printable PSK PDF')
        self.exported_file = str(pdf_paths[0])
        self.wait('own Receiver contact confirmation', self.receiver_confirmation_ready, self.confirm_own_receiver)

    def open_pdf_with_desktop_handler(self, dialog: PSKKeyExchangeDialog) -> None:
        """Let the real desktop opener launch a test handler that records the PDF it reads."""
        handler = self.working / 'xdg-open'
        opened  = self.working / 'opened-pdf'
        handler.write_text('#!/bin/sh\n'
                           'test "$#" -eq 1 && test "$(head -c 5 -- "$1")" = "%PDF-" || exit 1\n'
                           'printf "%s\\n" "$1" > "$TFC_E2E_OPENED_PDF.tmp"\n'
                           'mv -- "$TFC_E2E_OPENED_PDF.tmp" "$TFC_E2E_OPENED_PDF"\n')
        handler.chmod(0o700)

        def confirm_opened_pdf() -> None:
            """Use the exact PDF the handler received and the Transmitter reports opening."""
            self.exported_file = opened.read_text().removesuffix('\n')
            if dialog._psk_file_label.text() != f'Opened printable PSK PDF\n{self.exported_file}':
                raise AssertionError('Transmitter did not show the PDF opened by the desktop handler')
            self.wait('own Receiver contact confirmation', self.receiver_confirmation_ready, self.confirm_own_receiver)

        with patch.dict(os.environ, {'PATH': f'{self.working}{os.pathsep}{os.environ["PATH"]}',
                                     'TFC_E2E_OPENED_PDF': str(opened)}):
            QTest.mouseClick(dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        self.wait('desktop handler to read the printable PSK PDF', opened.is_file, confirm_opened_pdf)

    def receiver_confirmation_ready(self) -> bool:
        """Wait for this export's Receiver confirmation rather than one left by the replaced exchange."""
        message = self.controller.contact_confirmation_message()
        if message is None:
            return False
        content = message.content
        return (message != self.previous_receiver_message
                and content.startswith('Confirmation code (to Transmitter):'))

    def confirm_own_receiver(self) -> None:
        """Confirm this contact's own keys and hand its exported media to the peer."""
        state = self.window.receiver._conversation_page._conversation_state
        uid   = next(uid for uid, contact in state.conversations_by_uid.items()
                     if contact.kind == 'contact' and contact.identifier == self.peer_address)
        message = state.confirmation_code_by_uid[uid]

        self.first_receiver_message = message
        self.first_receiver_code    = message.content.rsplit(':', 1)[1].strip()

        tx     = self.window.transmitter._conversation_page
        dialog = tx.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('PSK export lost its Receiver confirmation')
        if self.controller.expected_value == 'pause-oversized':
            field = dialog._receiver_confirmation_code
            reject_overlong_confirmation(field, self.first_receiver_code)
            QTest.keyClick(field, Qt.Key.Key_Return)
            if tx.active_key_exchange_dialog is not dialog or dialog.result() == QDialog.DialogCode.Accepted:
                raise AssertionError('An oversized confirmation completed PSK key delivery')
            field.selectAll()
        QTest.keyClicks(dialog._receiver_confirmation_code, self.first_receiver_code)
        if dialog.result() != QDialog.DialogCode.Accepted:
            raise AssertionError(f'PSK commitment failed: {dialog._receiver_status.text()}')
        media = self.working / 'psk-media'
        media.mkdir()
        destination = media / Path(self.exported_file).name
        shutil.copy2(self.exported_file, destination)
        publish(self.file(self.side, 'psk'), {'address': self.own_address, 'peer': self.peer_address,
                                             'file': str(destination), 'password': self.export_password})
        if self.pause_before_import:
            self.controller.finish_command()
            return
        self.wait('peer PSK media delivered out of band',
                  lambda: read_record(self.file(self.other, 'psk')) is not None, self.start_peer_import)

    def wait_for_receiver_import(self) -> None:
        """Wait for Receiver to open the import view for the stored exchange type."""
        if self.controller.expected_value == 'switch-before-import-opens':
            self.switch_chat_before_import_opens()
            return
        if self.method == 'file':
            super().wait_for_receiver_import()
            return

        self.wait('Receiver printed PSK form',
                  lambda: self.window.receiver._conversation_page._printed_psk_import.isVisible(),
                  self.cancel_printed_import if self.check_import_errors else self.import_peer_printout)

    def wait_for_import_request(self, *, defer: bool = False) -> str:
        """Observe the next request reaching Receiver's deferred GUI callback."""
        receiver: ReceiverMainWindow = self.window.receiver._conversation_page

        open_import = receiver._open_contact_psk_import
        deadline    = time.monotonic() + PSK_IMPORT_REQUEST_RETRY_INTERVALS * RESEND_INTERVAL_MS / 1000
        with patch.object(receiver, open_import.__name__, wraps=None if defer else open_import) as request:
            while not request.called and time.monotonic() < deadline:
                QTest.qWait(20)
            uid = self.controller.contact_uid()
            request.assert_called_once_with(uid)
        return uid

    def switch_chat_before_import_opens(self) -> None:
        """Delay the real Receiver callback until Transmitter selects another pending PSK chat."""
        uid      = self.wait_for_import_request(defer=True)
        receiver = self.window.receiver._conversation_page
        state    = receiver._conversation_state
        address  = self.controller.required_record(User.Chuck, 'address')['address']
        contact  = next(entry for entry in state.conversations_by_uid.values() if entry.identifier == address)
        if not contact.uses_psk or contact.psk_available:
            raise AssertionError('The other chat must also be eligible for PSK import')

        def deliver_deferred_request() -> None:
            """Keep the new chat selected without presenting the old contact's import."""
            receiver._open_contact_psk_import(uid)
            if (state.active_uid != contact.uid or self.controller.visible_file_pickers()
                    or receiver._printed_psk_import.isVisible() or receiver._psk_import_popover is not None):
                raise AssertionError('The previous chat’s deferred request opened a PSK import after switching chats')
            self.controller.finish_command()

        self.controller.click_recipient(address)
        self.wait('Receiver to show the other pending PSK chat', lambda: state.active_uid == contact.uid,
                  deliver_deferred_request)

    def cancel_printed_import(self) -> None:
        """Cancel the printed form and await its automatic retry without unlocking the composer."""
        view = self.window.receiver._conversation_page._printed_psk_import

        buttons = [button for button in view.findChildren(QPushButton) if button.text() == 'Cancel']
        if len(buttons) != 1:
            raise AssertionError('Printed PSK import did not offer one Cancel button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        if view.isVisible():
            raise AssertionError('Cancel did not close the printed PSK form')
        check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)

        tx      = self.window.transmitter._conversation_page
        popover = tx._contact_psk_import_popover
        if (popover is None or popover._resend_countdown is None
                or not popover._resend_countdown._timer.isActive()):
            raise AssertionError('Canceled printed import stopped the PSK import retry countdown')
        self.wait('Receiver printed PSK form after cancellation', view.isVisible, self.import_peer_printout)

    def select_peer_file(self) -> None:
        """Cancel and reopen automatic file import before selecting the actual peer media."""
        if self.controller.expected_value == 'repeat-import':
            self.keep_psk_file_picker_open()
        if self.check_import_errors:
            dialogs: list[QFileDialog] = []
            for widget in QApplication.topLevelWidgets():
                if isinstance(widget, QFileDialog) and widget.isVisible():
                    dialogs.append(widget)
            if len(dialogs) != 1 or self.window.receiver._conversation_page._printed_psk_import.isVisible():
                raise AssertionError('Stored file delivery type did not open only the Receiver file picker')
            QTest.keyClick(dialogs[0], Qt.Key.Key_Escape)
            check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
            tx      = self.window.transmitter._conversation_page
            popover = tx._contact_psk_import_popover
            if (popover is None or popover._resend_countdown is None
                    or not popover._resend_countdown._timer.isActive()):
                raise AssertionError('Canceled file selection stopped the PSK import retry countdown')
            self.wait('Receiver PSK file picker after cancellation',
                      lambda: any(isinstance(candidate, QFileDialog) and candidate.isVisible()
                                  for candidate in QApplication.topLevelWidgets()),
                      super().select_peer_file)
            return
        super().select_peer_file()

    def keep_psk_file_picker_open(self) -> None:
        """Keep the chosen directory and typed filename when the countdown resends."""
        picker, = self.controller.visible_file_pickers()
        if self.peer_media is None:
            raise AssertionError('The transferred PSK file was missing')
        directory = self.peer_media.parent
        picker.setDirectory(str(directory))
        filename = picker.findChild(QLineEdit, 'fileNameEdit')
        if filename is None:
            raise AssertionError('The PSK file picker had no filename editor')
        draft = self.peer_media.stem
        QTest.keyClicks(filename, draft)
        uid = self.wait_for_import_request()

        receiver = self.window.receiver._conversation_page
        if (self.controller.visible_file_pickers() != [picker] or picker.directory().absolutePath() != str(directory)
                or filename.text() != draft or receiver._conversation_state.active_uid != uid):
            raise AssertionError('The repeated request changed the contact, file picker, or filename draft')

    def enter_peer_password(self) -> None:
        """Submit the peer's password after exercising any requested import rejection."""
        scenario = self.controller.expected_value
        if scenario in ('save-failure', 'replaced-keys'):
            self.interrupt_file_import(scenario)
            return
        if scenario == 'invalid-file':
            self.reject_invalid_psk_files()
        if scenario == 'repeat-import':
            self.later(self.import_file_after_password_survives_retry)
            return
        if scenario == 'resize-password-prompt':
            self.later(self.import_at_resized_psk_password_prompt)
            return
        if self.check_import_errors:
            receiver = self.window.receiver._conversation_page
            popover  = receiver._psk_import_popover
            if popover is None or self.peer_media is None:
                raise AssertionError('Receiver did not ask for the file PSK password')
            QTest.keyClicks(popover._password, 'incorrect-PSK-password')
            QTest.keyClick(popover._password, Qt.Key.Key_Return)
            if (receiver._psk_import_popover is not popover or not popover._status.text()
                    or not self.peer_media.is_file()):
                raise AssertionError('A wrong PSK password hid its error, closed import, or erased the media')
            check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
            popover._password.selectAll()
        super().enter_peer_password()

    def import_at_resized_psk_password_prompt(self) -> None:
        """Keep the same contact's password prompt in reach as Receiver grows and shrinks."""
        window: LocalTestMainWindow = self.window

        receiver = window.receiver._conversation_page
        header   = receiver._conversation_header
        popover  = receiver._psk_import_popover
        if popover is None:
            raise AssertionError('Receiver did not open Import Contact’s PSK')

        def check_prompt() -> QRect:
            """Check that the prompt clears the active header and its password field can be clicked."""
            bounds = QRect(header.mapTo(receiver, header.rect().topLeft()), header.size())
            field  = popover._password
            point  = field.mapTo(receiver, field.rect().center())
            if (receiver._psk_import_popover is not popover or not popover.isVisible()
                    or popover.y() <= bounds.bottom() + 1 or not receiver.rect().contains(popover.geometry())
                    or receiver.childAt(point) is not field or not field.isEnabled()):
                raise AssertionError('The PSK password was not reachable below the active conversation header: '
                                     f'Receiver {receiver.rect()}, header {bounds}, prompt {popover.geometry()}')
            return bounds

        original_header = check_prompt()
        original_right  = popover.geometry().right()

        splitter       = window._root_splitter
        original_sizes = splitter.sizes()
        first, second  = original_sizes
        grow           = 100 if splitter.widget(0) is window._left_splitter else -100
        # Move the local-test divider through Qt so the embedded Receiver gets real resize events.
        splitter.setSizes([first + grow, second - grow])
        QApplication.processEvents()
        grown_header = check_prompt()
        if grown_header.right() <= original_header.right():
            raise AssertionError('Resizing the pane did not widen the Receiver conversation header: '
                                 f'divider {original_sizes} to {splitter.sizes()}, '
                                 f'header {original_header} to {grown_header}')
        if popover.geometry().right() <= original_right:
            raise AssertionError('The PSK password prompt did not follow the header when Receiver grew: '
                                 f'header {original_header.right()} to {grown_header.right()}, '
                                 f'prompt {original_right} to {popover.geometry().right()}')

        splitter.setSizes(original_sizes)
        QApplication.processEvents()
        if check_prompt() != original_header or popover.geometry().right() != original_right:
            raise AssertionError('The PSK password prompt did not follow the header when Receiver shrank')
        QApplication.setActiveWindow(window)
        QTest.mouseClick(popover._password, Qt.MouseButton.LeftButton)
        if not popover._password.hasFocus():
            raise AssertionError('Clicking the resized PSK password prompt did not focus the password field')
        super().enter_peer_password()

    def import_file_after_password_survives_retry(self) -> None:
        """Finish entering the password for the same file after the countdown resends."""
        receiver = self.window.receiver._conversation_page
        popover  = receiver._psk_import_popover
        if popover is None or self.peer_media is None or popover.file_path != str(self.peer_media):
            raise AssertionError('Receiver did not ask for the transferred PSK file’s password')
        QTest.keyClicks(popover._password, self.peer_password[:8])
        uid = self.wait_for_import_request()
        if (receiver._psk_import_popover is not popover or not popover.isVisible()
                or popover._password.text() != self.peer_password[:8] or popover.file_path != str(self.peer_media)
                or receiver._conversation_state.active_uid != uid or self.controller.visible_file_pickers()):
            raise AssertionError('The repeated request changed the contact, selected file, or password draft')
        QTest.keyClicks(popover._password, self.peer_password[8:])
        QTest.keyClick(popover._password, Qt.Key.Key_Return)
        if receiver._psk_import_popover is not None:
            raise AssertionError(f'Receiver PSK import failed: {popover._status.text()}')
        self.wait('Receiver PSK import confirmation code', self.import_code_ready, self.confirm_peer_import)

    def reject_invalid_psk_files(self) -> None:
        """Keep the selected medium intact when its size or declared costs are invalid."""
        receiver = self.window.receiver._conversation_page
        popover  = receiver._psk_import_popover
        media    = self.peer_media
        if popover is None or media is None or popover.file_path != str(media):
            raise AssertionError('Receiver did not open the selected PSK file')

        valid         = media.read_bytes()
        memory_offset = KeyLength.PSK_ARGON2_SALT + FieldLength.PSK_ARGON2_TIME_COST
        invalid_cost  = valid[:memory_offset] + b'\xff' + valid[memory_offset + 1:]
        try:
            for reason, contents in (('oversized file', valid + b'\x00'), ('excessive Argon2 memory', invalid_cost)):
                media.write_bytes(contents)
                QTest.keyClicks(popover._password, self.peer_password)
                kdf = Mock(side_effect=RuntimeError('Invalid file reached Argon2'))
                with patch.dict(vars(psk_import_backend), argon2_kdf=kdf):
                    QTest.keyClick(popover._password, Qt.Key.Key_Return)
                kdf.assert_not_called()
                if (receiver._psk_import_popover is not popover or 'Invalid PSK file.' not in popover._status.text()
                        or not media.is_file() or media.read_bytes() != contents or self.import_code_ready()):
                    raise AssertionError(f'Receiver did not safely reject the {reason}')
                check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
                popover._password.clear()
        finally:
            media.write_bytes(valid)

    def interrupt_file_import(self, scenario: str) -> None:
        """Submit valid media while the Receiver worker fails the write or changes the selected keys."""
        receiver = self.window.receiver._conversation_page
        popover  = receiver._psk_import_popover
        backend  = receiver._backend
        media    = self.peer_media
        if popover is None or backend is None or media is None or popover.file_path != str(media):
            raise AssertionError('Receiver did not open the selected PSK file')
        media_path : Path = media
        contact           = backend.contact_list.get_contact_by_address_or_nick(self.peer_address)
        before            = media_path.read_bytes()
        log               = receiver._conversation_state.system_log_messages
        log_length        = len(log)
        publish(self.file(self.side, 'psk_import_interruption'),
                {'phase': scenario, 'profile': contact.profile_pub_key.onion_address,
                 'contact': contact.onion_pub_key.onion_address})

        QTest.keyClicks(popover._password, self.peer_password)
        QTest.keyClick(popover._password, Qt.Key.Key_Return)
        publish(self.file(self.side, 'psk_import_returned'), {'phase': scenario})

        def check_rejected_import() -> None:
            """Require visible failure after Receiver dispatches any queued confirmation or success."""
            if (receiver._psk_import_popover is not popover or not popover.isVisible()
                    or 'Receiver could not save contact PSK. Retry the import.' not in popover._status.text()):
                raise AssertionError('Receiver did not keep the password prompt open with a save error')
            if (not media_path.is_file() or media_path.read_bytes() != before or self.import_code_ready()
                    or any(message.content.startswith('Imported PSKs for ') for message in log[log_length:])):
                raise AssertionError('Receiver reported success or consumed the media after a rejected import')
            check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
            self.controller.finish_command()

        self.later(check_rejected_import)

    def confirm_peer_import(self) -> None:
        """Keep the composer locked after a wrong code, then accept Receiver's authentic import code."""
        if self.check_import_errors:
            tx      = self.window.transmitter._conversation_page
            popover = tx._contact_psk_import_popover
            message = self.controller.contact_confirmation_message()
            if message is None:
                raise AssertionError("Receiver did not show this contact's PSK import confirmation")
            code = message.content.rsplit(':', 1)[1].strip()
            if popover is None or popover._confirmation_code is None:
                raise AssertionError('Source lost the pending PSK confirmation input')
            field = popover._confirmation_code
            reject_overlong_confirmation(field, code)
            QTest.keyClick(field, Qt.Key.Key_Return)
            if (tx._contact_psk_import_popover is not popover or tx.message_input.isEnabled()
                    or tx._psk_import_cleanup_warning_popover is not None):
                raise AssertionError('An oversized PSK confirmation completed import')
            field.selectAll()
            QTest.keyClicks(popover._confirmation_code, '00' if code != '00' else '01')
            if not popover._status.text() or tx.message_input.isEnabled():
                raise AssertionError('An incorrect PSK confirmation unlocked composition or omitted its warning')
            QTest.keyClick(popover._confirmation_code, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        super().confirm_peer_import()

    def acknowledge_cleanup(self) -> None:
        """Show the physical-media destruction warning before allowing the trust-selection step."""
        warning = self.window.transmitter._conversation_page._psk_import_cleanup_warning_popover
        if warning is None or not any(label.text() == PSK_IMPORT_CLEANUP_WARNING_TEXT
                                      for label in warning.findChildren(QLabel)):
            raise AssertionError('PSK confirmation omitted the readable physical-media destruction warning')
        super().acknowledge_cleanup()

    def import_peer_printout(self) -> None:
        """Type the encrypted PSK and password from the exchanged PDF into Receiver."""
        receiver = self.window.receiver._conversation_page
        if self.peer_media is None:
            raise AssertionError('Printed PSK import was unavailable')
        extracted = subprocess.run(['pdftotext', '-raw', str(self.peer_media), '-'],
                                   check=True, capture_output=True, text=True, timeout=PDF_IMPORT_TIMEOUT_SECONDS).stdout
        groups = printable_psk_groups('A' * printable_psk_encoded_length(CompoundFieldLength.PSK_FILE_SIZE))
        values = []
        for identifier, group in groups:
            matches = list(re.finditer(rf'\b{identifier}\s+(?P<value>[A-Z2-7]{{{len(group)}}})\b', extracted))
            if len(matches) != 1:
                raise AssertionError(f'Printed PSK group {identifier} was missing from the PDF')
            values.append(matches[0].group('value'))
        decode_printable_psk(''.join(values))
        view = receiver._printed_psk_import
        if any(isinstance(widget, QFileDialog) and widget.isVisible() for widget in QApplication.topLevelWidgets()):
            raise AssertionError('Printed delivery type opened a file picker')
        if self.check_import_errors and (view._psk_input.printed_psk_text() or view._import_button.isEnabled()):
            raise AssertionError('Printed PSK import did not begin with an empty disabled form')
        for box, value in zip(view._psk_input._fields, values, strict=True):
            QTest.keyClicks(box, value)
        repeated_request = self.controller.expected_value == 'repeat-import'
        if repeated_request:
            self.keep_printed_psk_draft(''.join(values))
            QTest.keyClicks(view._password, self.peer_password[8:])
            self.reject_wrong_printed_psk_padding(values[-1])
        if self.check_import_errors:
            QTest.keyClicks(view._password, 'incorrect-printed-PSK-password')
            QTest.mouseClick(view._import_button, Qt.MouseButton.LeftButton)
            if not view.isVisible() or not view._status.text():
                raise AssertionError('A wrong printed PSK password closed the form or omitted its warning')
            check_psk_delivery_type(self.window, self.peer_address, self.method, pending=True)
            view._password.selectAll()
        if not repeated_request:
            QTest.keyClicks(view._password, self.peer_password)
        if not view._import_button.isEnabled():
            raise AssertionError('Receiver rejected the printed PSK checksum or password')
        QTest.mouseClick(view._import_button, Qt.MouseButton.LeftButton)
        self.wait('Receiver PSK import confirmation code', self.import_code_ready, self.confirm_peer_import)

    def keep_printed_psk_draft(self, encoded: str) -> None:
        """Keep the printed groups and password draft in the same contact’s import form."""
        receiver = self.window.receiver._conversation_page
        view     = receiver._printed_psk_import
        title    = receiver._conversation_title.text()
        draft    = self.peer_password[:8]
        QTest.keyClicks(view._password, draft)
        uid = self.wait_for_import_request()
        if (not view.isVisible() or view._psk_input.printed_psk_text() != encoded or view.password != draft
                or receiver._conversation_state.active_uid != uid or receiver._conversation_title.text() != title
                or self.controller.visible_file_pickers()):
            raise AssertionError('The repeated request changed the contact, printed key, or password draft')

    def reject_wrong_printed_psk_padding(self, final_group: str) -> None:
        """Reject an alternate Base32 spelling, then correct only the final group."""
        view = self.window.receiver._conversation_page._printed_psk_import
        box  = view._psk_input._fields[-1]
        # The printout's final symbol has unused low bits. Flip one without changing the decoded bytes.
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
        alternate = alphabet[alphabet.index(final_group[-1]) ^ 1]
        box.selectAll()
        QTest.keyClicks(box, final_group[:-1] + alternate)
        if (view._import_button.isEnabled() or 'Checksum error' not in view._psk_input._input_status.text()
                or not view.isVisible() or self.import_code_ready()):
            raise AssertionError('Receiver accepted a printed PSK with invalid Base32 padding')
        box.selectAll()
        QTest.keyClicks(box, final_group)

    def send_greeting(self) -> None:
        """Return after local import when the test drives messaging between imports."""
        if self.controller.expected_value == 'import-only':
            self.controller.finish_command()
            return
        super().send_greeting()

    def publish_completion(self) -> None:
        """Require encrypted greetings in both directions before completing the action."""
        publish(self.file(self.side, 'psk_complete'), {'address': self.own_address, 'peer': self.peer_address})
        self.wait('both PSK greetings received',
                  lambda: self.file(self.other, 'psk_complete').exists(), self.controller.finish_command)
