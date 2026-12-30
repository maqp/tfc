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

import unittest

from datetime import datetime
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay, MessageLogBackend
from src.backend.transmitter.commands.management.manage_profiles import ProfileManagementBackend
from src.backend.transmitter.commands.management.manage_window import WindowManagementBackend
from src.backend.transmitter.commands.security.change_master_key import (
    MasterKeyManagementBackend,
    wait_for_key_db_ack,
    wait_for_key_db_halt,
    wait_for_log_writer_halt,
)
from src.backend.transmitter.key_exchanges.pre_shared_key import PreSharedKeyBackend, PSKContactAddDisplay
from src.backend.transmitter.process_control import ProcessControlBackend
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import ValidationError
from src.common.gateway.gateway import Gateway
from src.common.queues import TxQueue
from src.common.statics import KexStatus, RxCommand
from src.common.types_custom import IntAutoLockTimeout
from src.database.db_contacts import ContactList
from src.database.db_emoji_favorites import EmojiFavorites
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_onion import OnionService
from src.database.db_pending_keys import PendingKeys
from src.database.db_scheduled_messages import ScheduledMessages
from src.database.db_settings import Settings
from src.database.rekeying import RekeyingError
from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


class TestTransmitterBackend(unittest.TestCase):
    """Verify the GUI composition adapter while isolating protocol and database operations."""

    def setUp(self) -> None:
        """Compose a real adapter and selection using mock persistence/process dependencies."""
        self.contacts = Mock(spec=ContactList)
        self.groups = Mock(spec=GroupList)
        self.backend = TransmitterBackend(queues          = Mock(spec=TxQueue),
                                          settings        = Mock(spec=Settings),
                                          gateway         = Mock(spec=Gateway),
                                          contact_list    = self.contacts,
                                          key_store       = Mock(spec=KeyStore),
                                          local_key_db    = Mock(spec=LocalKeyDB),
                                          group_list      = self.groups,
                                          window          = TxWindow(self.contacts, self.groups),
                                          message_log     = Mock(spec=MessageLog),
                                          pending_keys    = Mock(spec=PendingKeys),
                                          emoji_favorites = Mock(spec=EmojiFavorites),
                                          scheduled_messages = Mock(spec=ScheduledMessages),
                                          master_key      = Mock(spec=MasterKey),
                                          onion_service   = Mock(spec=OnionService),
                                          process_list    = [])
        self.alice = create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Authoritative state projection                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_session_defaults_and_properties_follow_backend_stores(self) -> None:
        """Expose database verdicts without inferring delivery from an address or pending GUI state."""
        self.assertIsNone(self.backend._pending_local_key_exchange)
        self.assertIsNone(self.backend._pending_relay_setup)
        self.assertIsNone(self.backend._pending_mlkem1024x448)
        self.assertIsNone(self.backend._pending_psk)
        self.assertEqual(self.backend._reported_dead_processes, set())
        self.assertFalse(self.backend._packet_tracking_history_cleared)
        self.assertEqual(self.backend._relay_setup_accent_color, ACCENT)
        for installed, delivered in ((False, True), (True, False)):
            with self.subTest(installed=installed, delivered=delivered):
                cast(Mock, self.backend.local_key_db).has_keyset = installed
                cast(Mock, self.backend.onion_service).is_delivered = delivered
                cast(Mock, self.backend.onion_service).onion_addr_user = self.alice.profile_pub_key.onion_address
                self.assertIs(self.backend.has_local_key, installed)
                self.assertIs(self.backend.is_onion_service_delivered, delivered)
                self.assertEqual(self.backend.onion_address, self.alice.profile_pub_key.onion_address)

    def test_disabled_auto_lock_never_expires(self) -> None:
        """Keep the default disabled even after an arbitrarily long idle period."""
        self.backend.settings.auto_lock_timeout = IntAutoLockTimeout(0)
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.monotonic', return_value=1e12):
            self.assertFalse(self.backend.auto_lock_due())

    def test_auto_lock_expires_at_the_deadline_and_restarts_after_local_input(self) -> None:
        """Start on enable, preserve the deadline while polling, and restart on input."""
        self.backend.settings.auto_lock_timeout = IntAutoLockTimeout(60)
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.monotonic', return_value=100.0) as clock:
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 159.0
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 160.0
            self.assertTrue(self.backend.auto_lock_due())
            self.backend.note_user_activity()
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 219.0
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 220.0
            self.assertTrue(self.backend.auto_lock_due())

    def test_timeout_changes_disable_and_reenable_the_timer_with_fresh_deadlines(self) -> None:
        """Restart after edits and reenabling instead of retaining an expired deadline."""
        self.backend.settings.auto_lock_timeout = IntAutoLockTimeout(60)
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.monotonic', return_value=100.0) as clock:
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 160.0
            self.assertTrue(self.backend.auto_lock_due())
            self.backend.settings.auto_lock_timeout = IntAutoLockTimeout(120)
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 279.0
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 280.0
            self.assertTrue(self.backend.auto_lock_due())
            self.backend.settings.auto_lock_timeout = IntAutoLockTimeout(0)
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value = 1e12
            self.assertFalse(self.backend.auto_lock_due())
            self.backend.settings.auto_lock_timeout = IntAutoLockTimeout(60)
            self.assertFalse(self.backend.auto_lock_due())
            clock.return_value += 60.0
            self.assertTrue(self.backend.auto_lock_due())

    def test_favorite_changes_persist_only_membership_changes_and_return_saved_status(self) -> None:
        """Skip redundant writes and report whether the emoji is in the saved list."""
        store = cast(Mock, self.backend.emoji_favorites)
        store.get_favorites.return_value = ['👍🏽', '😀']
        self.assertEqual(self.backend.get_emoji_favorites(), ['👍🏽', '😀'])
        cases: tuple[tuple[list[str], bool, O[list[str]], list[str]], ...] = (
            ([], True, ['😀'], ['😀']), (['😀'], True, None, ['😀']),
            (['👍🏽', '😀'], False, ['👍🏽'], ['👍🏽']), ([], False, None, []),
            ([], True, ['😀'], []),
        )
        for initial, favorite, expected_write, saved in cases:
            with self.subTest(initial=initial, favorite=favorite, saved=saved):
                store.reset_mock()
                store.get_favorites.side_effect = [initial.copy(), saved.copy()]
                self.assertIs(self.backend.set_emoji_favorite('😀', favorite), '😀' in saved)
                if expected_write is None:
                    store.set_favorites.assert_not_called()
                else:
                    store.set_favorites.assert_called_once_with(expected_write)

    def test_favorite_moves_preserve_membership_and_reject_invalid_positions(self) -> None:
        """Persist real order changes while leaving no-op and invalid requests unwritten."""
        store = cast(Mock, self.backend.emoji_favorites)
        initial = ['😀', '👍🏽', '😍']
        for emoji, index, expected in (('😍', 0, ['😍', '😀', '👍🏽']),
                                       ('😀', 2, ['👍🏽', '😍', '😀']), ('👍🏽', 1, None)):
            with self.subTest(emoji=emoji, index=index):
                store.reset_mock()
                store.get_favorites.return_value = initial.copy()
                self.backend.move_emoji_favorite(emoji, index)
                if expected is None:
                    store.set_favorites.assert_not_called()
                else:
                    store.set_favorites.assert_called_once_with(expected)
        for emoji, index in (('👀', 0), ('😀', -1), ('😀', len(initial))):
            with self.subTest(emoji=emoji, index=index):
                store.reset_mock()
                store.get_favorites.return_value = initial.copy()
                with self.assertRaisesRegex(ValidationError, 'Invalid emoji favorite move'):
                    self.backend.move_emoji_favorite(emoji, index)
                store.set_favorites.assert_not_called()
                self.assertEqual(store.get_favorites.return_value, initial)

    def test_favorite_database_failure_raises_an_error_before_confirming_success(self) -> None:
        """Let the GUI report failed persistence instead of returning a guessed favorite state."""
        store = cast(Mock, self.backend.emoji_favorites)
        store.get_favorites.side_effect = lambda: ['😀', '👍🏽']
        store.set_favorites.side_effect = OSError('favorites write failed')
        with self.assertRaisesRegex(OSError, 'favorites write failed'):
            self.backend.set_emoji_favorite('😍', True)
        with self.assertRaisesRegex(OSError, 'favorites write failed'):
            self.backend.move_emoji_favorite('👍🏽', 0)

    def test_psk_import_replaces_only_the_same_profile_contact(self) -> None:
        """A shared peer key in another profile cannot replace the currently browsed contact."""
        selected_contacts = ((None, False), (create_contact('Bob'), False),
                             (create_contact(profile_name='Family'), False), (create_contact(), True))
        for selected, replace_selection in selected_contacts:
            with self.subTest(selected=selected):
                self.backend.window.contact = selected
                with patch.object(PreSharedKeyBackend, 'confirm_receiver_psk_import', return_value=self.alice) as confirm:
                    result = self.backend.complete_receiver_psk_import(self.alice.onion_address, 'AF')
                confirm.assert_called_once_with(self.alice.onion_address, 'AF')
                self.assertEqual(result, contact_display_from_contact(self.alice))
                self.assertIs(self.backend.window.contact, self.alice if replace_selection else selected)

    def test_incomplete_or_failed_psk_import_preserves_selection(self) -> None:
        """Do not manufacture contact state from an unconfirmed or failed import."""
        self.backend.window.contact = self.alice
        with patch.object(PreSharedKeyBackend, 'confirm_receiver_psk_import', return_value=None):
            self.assertIsNone(self.backend.complete_receiver_psk_import(self.alice.onion_address, '00'))
        self.assertIs(self.backend.window.contact, self.alice)
        with patch.object(PreSharedKeyBackend, 'confirm_receiver_psk_import', side_effect=OSError('Queue unavailable')):
            with self.assertRaisesRegex(OSError, 'Queue unavailable'):
                self.backend.complete_receiver_psk_import(self.alice.onion_address, 'AF')
        self.assertIs(self.backend.window.contact, self.alice)

    def test_psk_import_does_not_queue_when_sender_synchronization_fails(self) -> None:
        """Report a sender synchronization failure before requesting Receiver import."""
        self.contacts.get_list_of_contacts.return_value = [self.alice]
        cast(Mock, self.backend.settings).traffic_masking = False
        cast(Mock, self.backend.onion_service).profiles = Mock(active_profile_pub_key=self.alice.profile_pub_key)
        with patch.object(ProfileManagementBackend, '_synchronized_key_store',
                          side_effect=RuntimeError('Timed out waiting for KeyStore synchronization.')) as synchronize, \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command') as queue_command:
            with self.assertRaisesRegex(RuntimeError, 'Timed out waiting for KeyStore synchronization'):
                self.backend.queue_receiver_psk_import(self.alice.onion_address)

        synchronize.assert_called_once_with()
        queue_command.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend operation bindings                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_pending_migration_selection_reopens_confirmation_without_selecting_old_receiver_window(self) -> None:
        """Resume the exact profile's migration while retaining its confirmation code."""
        self.contacts.get_contact_by_address_or_nick.return_value = self.alice
        code       = ConfirmationCodeMigration.from_hex('0af')
        display    = contact_display_from_contact(self.alice)

        self.alice.set_migration(create_contact(profile_name='Home').profile_pub_key,
                                 ConfirmationCodeMigration.from_hex('0ab'), code)
        for queue_receiver in (None, True):
            with self.subTest(queue_receiver=queue_receiver), \
                    patch.object(WindowManagementBackend, 'select_contact', return_value=display) as select, \
                    patch.object(ProfileManagementBackend, 'resend_contact_migration') as resend:
                self.assertIs(self.backend.select_contact(self.alice.onion_address, queue_receiver=queue_receiver),
                              display)
                select.assert_called_once_with(self.backend, self.alice.onion_address, queue_receiver=False)
                resend.assert_called_once_with(self.alice.profile_pub_key, self.alice.onion_pub_key)
                self.assertIs(self.alice.receiver_migration_code, code)

    def test_ordinary_selection_preserves_receiver_policy_and_ignores_other_profiles_migration(self) -> None:
        """Keep another profile's pending migration separate and honor explicit local selection."""
        other = create_contact(profile_name='Family')
        other.set_migration(self.alice.profile_pub_key, ConfirmationCodeMigration.from_hex('0ab'),
                            ConfirmationCodeMigration.from_hex('0af'))
        self.contacts.get_contact_by_address_or_nick.return_value = self.alice
        display = contact_display_from_contact(self.alice)
        for queue_receiver in (None, True, False):
            with self.subTest(queue_receiver=queue_receiver), \
                    patch.object(WindowManagementBackend, 'select_contact', return_value=display) as select, \
                    patch.object(ProfileManagementBackend, 'resend_contact_migration') as resend:
                self.assertIs(self.backend.select_contact(self.alice.onion_address, queue_receiver=queue_receiver),
                              display)
                select.assert_called_once_with(self.backend, self.alice.onion_address, queue_receiver=queue_receiver)
                resend.assert_not_called()
        self.alice.set_migration(other.profile_pub_key, ConfirmationCodeMigration.from_hex('0ab'),
                                 ConfirmationCodeMigration.from_hex('0af'))
        with patch.object(WindowManagementBackend, 'select_contact', return_value=display) as select, \
                patch.object(ProfileManagementBackend, 'resend_contact_migration') as resend:
            self.assertIs(self.backend.select_contact(self.alice.onion_address, queue_receiver=False), display)
            select.assert_called_once_with(self.backend, self.alice.onion_address, queue_receiver=False)
            resend.assert_not_called()

    def test_password_change_forwards_exact_secrets_progress_and_rekey_dependencies(self) -> None:
        """Preserve passwords verbatim and bind the explicit store and acknowledgement seams."""
        progress = Mock()
        with patch.object(MasterKeyManagementBackend, '_change_transmitter_master_password') as change:
            self.backend.change_transmitter_master_password(' old ', ' new ', progress)
        change.assert_called_once_with(
            self.backend, ' old ', ' new ', progress,
            key_store_factory=KeyStore, local_key_db_factory=LocalKeyDB,
            wait_key_store_halt=wait_for_key_db_halt, wait_log_writer_halt=wait_for_log_writer_halt,
            wait_key_store_update=wait_for_key_db_ack)
        progress.assert_not_called()

    def test_rekeying_failure_stops_workers_before_raising_restart_error(self) -> None:
        """Retire suspended workers and preserve the original rekey failure for the GUI."""
        error = RekeyingError('Database rekeying requires a session restart.')
        with patch.object(MasterKeyManagementBackend, '_change_transmitter_master_password', side_effect=error), \
                patch.object(ProcessControlBackend, 'stop_processes') as stop:
            with self.assertRaises(RekeyingError) as raised:
                self.backend.change_transmitter_master_password(' old ', ' new ')
            stop.assert_called_once_with()
        self.assertIs(raised.exception, error)

    def test_password_validation_raises_original_error_and_keeps_workers_running(self) -> None:
        """Keep the session running when rekeying has not suspended its workers."""
        error = ValidationError('Invalid current password.')
        with patch.object(MasterKeyManagementBackend, '_change_transmitter_master_password', side_effect=error), \
                patch.object(ProcessControlBackend, 'stop_processes') as stop:
            with self.assertRaises(ValidationError) as raised:
                self.backend.change_transmitter_master_password('wrong', ' new ')
            stop.assert_not_called()
        self.assertIs(raised.exception, error)

    def test_history_load_opens_database_with_authenticated_key_and_exact_selection(self) -> None:
        """Pass the profile-scoped log target and requested count to the log backend unchanged."""
        selection = MessageLogSelection.for_contact(self.alice)
        rows = (MessageHistoryDisplay(datetime(2026, 10, 2), 'Alice', 'History', False),)
        log_database = Mock(spec=MessageLog)
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.MessageLog', return_value=log_database) as database, \
                patch.object(MessageLogBackend, 'load_local_message_history_from', return_value=rows) as load:
            result = self.backend._load_local_message_history(selection, 17)
        database.assert_called_once_with(self.backend.master_key, self.backend.settings)
        load.assert_called_once_with(self.backend, log_database, selection, 17, since=None)
        self.assertIs(result, rows)

    def test_empty_local_history_preserves_an_empty_gui_result(self) -> None:
        """An authenticated database with no matching rows returns an empty immutable GUI history."""
        selection = MessageLogSelection.for_system_messages()
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.MessageLog') as database:
            database.return_value.collect_logs.return_value = ({}, None)
            self.assertEqual(self.backend._load_local_message_history(selection, 0), ())

    def test_exit_and_wipe_bind_current_dependencies_with_backend_confirmation_disabled(self) -> None:
        """Delegate exit and wipe requests once and let the GUI confirm wipes."""
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.exit_tfc') as exit_program, \
                patch('src.gui.transmitter.backend_and_state.transmitter_backend.wipe') as wipe:
            self.backend.request_exit()
            exit_program.assert_called_once_with(self.backend.settings, self.backend.queues, self.backend.gateway)
            wipe.assert_not_called()
            self.backend.request_wipe()
            wipe.assert_called_once_with(self.backend.settings, self.backend.queues, self.backend.gateway, confirm=False)

    def test_psk_export_forwards_captured_draft_password_and_optional_destination(self) -> None:
        """Preserve backend export results and distinguish printed from directory export."""
        display = PSKContactAddDisplay('Alice', self.alice.profile_pub_key.onion_address,
                                       self.alice.onion_address, '/selected/export.psk')
        for directory in (None, '/selected'):
            with self.subTest(directory=directory):
                with patch.object(PreSharedKeyBackend, '_begin_psk_contact_add', return_value=display) as begin:
                    result = self.backend.begin_psk_contact_add(self.alice.onion_address, ' Alice ', ' secret ', directory)
                begin.assert_called_once_with(self.alice.onion_address, ' Alice ', ' secret ', directory)
                self.assertIs(result, display)

    def test_settings_queue_forwards_typed_command_unchanged(self) -> None:
        """Queue the exact serialized settings command through the Transmitter-owned boundary."""
        command = SerializedCommand(RxCommand.CH_SETTING, b'notifications\x00False')
        with patch('src.gui.transmitter.backend_and_state.transmitter_backend.queue_command') as queue_command:
            self.backend._queue_settings_command(command)
        queue_command.assert_called_once_with(self.backend.settings, self.backend.queues, command)


if __name__ == '__main__':
    unittest.main()
