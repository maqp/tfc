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
from types import SimpleNamespace
from typing import cast
from unittest.mock import call, Mock

from src.backend.receiver.key_exchanges.pending_contact import key_ex_add_pending_contact
from src.backend.transmitter.commands.profile_contact import serialize_pending_profile_contact
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import FileReceptionMode, KexStatus, RxCommand
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact, nick_to_contact_pub_key, nick_to_profile_pub_key


TS      = datetime(2026, 9, 21, 12, 45)
PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')
NICK    = Nick('Alice')
CODE    = ConfirmationCode(b'\xa5')


def valid_command() -> SerializedCommand:
    """Build one valid pending-contact command."""
    payload = serialize_pending_profile_contact(PROFILE, CONTACT, NICK)
    return SerializedCommand(RxCommand.ADD_PENDING_CONTACT, payload + CODE.raw_bytes)


class TestPendingContact(unittest.TestCase):
    """Test validation, replacement cleanup, and user feedback."""

    def setUp(self) -> None:
        """Create narrow state stores with explicit default policies."""
        self.contacts = Mock()
        self.contacts.get_contact_by_pub_key.return_value = create_contact(profile_pub_key=PROFILE)
        self.settings = cast(Settings, cast(object, SimpleNamespace(log_messages_by_default       = True,
                                                                    accept_files_by_default       = FileReceptionMode.REJECT_AUTOMATICALLY,
                                                                    show_notifications_by_default = True)))

        self.system_window = Mock()
        self.windows       = Mock(spec=WindowList)
        self.keys          = Mock()
        self.keys.has_keyset.return_value = True

        self.contact_window = Mock()
        self.windows.sys_msg_win = self.system_window
        self.windows.get_or_create_window.return_value = self.contact_window

    def test_invalid_payload_has_no_contact_key_or_message_side_effect(self) -> None:
        """Reject malformed authenticated fields before querying persistent state."""
        command = SerializedCommand(
            RxCommand.ADD_PENDING_CONTACT, valid_command().command_bytes[:-1])

        with self.assertRaises(SoftError) as raised:
            key_ex_add_pending_contact(command, TS, self.windows, self.contacts, self.settings, self.keys)

        self.assertEqual(raised.exception.message,
                         'Error: Received invalid pending contact payload')
        self.contacts.has_onion_pub_key          .assert_not_called()
        self.contacts.add_contact                .assert_not_called()
        self.keys.remove_keyset                  .assert_not_called()
        self.system_window.add_new_system_message.assert_not_called()

    def test_new_contact_installs_pending_metadata_without_key_removal(self) -> None:
        """Add a new scoped contact with zero fingerprints and configured defaults."""
        self.contacts.has_onion_pub_key.return_value = False

        key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings)

        self.contacts.has_onion_pub_key.assert_called_once_with(CONTACT, PROFILE)
        self.contacts.add_contact.assert_called_once()

        contact_key, nick, tx_fp, rx_fp, status, logging, files, notify, profile = self.contacts.add_contact.call_args.args

        self.assertEqual((contact_key, nick, status, logging, files, notify, profile),
                         (CONTACT, NICK, KexStatus.PUB_KEY_PENDING,
                          True, False, True, PROFILE))

        self.assertIsInstance(tx_fp, FingerprintUser)
        self.assertIsInstance(rx_fp, FingerprintContact)

        self.assertEqual(tx_fp.to_bytes(), FingerprintUser.generate_zero_fp().to_bytes())
        self.assertEqual(rx_fp.to_bytes(), FingerprintContact.generate_zero_fp().to_bytes())

        self.keys.remove_keyset.assert_not_called()
        self.system_window.add_new_system_message.assert_called_once_with(
            TS,
            'Added pending contact Alice. '
            'You and your contact need to complete the key exchange first.',
        )

    def test_existing_contact_removes_scoped_keys_before_resetting_metadata(self) -> None:
        """Clear stale keys before moving one profile-owned contact back to pending."""
        events: list[str] = []

        self.contacts.has_onion_pub_key.return_value = True

        self.keys.remove_keyset.side_effect                   = lambda *_args: events.append('remove')
        self.contacts.add_contact.side_effect                 = lambda *_args: events.append('contact')
        self.system_window.add_new_system_message.side_effect = lambda *_args: events.append('message')

        key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings, self.keys)

        self.keys.remove_keyset.assert_called_once_with(CONTACT, PROFILE)
        self.assertEqual(events, ['remove', 'contact', 'message'])
        self.system_window.add_new_system_message.assert_called_once_with(
            TS,
            'Set contact Alice back to pending key exchange. '
            'You and your contact need to complete the key exchange first.',
        )

    def test_existing_contact_without_key_store_still_resets_metadata(self) -> None:
        """Support callers that do not own the symmetric-key database."""
        self.contacts.has_onion_pub_key.return_value = True

        key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings)

        self.contacts.add_contact.assert_called_once()
        self.system_window.add_new_system_message.assert_called_once()

    def test_contact_without_keys_stages_both_databases_before_reporting_success(self) -> None:
        """Stage unchanged keys alongside new or existing pending-contact metadata."""
        for contact_exists in (False, True):
            with self.subTest(contact_exists=contact_exists):
                self.contacts.reset_mock()
                self.keys.reset_mock()
                self.system_window.reset_mock()

                self.contacts.has_onion_pub_key.return_value = contact_exists
                self.keys.has_keyset.return_value            = False

                events: list[str] = []

                migration = self.contacts.begin_key_exchange.return_value

                self.keys.store_keys.side_effect                      = lambda: events.append('keys')
                self.contacts.add_contact.side_effect                 = lambda *_args: events.append('contact')
                migration.commit_contact_keys.side_effect             = lambda: events.append('commit')
                migration.complete.side_effect                        = lambda _verify: events.append('complete')
                self.system_window.add_new_system_message.side_effect = lambda *_args: events.append('message')

                key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings, self.keys)

                self.keys.begin_key_exchange.assert_called_once_with(migration)
                self.keys.store_keys.assert_called_once_with()
                self.keys.remove_keyset.assert_not_called()
                self.contacts.add_contact.assert_called_once()
                migration.complete.assert_called_once_with(self.keys.verify_rekeyed_database)
                self.contacts.end_key_exchange.assert_called_once_with()
                self.keys.end_key_exchange.assert_called_once_with()
                self.assertEqual(events, ['keys', 'contact', 'commit', 'complete', 'message'])

    def test_receiver_confirmation_replaces_old_code_in_the_profile_scoped_conversation(self) -> None:
        """Publish the received code to its contact and select its owning profile."""
        self.contacts.has_onion_pub_key.return_value = False
        queues = Mock(spec=RxQueue, receiver_profile_selection=Mock())
        key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings,
                                   queues=queues)

        window_uid = WindowUID.for_profile_contact(PROFILE, CONTACT)
        self.contacts.get_contact_by_pub_key.assert_called_once_with(CONTACT, PROFILE)
        self.windows.get_or_create_window.assert_called_once_with(window_uid)
        self.assertEqual(self.contact_window.mock_calls,
                         [call.clear_confirmation_code(),
                          call.add_new_system_message(TS, 'Confirmation code (to Transmitter): a5')])
        queues.receiver_profile_selection.put.assert_called_once_with(PROFILE.public_bytes_raw)
        self.windows.set_active_rx_window.assert_called_once_with(window_uid)

    def test_metadata_storage_failure_never_displays_or_selects_a_confirmation(self) -> None:
        """Keep Receiver feedback silent when storing pending-contact metadata fails."""
        self.contacts.has_onion_pub_key.return_value = False
        self.contacts.add_contact.side_effect = OSError('Contact database unavailable')
        queues = Mock(spec=RxQueue, receiver_profile_selection=Mock())
        with self.assertRaisesRegex(OSError, 'Contact database unavailable'):
            key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings,
                                       self.keys, queues)
        self.keys.store_keys.assert_called_once_with()
        self.contacts.end_key_exchange.assert_called_once_with()
        self.keys.end_key_exchange.assert_called_once_with()
        self.system_window.add_new_system_message.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()
        self.windows.set_active_rx_window.assert_not_called()
        queues.receiver_profile_selection.put.assert_not_called()

    def test_database_pair_completion_failure_never_reports_pending_contact_success(self) -> None:
        """Wait for staged contact/key recovery to finish before publishing any confirmation."""
        self.contacts.has_onion_pub_key.return_value = True
        self.keys.has_keyset.return_value = True
        migration = self.contacts.begin_key_exchange.return_value
        migration.complete.side_effect = RuntimeError('Key database verification failed')
        queues = Mock(spec=RxQueue, receiver_profile_selection=Mock())
        with self.assertRaisesRegex(RuntimeError, 'Key database verification failed'):
            key_ex_add_pending_contact(valid_command(), TS, self.windows, self.contacts, self.settings,
                                       self.keys, queues)
        self.keys.remove_keyset.assert_called_once_with(CONTACT, PROFILE)
        migration.commit_contact_keys.assert_called_once_with()
        migration.complete.assert_called_once_with(self.keys.verify_rekeyed_database)
        self.contacts.end_key_exchange.assert_called_once_with()
        self.keys.end_key_exchange.assert_called_once_with()
        self.system_window.add_new_system_message.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()
        self.windows.set_active_rx_window.assert_not_called()
        queues.receiver_profile_selection.put.assert_not_called()


if __name__ == '__main__':
    unittest.main()
