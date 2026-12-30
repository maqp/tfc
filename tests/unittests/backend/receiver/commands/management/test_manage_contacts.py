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

import queue
import unittest

from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import call, MagicMock, Mock, patch

from src.backend.receiver.commands.management.manage_contacts import change_contact_address, change_nick, delete_contact, migrate_contact
from src.backend.transmitter.commands.profile_contact import (
    serialize_contact_address_change,
    serialize_contact_migration,
    serialize_profile_contact_identity,
    serialize_profile_contact_rename,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import Origin, RxCommand, WindowType
from src.common.types_custom import BoolIsWhisperedMessage
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.datagrams.tx_rp.migration_request import MigrationRequestRecord
from src.gui.receiver.backend_and_state.window_state import Message, WindowList
from tests.factories import create_contact, nick_to_contact_pub_key, nick_to_profile_pub_key


class ContactStore:
    """Provide profile-scoped lookup and record persistent contact changes."""

    def __init__(self, *contacts: Any) -> None:
        self.contacts = {(contact.profile_pub_key, contact.onion_pub_key): contact for contact in contacts}
        self.stores   = 0
        self.removals: list[tuple[Any, Any]] = []

    def get_contact_by_pub_key(self, contact_pub_key: Any, profile_pub_key: Any) -> Any:
        """Return the contact belonging to the selected local profile."""
        return self.contacts[(profile_pub_key, contact_pub_key)]

    def remove_contact(self, contact_pub_key: Any, profile_pub_key: Any) -> None:
        """Remove and record one profile-owned contact."""
        self.removals.append((contact_pub_key, profile_pub_key))
        del self.contacts[(profile_pub_key, contact_pub_key)]

    def store_contacts(self) -> None:
        """Record a database rewrite."""
        self.stores += 1


class GroupRecord:
    """Record contact removals for one profile-owned group."""

    def __init__(self, profile_pub_key: Any, removes_member: bool) -> None:
        self.profile_pub_key = profile_pub_key
        self.removes_member  = removes_member
        self.calls: list[list[Any]] = []

    def remove_members(self, members: list[Any]) -> bool:
        """Record the requested members and report whether membership changed."""
        self.calls.append(members)
        return self.removes_member


class TestDeleteContact(unittest.TestCase):
    """Test profile-scoped deletion and its protected side effects."""

    def setUp(self) -> None:
        """Create deterministic local and remote identities."""
        self.ts      = datetime(2026, 9, 20, 12, 30)
        self.profile = nick_to_profile_pub_key('Work')
        self.contact = create_contact()
        self.command = SerializedCommand(RxCommand.REMOVE_CONTACT,
                                         serialize_profile_contact_identity(self.profile, self.contact.onion_pub_key))

    def test_invalid_scope_prevents_key_and_contact_mutation(self) -> None:
        """Reject malformed identity framing before deleting protected state."""
        keys     = SimpleNamespace(remove_keyset=Mock())
        contacts = ContactStore(self.contact)

        with self.assertRaisesRegex(SoftError, 'invalid contact profile scope'):
            delete_contact(SerializedCommand(RxCommand.REMOVE_CONTACT, b'invalid'),
                           self.ts,
                           cast(WindowList, object()),
                           cast(ContactList, cast(object, contacts)),
                           cast(GroupList, cast(object, ())),
                           cast(Settings, object()),
                           cast(MasterKey, object()),
                           cast(KeyStore, cast(object, keys)))

        keys.remove_keyset.assert_not_called()
        self.assertEqual(tuple(contacts.contacts.values()), (self.contact,))

    def test_unknown_contact_reports_address_after_removing_stale_keyset(self) -> None:
        """Remove a stale keyset but leave all other state untouched for an unknown contact."""
        keys       = SimpleNamespace(remove_keyset=Mock())
        windows    = SimpleNamespace(remove_window=Mock())
        empty_list = ContactStore()

        with self.assertRaisesRegex(SoftError, self.contact.onion_pub_key.short_address):
            delete_contact(self.command,
                           self.ts,
                           cast(WindowList, cast(object, windows)),
                           cast(ContactList, cast(object, empty_list)),
                           cast(GroupList, cast(object, ())),
                           cast(Settings, object()),
                           cast(MasterKey, object()),
                           cast(KeyStore, cast(object, keys)))

        keys.remove_keyset.assert_called_once_with(self.contact.onion_pub_key, self.profile)
        windows.remove_window.assert_not_called()

    @patch('src.backend.receiver.commands.management.manage_contacts.MessageLog')
    def test_deletion_removes_only_matching_profile_state_and_logs(self, message_log: Mock) -> None:
        """Delete the exact contact, its window, memberships, keyset, and scoped logs."""
        other_profile = nick_to_profile_pub_key('Cypherpunks')
        matching      = GroupRecord(self.profile, True)
        unchanged     = GroupRecord(other_profile, True)
        contacts      = ContactStore(self.contact)
        keys          = SimpleNamespace(remove_keyset=Mock())
        system_window = SimpleNamespace(add_new_system_message=Mock())
        windows       = SimpleNamespace(remove_window=Mock(), sys_msg_win=system_window)
        settings      = object()
        master_key    = object()

        delete_contact(self.command,
                       self.ts,
                       cast(WindowList, cast(object, windows)),
                       cast(ContactList, cast(object, contacts)),
                       cast(GroupList, cast(object, (matching, unchanged))),
                       cast(Settings, settings),
                       cast(MasterKey, master_key),
                       cast(KeyStore, cast(object, keys)))

        keys.remove_keyset.assert_called_once_with(self.contact.onion_pub_key, self.profile)
        windows.remove_window.assert_called_once_with(WindowUID.for_contact(self.contact))
        self.assertEqual(matching.calls, [[self.contact.onion_pub_key]])
        self.assertEqual(unchanged.calls, [])
        self.assertEqual(contacts.removals, [(self.contact.onion_pub_key, self.profile)])
        self.assertEqual(contacts.contacts, {})

        system_window.add_new_system_message.assert_called_once_with(
            self.ts,
            f'Removed Alice ({self.contact.onion_pub_key.short_address}) from contacts and groups.')

        selector = self.profile.public_bytes_raw + self.contact.onion_pub_key.public_bytes_raw
        message_log.assert_called_once_with(master_key, settings)
        message_log.return_value.remove_logs.assert_called_once_with(contacts, (matching, unchanged), selector)

    @patch('src.backend.receiver.commands.management.manage_contacts.MessageLog')
    def test_deletion_preserves_groups_without_the_contact(self, message_log: Mock) -> None:
        """Report contact-only removal when no group membership changes."""
        group    = GroupRecord(self.profile, False)
        contacts = ContactStore(self.contact)
        windows  = SimpleNamespace(remove_window=Mock(),
                                   sys_msg_win=SimpleNamespace(add_new_system_message=Mock()))

        delete_contact(self.command,
                       self.ts,
                       cast(WindowList, cast(object, windows)),
                       cast(ContactList, cast(object, contacts)),
                       cast(GroupList, cast(object, (group,))),
                       cast(Settings, object()),
                       cast(MasterKey, object()),
                       cast(KeyStore, cast(object, SimpleNamespace(remove_keyset=Mock()))))

        self.assertEqual(group.calls, [[self.contact.onion_pub_key]])
        self.assertEqual(contacts.contacts, {})
        windows.sys_msg_win.add_new_system_message.assert_called_once_with(
            self.ts,
            f'Removed Alice ({self.contact.onion_pub_key.short_address}) from contacts.')
        selector = self.profile.public_bytes_raw + self.contact.onion_pub_key.public_bytes_raw
        message_log.return_value.remove_logs.assert_called_once_with(contacts, (group,), selector)


class TestChangeNick(unittest.TestCase):
    """Test validated, profile-scoped contact renaming."""

    def setUp(self) -> None:
        """Create one contact and its rename command."""
        self.ts      = datetime(2026, 9, 20, 12, 30)
        self.profile = nick_to_profile_pub_key('Work')
        self.contact = create_contact()
        self.command = SerializedCommand(
            RxCommand.CH_NICKNAME,
            serialize_profile_contact_rename(self.profile, self.contact.onion_pub_key, Nick('4Alice')))

    def test_invalid_payload_and_unknown_contact_do_not_persist(self) -> None:
        """Reject malformed or absent targets without rewriting the contact database."""
        contacts = ContactStore(self.contact)
        windows  = SimpleNamespace(get_or_create_window=Mock())

        contact_list = cast(ContactList, cast(object, contacts))
        window_list  = cast(WindowList, cast(object, windows))

        with self.assertRaisesRegex(SoftError, 'invalid contact rename payload'):
            change_nick(SerializedCommand(RxCommand.CH_NICKNAME, b'invalid'),
                        self.ts, window_list, contact_list)
        self.assertEqual(contacts.stores, 0)
        windows.get_or_create_window.assert_not_called()

        missing = nick_to_contact_pub_key('Bob')
        command = SerializedCommand(
            RxCommand.CH_NICKNAME,
            serialize_profile_contact_rename(self.profile, missing, Nick('4Bob')))
        with self.assertRaisesRegex(SoftError, missing.short_address):
            change_nick(command, self.ts, window_list, contact_list)
        self.assertEqual(contacts.stores, 0)

    def test_rename_persists_and_redraws_only_contact_windows(self) -> None:
        """Persist the nickname and redraw a selected contact conversation only."""
        for window_type, redraw_count in ((WindowType.CONTACT, 1), (WindowType.GROUP, 0)):
            with self.subTest(window_type=window_type):
                contact       = create_contact()
                contacts      = ContactStore(contact)
                window        = SimpleNamespace(window_type=window_type, mark_read=Mock())
                system_window = SimpleNamespace(add_new_system_message=Mock())
                windows       = SimpleNamespace(get_or_create_window=Mock(return_value=window),
                                                sys_msg_win=system_window)

                change_nick(self.command, self.ts,
                            cast(WindowList, cast(object, windows)), cast(ContactList, cast(object, contacts)))

                self.assertEqual(contact.nick, Nick('4Alice'))
                self.assertEqual(contacts.stores, 1)

                windows.get_or_create_window.assert_called_once_with(WindowUID.for_contact(contact))

                self.assertEqual(window.mark_read.call_count, redraw_count)

                system_window.add_new_system_message.assert_called_once_with(
                    self.ts,
                    f"Changed address '{contact.onion_pub_key.short_address}' nick to '4Alice'.")


class ContactMoveTestCase(unittest.TestCase):
    """Provide real contact ownership with isolated storage, key, and window effects."""

    def setUp(self) -> None:
        """Create two profiles, one stored contact, and deterministic delivery queues."""
        self.ts          = datetime(2026, 9, 20, 12, 30)
        self.profile     = nick_to_profile_pub_key('Work')
        self.new_profile = nick_to_profile_pub_key('Home')
        self.new_address = nick_to_contact_pub_key('New Alice')
        self.code        = ConfirmationCode.from_hex('ab')

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Mock(path_to_db=str(Path(directory.name) / 'contacts'))
        profiles      = Mock(active_profile_pub_key=self.profile)
        profiles.profile_pub_keys.return_value = (self.profile, self.new_profile)
        settings = Mock(spec=Settings,
                        max_number_of_contacts              = 4,
                        new_message_notify_preview           = True,
                        respect_whisper_msg_by_default       = True,
                        respect_self_destruct_msg_by_default = True,
                        del_msg_on_request                  = True)
        self.contact_list = ContactList(cast(MasterKey, Mock(spec=MasterKey)),
                                        cast(Settings, settings), profiles, self.database)
        self.contact = self.add_contact(create_contact())
        self.old_address = self.contact.onion_pub_key
        self.old_uid     = WindowUID.for_contact(self.contact)
        self.contacts    = Mock(spec=ContactList, wraps=self.contact_list)

        self.key_identities: set[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]] = {
            (self.profile, self.old_address)}
        self.keys = Mock(spec=KeyStore)
        self.message_log = Mock(spec=MessageLog)
        self.keys.has_keyset.side_effect = self.has_keys
        self.groups = MagicMock(spec=GroupList)
        self.groups.__iter__.return_value = ()
        self.groups.get_groups_for_profile.return_value = ()
        self.window = MagicMock(window_uid=self.old_uid)
        self.window.__iter__.return_value = iter(())
        self.windows = Mock(spec=WindowList)
        self.windows.get_or_create_window.return_value = self.window
        self.windows.sys_msg_win = Mock()
        with patch('src.common.queues.Queue', queue.Queue):
            self.queues = RxQueue()
        self.database.reset_mock()

    def add_contact(self, contact: Contact) -> Contact:
        """Install a real contact through the database's public API."""
        self.contact_list.add_contact(contact.onion_pub_key, contact.nick,
                                      contact.tx_fingerprint, contact.rx_fingerprint, contact.kex_status,
                                      contact.log_messages, contact.file_reception, contact.notifications,
                                      contact.profile_pub_key)
        return self.contact_list.get_contact_by_pub_key(contact.onion_pub_key, contact.profile_pub_key)

    def has_keys(self, address: OnionPublicKeyContact, profile: OnionPublicKeyProfile) -> bool:
        """Return the configured profile-scoped key availability."""
        return (profile, address) in self.key_identities

    def assert_no_confirmation(self) -> None:
        """Require failed commands to leave delivery feedback and selection untouched."""
        self.window.clear_confirmation_code.assert_not_called()
        self.window.add_new_system_message.assert_not_called()
        self.windows.sys_msg_win.add_new_system_message.assert_not_called()
        self.windows.set_active_rx_window.assert_not_called()
        self.window.queue_gui_message.assert_not_called()
        self.assertTrue(self.queues.receiver_conversation_moves.empty())
        self.assertTrue(self.queues.receiver_confirmation_code_clears.empty())
        self.assertTrue(self.queues.receiver_profile_selection.empty())


class TestChangeContactAddress(ContactMoveTestCase):
    """Test account replacement, repeated delivery, and collision protections."""

    def setUp(self) -> None:
        """Prepare an authenticated command addressed to the original profile."""
        super().setUp()
        self.command = self.address_command(self.old_address, self.new_address)

    def address_command(self, old: OnionPublicKeyContact, new: OnionPublicKeyContact) -> SerializedCommand:
        """Serialize an account change using the normal Transmitter wire format."""
        return SerializedCommand(RxCommand.CH_CONTACT_ACCOUNT,
                                 serialize_contact_address_change(self.profile, old, new, self.code))

    def run_command(self, command: O[SerializedCommand] = None) -> None:
        """Deliver one account-change command with this fixture's dependencies."""
        change_contact_address(self.command if command is None else command, self.ts,
                               cast(WindowList, self.windows), cast(ContactList, self.contacts),
                               cast(GroupList, self.groups), cast(KeyStore, self.keys), self.message_log, self.queues)

    def assert_delivery(self) -> None:
        """Require the correct code and active window after successful delivery."""
        new_uid = WindowUID.for_profile_contact(self.profile, self.new_address)
        self.assertEqual(self.window.window_uid, new_uid)
        self.window.clear_confirmation_code.assert_called_once_with()
        self.window.add_new_system_message.assert_called_once_with(
            self.ts, f'Confirmation code (to Transmitter): {self.code.hr_code}')
        self.windows.set_active_rx_window.assert_called_once_with(new_uid)

    def test_address_change_and_resend_retain_stored_and_live_messages(self) -> None:
        """Replay both message directions under the new account on initial and repeated delivery."""
        new_uid  = WindowUID.for_profile_contact(self.profile, self.new_address)
        messages = (Message(self.ts, self.contact, Origin.USER, 'Sent before address change',
                            BoolIsWhisperedMessage(False), False),
                    Message(self.ts + timedelta(seconds=1), self.contact, Origin.CONTACT,
                            'Received before address change', BoolIsWhisperedMessage(True), False))
        self.window.__iter__.return_value = messages

        def check_replay_identity(message: Message) -> None:
            """Require each retained message to be published under the installed account."""
            self.assertEqual(self.window.window_uid, new_uid)
            self.assertIn(message, messages)

        self.window.queue_gui_message.side_effect = check_replay_identity
        for delivery in ('initial', 'resent'):
            with self.subTest(delivery=delivery):
                self.message_log.reset_mock()
                self.window.queue_gui_message.reset_mock()

                self.run_command()
                self.key_identities = {(self.profile, self.new_address)}

                self.message_log.move_contact_logs.assert_called_once_with(
                    self.profile, self.old_address, self.profile, self.new_address)
                self.assertEqual(self.window.queue_gui_message.call_args_list, [call(message) for message in messages])
                self.assertEqual(self.queues.receiver_conversation_moves.get_nowait(),
                                 (self.old_uid.raw_bytes, new_uid.raw_bytes))
                self.assertTrue(self.queues.receiver_conversation_moves.empty())

        self.contacts.change_contact_address.assert_called_once_with(self.profile, self.old_address, self.new_address)

    def test_log_failure_does_not_install_or_acknowledge_replacement_address(self) -> None:
        """Keep the old contact identity when retaining its stored history fails."""
        self.message_log.move_contact_logs.side_effect = OSError('log disk failed')

        with self.assertRaisesRegex(SoftError, 'log disk failed') as raised:
            self.run_command()

        self.assertIsInstance(raised.exception.__cause__, OSError)
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.profile), self.contact)
        self.assertFalse(self.contact_list.has_onion_pub_key(self.new_address, self.profile))
        self.contacts.change_contact_address.assert_not_called()
        self.assert_no_confirmation()

    def test_change_retains_contact_and_updates_matching_groups_window_and_keys(self) -> None:
        """Move the exact account while retaining contact preferences and group references."""
        other = self.add_contact(create_contact(profile_pub_key=self.new_profile))
        matching = SimpleNamespace(profile_pub_key=self.profile, members=[self.contact])
        unrelated = SimpleNamespace(profile_pub_key=self.new_profile, members=[other])
        self.groups.__iter__.return_value = (unrelated, matching)
        preferences = (self.contact.nick, self.contact.log_messages, self.contact.file_reception,
                       self.contact.notifications, self.contact.tx_fingerprint, self.contact.rx_fingerprint)

        self.run_command()

        self.assertIs(self.contact_list.get_contact_by_pub_key(self.new_address, self.profile), self.contact)
        self.assertFalse(self.contact_list.has_onion_pub_key(self.old_address, self.profile))
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.new_profile), other)
        self.assertEqual(preferences, (self.contact.nick, self.contact.log_messages, self.contact.file_reception,
                                      self.contact.notifications, self.contact.tx_fingerprint, self.contact.rx_fingerprint))
        self.assertEqual(matching.members[0].onion_pub_key, self.new_address)
        self.assertEqual(unrelated.members[0].onion_pub_key, self.old_address)
        self.keys.change_contact_address.assert_called_once_with(self.profile, self.old_address, self.new_address)
        self.groups.store_groups.assert_called_once_with()
        self.windows.get_or_create_window.assert_called_once_with(self.old_uid)
        self.windows.sys_msg_win.add_new_system_message.assert_called_once_with(
            self.ts, f'Changed Alice address from {self.old_address.short_address} to {self.new_address.short_address}.')
        self.assert_delivery()

    def test_retry_after_keys_moved_finishes_contact_without_moving_keys_again(self) -> None:
        """Recover when key persistence completed before the contact database write."""
        self.key_identities = {(self.profile, self.new_address)}

        self.run_command()

        self.keys.change_contact_address.assert_not_called()
        self.groups.store_groups.assert_not_called()
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.new_address, self.profile), self.contact)
        self.assert_delivery()

    def test_resent_and_same_address_commands_acknowledge_without_rewriting_state(self) -> None:
        """Redisplay a fresh code for an installed account without announcing another change."""
        self.contact_list.change_contact_address(self.profile, self.old_address, self.new_address)
        self.key_identities = {(self.profile, self.new_address)}
        self.window.window_uid = WindowUID.for_contact(self.contact)
        self.database.reset_mock()
        for command in (self.command, self.address_command(self.new_address, self.new_address)):
            with self.subTest(command=command):
                self.window.reset_mock()
                self.windows.reset_mock()
                self.run_command(command)
                self.assert_delivery()
                self.windows.sys_msg_win.add_new_system_message.assert_not_called()
        self.contacts.change_contact_address.assert_not_called()
        self.keys.change_contact_address.assert_not_called()
        self.groups.store_groups.assert_not_called()
        self.database.store_database.assert_not_called()

    def test_malformed_unknown_and_missing_installed_keys_do_not_acknowledge(self) -> None:
        """Reject invalid framing, unknown accounts, and installed contacts without keys."""
        cases = ((SerializedCommand(RxCommand.CH_CONTACT_ACCOUNT, b'invalid'), 'Could not change'),
                 (self.address_command(nick_to_contact_pub_key('Unknown'), self.new_address), 'Could not change'),
                 (self.address_command(self.old_address, self.old_address), 'no established keys'))
        for command, message in cases:
            with self.subTest(message=message):
                self.key_identities = set()
                with self.assertRaisesRegex(SoftError, message):
                    self.run_command(command)
                self.assert_no_confirmation()
        self.contacts.change_contact_address.assert_not_called()
        self.keys.change_contact_address.assert_not_called()
        self.database.store_database.assert_not_called()

    def test_contact_collision_is_rejected_before_keys_change(self) -> None:
        """Keep both existing contacts when the replacement address is already occupied."""
        collision = self.add_contact(create_contact('New Alice'))
        with self.assertRaisesRegex(SoftError, 'already belongs to another contact'):
            self.run_command()
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.new_address, self.profile), collision)
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.profile), self.contact)
        self.keys.change_contact_address.assert_not_called()
        self.contacts.change_contact_address.assert_not_called()
        self.assert_no_confirmation()

    def test_key_collision_and_missing_keys_preserve_contact_and_window(self) -> None:
        """Reject conflicting or absent keysets before changing contact ownership."""
        cases: tuple[tuple[set[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]], str], ...] = (
            ({(self.profile, self.old_address), (self.profile, self.new_address)}, 'already has keys'),
            (set(), 'no established keys to migrate'))
        for identities, message in cases:
            with self.subTest(message=message):
                self.key_identities = identities
                with self.assertRaisesRegex(SoftError, message):
                    self.run_command()
                self.assert_no_confirmation()
                self.assertEqual(self.contact.onion_pub_key, self.old_address)
        self.windows.get_or_create_window.assert_not_called()
        self.contacts.change_contact_address.assert_not_called()
        self.keys.change_contact_address.assert_not_called()

    def test_storage_failure_preserves_original_address_without_confirmation(self) -> None:
        """Translate contact persistence failure and avoid reporting successful delivery."""
        self.database.store_database.side_effect = OSError('contact disk failed')
        with self.assertRaisesRegex(SoftError, 'contact disk failed') as raised:
            self.run_command()
        self.assertIsInstance(raised.exception.__cause__, OSError)
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.profile), self.contact)
        self.assertFalse(self.contact_list.has_onion_pub_key(self.new_address, self.profile))
        self.assert_no_confirmation()


class TestMigrateContact(ContactMoveTestCase):
    """Test profile migration, recovery, and protected Receiver confirmation output."""

    def setUp(self) -> None:
        """Prepare the source and destination identities in a real migration command."""
        super().setUp()
        self.migration_code = ConfirmationCodeMigration.from_hex('0ab')
        migration = MigrationRequestRecord(self.profile, self.new_profile, (self.old_address,))
        self.command = SerializedCommand(RxCommand.MIGRATE_CONTACT, serialize_contact_migration(migration, self.migration_code))
        self.new_uid = WindowUID.for_profile_contact(self.new_profile, self.old_address)

    def run_command(self, command: O[SerializedCommand] = None) -> None:
        """Deliver one migration command using only this test file's fixture."""
        migrate_contact(self.command if command is None else command,
                        self.ts, cast(WindowList, self.windows),
                        cast(ContactList, self.contacts), cast(GroupList, self.groups), cast(KeyStore, self.keys),
                        self.message_log, self.queues)

    def assert_delivery(self) -> None:
        """Require old-window code clearing and the destination profile's confirmation."""
        self.window.clear_confirmation_code.assert_called_once_with()
        self.assertEqual(self.queues.receiver_confirmation_code_clears.get_nowait(), self.old_uid.raw_bytes)
        self.windows.sys_msg_win.add_new_system_message.assert_called_once_with(
            self.ts, f'Moved Alice to profile U:{self.new_profile.short_address}.')
        self.window.add_new_system_message.assert_called_once_with(
            self.ts, f'Confirmation code (to Transmitter): {self.migration_code.hr_code}')
        self.assertEqual(self.queues.receiver_profile_selection.get_nowait(), self.new_profile.public_bytes_raw)
        self.windows.set_active_rx_window.assert_called_once_with(self.new_uid)
        self.assertTrue(self.queues.receiver_confirmation_code_clears.empty())
        self.assertTrue(self.queues.receiver_profile_selection.empty())

    def test_profile_migration_and_resend_retain_stored_and_live_messages(self) -> None:
        """Replay both message directions under the new profile on initial and repeated delivery."""
        messages = (Message(self.ts, self.contact, Origin.USER, 'Sent before profile migration',
                            BoolIsWhisperedMessage(False), False),
                    Message(self.ts + timedelta(seconds=1), self.contact, Origin.CONTACT,
                            'Received before profile migration', BoolIsWhisperedMessage(True), False))
        self.window.__iter__.return_value = messages

        def check_replay_identity(message: Message) -> None:
            """Require each retained message to be published under the destination profile."""
            self.assertEqual(self.window.window_uid, self.new_uid)
            self.assertIn(message, messages)

        self.window.queue_gui_message.side_effect = check_replay_identity
        for delivery in ('initial', 'resent'):
            with self.subTest(delivery=delivery):
                self.message_log.reset_mock()
                self.window.queue_gui_message.reset_mock()

                self.run_command()
                self.key_identities = {(self.new_profile, self.old_address)}

                self.message_log.move_contact_logs.assert_called_once_with(
                    self.profile, self.old_address, self.new_profile, self.old_address)
                self.assertEqual(self.window.queue_gui_message.call_args_list, [call(message) for message in messages])
                self.assertEqual(self.queues.receiver_conversation_moves.get_nowait(),
                                 (self.old_uid.raw_bytes, self.new_uid.raw_bytes))
                self.assertTrue(self.queues.receiver_conversation_moves.empty())

        self.contacts.complete_contact_migration.assert_called_once_with(self.profile, self.old_address)

    def test_log_failure_does_not_promote_or_acknowledge_destination_profile(self) -> None:
        """Retain the source contact and pending migration when its stored log cannot move."""
        self.message_log.move_contact_logs.side_effect = OSError('log disk failed')

        with self.assertRaisesRegex(SoftError, 'log disk failed') as raised:
            self.run_command()

        self.assertIsInstance(raised.exception.__cause__, OSError)
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.profile), self.contact)
        self.assertFalse(self.contact_list.has_onion_pub_key(self.old_address, self.new_profile))
        self.assertEqual(self.contact.profile_pub_key_migration, self.new_profile)
        self.contacts.complete_contact_migration.assert_not_called()
        self.assert_no_confirmation()

    def test_migration_retains_contact_and_rebinds_window_after_keys_move(self) -> None:
        """Move the source contact and select its new window without disturbing other contacts."""
        other = self.add_contact(create_contact('Bob', profile_pub_key=self.new_profile))
        self.groups.get_groups_for_profile.return_value = (SimpleNamespace(members=[other]),)
        writes: list[tuple[O[OnionPublicKeyProfile], O[ConfirmationCodeMigration]]] = []

        def store_pending_migration() -> None:
            """Persist and record pending state before promoting the live contact."""
            self.contact_list.store_contacts()
            writes.append((self.contact.profile_pub_key_migration, self.contact.receiver_migration_code))

        self.contacts.store_contacts.side_effect = store_pending_migration

        self.run_command()

        self.assertEqual(writes, [(self.new_profile, self.migration_code)])
        self.keys.migrate_contact.assert_called_once_with(self.profile, self.new_profile, self.old_address)
        self.contacts.complete_contact_migration.assert_called_once_with(self.profile, self.old_address)
        self.assertFalse(self.contact_list.has_onion_pub_key(self.old_address, self.profile))
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.new_profile), self.contact)
        self.assertIs(self.contact_list.get_contact_by_pub_key(other.onion_pub_key, self.new_profile), other)
        self.assertIsNone(self.contact.profile_pub_key_migration)
        self.assertIsNone(self.contact.receiver_migration_code)
        self.groups.get_groups_for_profile.assert_called_once_with(self.profile)
        self.windows.get_or_create_window.assert_called_once_with(self.old_uid)
        self.assertEqual(self.window.window_uid, self.new_uid)
        self.assert_delivery()

    def test_retry_after_keys_moved_completes_contact_without_remigrating_keys(self) -> None:
        """Finish a pending move when the keyset already belongs to the destination."""
        self.key_identities = {(self.new_profile, self.old_address)}

        self.run_command()

        self.keys.migrate_contact.assert_not_called()
        self.assertEqual(self.contact.profile_pub_key, self.new_profile)
        self.assertEqual(self.window.window_uid, self.new_uid)
        self.assert_delivery()

    def test_resent_migration_reopens_destination_with_fresh_confirmation(self) -> None:
        """Recover after Receiver moved, including a fresh code following Transmitter restart."""
        self.contact.set_migration(self.new_profile, None, self.migration_code)
        self.contact_list.complete_contact_migration(self.profile, self.old_address)
        self.key_identities = {(self.new_profile, self.old_address)}
        self.window.window_uid = self.new_uid
        self.migration_code = ConfirmationCodeMigration.from_hex('0cd')
        migration = MigrationRequestRecord(self.profile, self.new_profile, (self.old_address,))
        self.command = SerializedCommand(RxCommand.MIGRATE_CONTACT, serialize_contact_migration(migration, self.migration_code))
        self.database.reset_mock()

        self.run_command()

        self.windows.get_or_create_window.assert_called_once_with(self.new_uid)
        self.keys.migrate_contact.assert_not_called()
        self.contacts.store_contacts.assert_not_called()
        self.contacts.complete_contact_migration.assert_not_called()
        self.database.store_database.assert_not_called()
        self.assert_delivery()

    def test_malformed_and_unknown_contacts_leave_state_untouched(self) -> None:
        """Translate invalid payloads and missing source/destination contacts without selection."""
        missing = MigrationRequestRecord(self.profile, self.new_profile, (nick_to_contact_pub_key('Unknown'),))
        commands = (SerializedCommand(RxCommand.MIGRATE_CONTACT, b'invalid'),
                    SerializedCommand(RxCommand.MIGRATE_CONTACT, serialize_contact_migration(missing, self.migration_code)))
        for command in commands:
            with self.subTest(command=command), self.assertRaisesRegex(SoftError, 'Could not migrate contact'):
                self.run_command(command)
            self.assert_no_confirmation()
        self.keys.migrate_contact.assert_not_called()
        self.contacts.store_contacts.assert_not_called()
        self.contacts.complete_contact_migration.assert_not_called()

    def test_destination_contact_collision_does_not_replace_either_contact(self) -> None:
        """Reject the same contact key already installed under the destination profile."""
        collision = self.add_contact(create_contact(profile_pub_key=self.new_profile))
        with self.assertRaisesRegex(SoftError, 'already contains this contact'):
            self.run_command()
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.new_profile), collision)
        self.assertIs(self.contact_list.get_contact_by_pub_key(self.old_address, self.profile), self.contact)
        self.keys.migrate_contact.assert_not_called()
        self.contacts.store_contacts.assert_not_called()
        self.assert_no_confirmation()

    def test_source_group_membership_rejects_move_before_persistence(self) -> None:
        """Keep group members in their owning profile instead of orphaning a group reference."""
        self.groups.get_groups_for_profile.return_value = (SimpleNamespace(members=[self.contact]),)
        with self.assertRaisesRegex(SoftError, 'old-profile groups'):
            self.run_command()
        self.assertEqual(self.contact.profile_pub_key, self.profile)
        self.assertIsNone(self.contact.profile_pub_key_migration)
        self.keys.migrate_contact.assert_not_called()
        self.contacts.store_contacts.assert_not_called()
        self.assert_no_confirmation()

    def test_absent_and_conflicting_keys_reject_move_without_pending_state(self) -> None:
        """Reject a missing keyset and a destination key collision without changing ownership."""
        cases: tuple[tuple[set[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]], str], ...] = (
            (set(), 'no keys to migrate'),
            ({(self.profile, self.old_address), (self.new_profile, self.old_address)},
             'already contains this contact keyset'))
        for identities, message in cases:
            with self.subTest(message=message):
                self.key_identities = identities
                with self.assertRaisesRegex(SoftError, message):
                    self.run_command()
                self.assert_no_confirmation()
                self.assertIsNone(self.contact.profile_pub_key_migration)
                self.assertEqual(self.contact.profile_pub_key, self.profile)
        self.contacts.store_contacts.assert_not_called()
        self.keys.migrate_contact.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()

    def test_installed_contact_without_destination_keys_does_not_acknowledge(self) -> None:
        """Reject an already moved contact whose destination keyset is missing."""
        self.contact.set_migration(self.new_profile, None, self.migration_code)
        self.contact_list.complete_contact_migration(self.profile, self.old_address)
        with self.assertRaisesRegex(SoftError, 'no keys in the destination profile'):
            self.run_command()
        self.windows.get_or_create_window.assert_not_called()
        self.assert_no_confirmation()

    def test_storage_and_key_failures_keep_completion_feedback_unavailable(self) -> None:
        """Keep the pending move recoverable without claiming a failed migration completed."""
        for operation in (self.contacts.store_contacts, self.keys.migrate_contact,
                          self.contacts.complete_contact_migration):
            with self.subTest(operation=operation):
                operation.side_effect = OSError('migration disk failed')
                with self.assertRaisesRegex(SoftError, 'migration disk failed') as raised:
                    self.run_command()
                self.assertIsInstance(raised.exception.__cause__, OSError)
                self.assertEqual(self.contact.profile_pub_key, self.profile)
                self.assertEqual(self.contact.profile_pub_key_migration, self.new_profile)
                self.assertEqual(self.contact.receiver_migration_code, self.migration_code)
                self.assert_no_confirmation()
                operation.side_effect = None


if __name__ == '__main__':
    unittest.main()
