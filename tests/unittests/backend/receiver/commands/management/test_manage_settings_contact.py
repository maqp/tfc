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
from typing import Any, cast
from unittest.mock import Mock

from src.backend.receiver.commands.management.manage_settings_contact import (
    change_contact_setting,
    change_self_destruct_msg_timer,
    change_setting_for_all_contacts,
    change_setting_for_one_window,
    get_contact_setting,
    get_group_setting,
    set_contact_blocked,
    set_contact_setting,
    set_group_setting,
)
from src.backend.transmitter.commands.profile_contact import serialize_profile_contact_identity
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FileReceptionMode, ContactSettingAttr, ContactSettingValueHeader, CryptoVarLength, RxCommand
from src.common.types_custom import BoolContactIsBlocked, BoolIsFileCommand, BoolLogMessages, BoolSettingValue, BoolShowNotifications, IntSelfDestructMsgTimer
from src.common.utils.encoding import bool_to_bytes, int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact


class Stores:
    """Expose iterable entities and observable persistent writes."""

    store_contacts : Mock
    store_groups   : Mock

    def __init__(self, items: list[Any]) -> None:
        self.items          = items
        self.store_contacts = Mock()
        self.store_groups   = Mock()

    def __iter__(self) -> Any:
        return iter(self.items)

    def get_list_of_contacts(self) -> list[Any]:
        """Return retained contacts."""
        return list(self.items)


class Windows:
    """Resolve configured windows and record system feedback."""

    def __init__(self, windows: dict[WindowUID, Any]) -> None:
        self.windows = windows
        self.messages: list[tuple[Any, ...]] = []
        self.sys_msg_win = SimpleNamespace(
            add_new_system_message=lambda *args, **kwargs: self.messages.append(args + (kwargs,)))

    def has_window(self, uid: WindowUID) -> bool:
        """Return whether the UID is configured."""
        return uid in self.windows

    def get_or_create_window(self, uid: WindowUID) -> Any:
        """Return the configured window."""
        return self.windows[uid]


class TestSelfDestructingMessageTimer(unittest.TestCase):
    """Test profile-bound timer commands and persistence before confirmation."""

    def setUp(self) -> None:
        """Create a real contact and observable persistence and feedback boundaries."""
        self.contact                         = create_contact()
        self.contact.self_destruct_msg_timer = IntSelfDestructMsgTimer(600)

        self.contacts = Mock(spec=ContactList)
        self.contacts.get_contact_by_pub_key.return_value = self.contact

        self.windows = Windows({})
        self.ts      = datetime(2026, 1, 2)

    def command(self, timer: int) -> SerializedCommand:
        """Encode the contact's profile identity and requested timer."""
        identity = serialize_profile_contact_identity(self.contact.profile_pub_key, self.contact.onion_pub_key)
        return SerializedCommand(RxCommand.CH_SELF_DESTRUCT_MSG_TIMER, identity + int_to_bytes(timer))

    def test_changed_timer_is_persisted_before_feedback(self) -> None:
        """Persist OFF, standard, and custom values before announcing success."""
        persisted : list[IntSelfDestructMsgTimer] = []

        def store_timer() -> None:
            """Observe the new value at the persistence boundary before feedback."""
            self.assertEqual(self.windows.messages, [])
            persisted.append(self.contact.self_destruct_msg_timer)

        self.contacts.store_contacts.side_effect = store_timer
        cases = ((0, 'OFF'), (60, '1 minute'), (61, '61 seconds'),
                 (2 ** 64 - 1, f'{2 ** 64 - 1} seconds'))
        for timer, label in cases:
            with self.subTest(timer=timer):
                self.contacts.reset_mock()
                self.windows.messages.clear()
                change_self_destruct_msg_timer(self.command(timer), self.ts,
                                               cast(WindowList, cast(object, self.windows)),
                                               self.contacts)

                self.contacts.get_contact_by_pub_key.assert_called_once_with(self.contact.onion_pub_key,
                                                                            self.contact.profile_pub_key)
                self.contacts.store_contacts.assert_called_once_with()
                self.assertEqual(self.contact.self_destruct_msg_timer, timer)
                self.assertEqual(persisted[-1], timer)
                self.assertEqual(self.windows.messages,
                                 [(self.ts, f'Self-destructing messages set to {label} for contact Alice.', {})])

    def test_unchanged_timer_does_not_write_or_announce(self) -> None:
        """Treat repeated delivery as a no-op after resolving the same contact."""
        change_self_destruct_msg_timer(self.command(600), self.ts,
                                       cast(WindowList, cast(object, self.windows)),
                                       self.contacts)

        self.assertEqual(self.contact.self_destruct_msg_timer, 600)
        self.contacts.store_contacts.assert_not_called()
        self.assertEqual(self.windows.messages, [])

    def test_invalid_command_is_rejected_before_contact_lookup(self) -> None:
        """Reject truncated, oversized commands and malformed identities."""
        fields          = self.command(60).command_bytes
        invalid_profile = bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY) + fields[CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:]
        invalid_fields  = (b'', fields[:-1], fields + b'\x00', invalid_profile)
        for payload in invalid_fields:
            with self.subTest(payload=payload):
                command = SerializedCommand(RxCommand.CH_SELF_DESTRUCT_MSG_TIMER, payload)
                with self.assertRaisesRegex(SoftError, 'Received invalid self-destructing message setting') as raised:
                    change_self_destruct_msg_timer(command, self.ts,
                                                   cast(WindowList, cast(object, self.windows)),
                                                   self.contacts)

                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.contacts.get_contact_by_pub_key.assert_not_called()
                self.contacts.store_contacts.assert_not_called()
                self.assertEqual(self.contact.self_destruct_msg_timer, 600)
                self.assertEqual(self.windows.messages, [])

    def test_missing_profile_contact_is_rejected_without_effects(self) -> None:
        """Reject an absent contact in the addressed profile without persistence."""
        error = KeyError('missing contact')
        self.contacts.get_contact_by_pub_key.side_effect = error

        with self.assertRaisesRegex(SoftError, 'Receiver has no contact .* to set self-destructing messages for') as raised:
            change_self_destruct_msg_timer(self.command(60), self.ts,
                                           cast(WindowList, cast(object, self.windows)),
                                           self.contacts)

        self.assertIs(raised.exception.__cause__, error)
        self.contacts.get_contact_by_pub_key.assert_called_once_with(self.contact.onion_pub_key,
                                                                    self.contact.profile_pub_key)
        self.contacts.store_contacts.assert_not_called()
        self.assertEqual(self.contact.self_destruct_msg_timer, 600)
        self.assertEqual(self.windows.messages, [])

    def test_failed_save_restores_previous_timer_without_confirmation(self) -> None:
        """Restore the previous value and raise the original storage or validation error."""
        for error in (OSError('disk full'), ValidationError('invalid contact record')):
            with self.subTest(error=type(error).__name__):
                self.contacts.reset_mock()
                self.contacts.store_contacts.side_effect = error

                with self.assertRaises(type(error)) as raised:
                    change_self_destruct_msg_timer(self.command(60), self.ts,
                                                   cast(WindowList, cast(object, self.windows)),
                                                   self.contacts)

                self.assertIs(raised.exception, error)
                self.contacts.store_contacts.assert_called_once_with()
                self.assertEqual(self.contact.self_destruct_msg_timer, 600)
                self.assertEqual(self.windows.messages, [])


class TestContactBlocking(unittest.TestCase):
    """Test profile-scoped blocking, persistence, and confirmation boundaries."""

    def setUp(self) -> None:
        """Create a contact and observable persistence and feedback boundaries."""
        self.contact  = create_contact()
        self.contacts = Mock(spec=ContactList)
        self.contacts.get_contact_by_pub_key.return_value = self.contact
        self.windows = Windows({})
        self.ts      = datetime(2026, 1, 2)

    def command(self, is_blocked: bool) -> SerializedCommand:
        """Encode the profile and contact IDs and the blocking flag."""
        identity = serialize_profile_contact_identity(self.contact.profile_pub_key, self.contact.onion_pub_key)
        return SerializedCommand(RxCommand.BLOCK_CONTACT, identity + bool_to_bytes(is_blocked))

    def test_block_and_unblock_are_persisted_before_profile_scoped_feedback(self) -> None:
        """Confirm each transition only after saving the addressed contact."""
        other_contact = create_contact(profile_name='Family')
        persisted: list[bool] = []

        def store_state() -> None:
            """Observe the state before the Receiver announces success."""
            self.assertEqual(self.windows.messages, [])
            persisted.append(self.contact.is_blocked)

        self.contacts.store_contacts.side_effect = store_state
        for is_blocked, action in ((True, 'Blocked'), (False, 'Unblocked')):
            with self.subTest(is_blocked=is_blocked):
                self.contacts.reset_mock()
                self.windows.messages.clear()
                set_contact_blocked(self.command(is_blocked), self.ts,
                                    cast(WindowList, cast(object, self.windows)),
                                    self.contacts)

                self.contacts.get_contact_by_pub_key.assert_called_once_with(self.contact.onion_pub_key,
                                                                            self.contact.profile_pub_key)
                self.contacts.store_contacts.assert_called_once_with()
                self.assertEqual(self.contact.is_blocked, is_blocked)
                self.assertFalse(other_contact.is_blocked)
                self.assertEqual(self.windows.messages,
                                 [(self.ts, f'{action} contact Alice.', {})])
        self.assertEqual(persisted, [True, False])

    def test_repeated_state_does_not_write_or_announce(self) -> None:
        """Treat duplicate block and unblock commands as no-ops."""
        for is_blocked in (False, True):
            with self.subTest(is_blocked=is_blocked):
                self.contact.is_blocked = BoolContactIsBlocked(is_blocked)
                self.contacts.reset_mock()
                set_contact_blocked(self.command(is_blocked), self.ts,
                                    cast(WindowList, cast(object, self.windows)),
                                    self.contacts)
                self.assertEqual(self.contact.is_blocked, is_blocked)
                self.contacts.store_contacts.assert_not_called()
                self.assertEqual(self.windows.messages, [])

    def test_invalid_payload_is_rejected_before_contact_lookup(self) -> None:
        """Reject malformed identities, wrong lengths, and boolean bytes other than 0 and 1."""
        fields          = self.command(True).command_bytes
        invalid_profile = bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY) + fields[CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:]
        invalid_fields  = (b'', fields[:-1], fields + b'\x00', invalid_profile,
                           fields[:-1] + b'\x02', fields[:-1] + b'\xff')
        for payload in invalid_fields:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(SoftError, 'Received invalid contact blocking setting') as raised:
                    set_contact_blocked(SerializedCommand(RxCommand.BLOCK_CONTACT, payload), self.ts,
                                        cast(WindowList, cast(object, self.windows)), self.contacts)
                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.contacts.get_contact_by_pub_key.assert_not_called()
                self.contacts.store_contacts.assert_not_called()
                self.assertFalse(self.contact.is_blocked)
                self.assertEqual(self.windows.messages, [])

    def test_missing_profile_contact_is_rejected_without_effects(self) -> None:
        """Retain the lookup failure without changing or saving contact state."""
        error = KeyError('missing contact')
        self.contacts.get_contact_by_pub_key.side_effect = error
        with self.assertRaisesRegex(SoftError, 'Receiver has no contact .* to set blocking for') as raised:
            set_contact_blocked(self.command(True), self.ts,
                                cast(WindowList, cast(object, self.windows)),
                                self.contacts)
        self.assertIs(raised.exception.__cause__, error)
        self.contacts.get_contact_by_pub_key.assert_called_once_with(self.contact.onion_pub_key,
                                                                    self.contact.profile_pub_key)
        self.contacts.store_contacts.assert_not_called()
        self.assertFalse(self.contact.is_blocked)
        self.assertEqual(self.windows.messages, [])

    def test_failed_save_restores_blocked_or_unblocked_state_without_confirmation(self) -> None:
        """Roll back either transition on storage or validation failure."""
        for previous_state in (False, True):
            for error in (OSError('disk full'), ValidationError('invalid contact record')):
                with self.subTest(previous_state=previous_state, error=type(error).__name__):
                    self.contact.is_blocked = BoolContactIsBlocked(previous_state)
                    self.contacts.reset_mock()
                    self.contacts.store_contacts.side_effect = error
                    with self.assertRaises(type(error)) as raised:
                        set_contact_blocked(self.command(not previous_state), self.ts,
                                            cast(WindowList, cast(object, self.windows)), self.contacts)
                    self.assertIs(raised.exception, error)
                    self.contacts.store_contacts.assert_called_once_with()
                    self.assertEqual(self.contact.is_blocked, previous_state)
                    self.assertEqual(self.windows.messages, [])


class TestSettingAccessors(unittest.TestCase):
    """Test exact typed fields for each supported setting."""

    def setUp(self) -> None:
        """Create a real contact and group."""
        self.contact = create_contact()
        settings = SimpleNamespace(max_number_of_group_members=5)
        self.group = Group(GroupName('Work'),
                           GroupID(b'WORK'),
                           BoolLogMessages(True),
                           BoolShowNotifications(True),
                           [self.contact],
                           cast(Settings, cast(object, settings)), lambda: None,
                           self.contact.profile_pub_key)

    def test_contact_getters_and_setters_cover_all_typed_fields(self) -> None:
        """Read and update every supported contact preference independently."""
        cases = [(ContactSettingAttr.LOG_MESSAGES,          'log_messages'),
                 (ContactSettingAttr.FILE_RECEPTION,        'file_reception'),
                 (ContactSettingAttr.NOTIFICATIONS,         'notifications'),
                 (ContactSettingAttr.MESSAGE_PREVIEW,       'show_message_preview'),
                 (ContactSettingAttr.RESPECT_WHISPER,       'respect_whisper_msg'),
                 (ContactSettingAttr.RESPECT_SELF_DESTRUCT, 'respect_self_destruct_msg'),
                 (ContactSettingAttr.RESPECT_MSG_DEL,       'respect_msg_del_req')]

        for attr, field in cases:
            with self.subTest(attr=attr):
                for value in (False, True):
                    before = {name: getattr(self.contact, name) for _, name in cases}
                    expected = ((FileReceptionMode.ACCEPT_AUTOMATICALLY if value else FileReceptionMode.REJECT_AUTOMATICALLY)
                                if attr == ContactSettingAttr.FILE_RECEPTION else BoolSettingValue(value))
                    set_contact_setting(self.contact, attr, expected)
                    self.assertEqual(get_contact_setting(self.contact, attr), expected)
                    self.assertEqual(getattr(self.contact, field), expected)
                    for other_field, previous in before.items():
                        if other_field != field:
                            self.assertEqual(getattr(self.contact, other_field), previous)

    def test_file_reception_setter_rejects_booleans(self) -> None:
        """Require an explicit file reception mode when updating a contact."""
        for value in (False, True):
            with self.subTest(value=value), self.assertRaisesRegex(TypeError, 'Expected a file reception mode'):
                set_contact_setting(self.contact, ContactSettingAttr.FILE_RECEPTION, BoolSettingValue(value))

    def test_group_getters_and_setters_cover_supported_fields(self) -> None:
        """Read and update group logging and notifications while rejecting files."""
        for attr in (ContactSettingAttr.LOG_MESSAGES, ContactSettingAttr.NOTIFICATIONS):
            with self.subTest(attr=attr):
                set_group_setting(self.group, attr, BoolSettingValue(False))
                self.assertFalse(get_group_setting(self.group, attr))

        with self.assertRaisesRegex(ValueError, 'Invalid group setting'):
            get_group_setting(self.group, ContactSettingAttr.FILE_RECEPTION)
        with self.assertRaisesRegex(ValueError, 'Invalid group setting'):
            set_group_setting(self.group, ContactSettingAttr.FILE_RECEPTION, BoolSettingValue(True))


class TestSettingChanges(unittest.TestCase):
    """Test window and global setting changes with persistent state."""

    def setUp(self) -> None:
        """Create contact, group, and system windows."""
        self.alice = create_contact()
        self.bob   = create_contact('Bob', profile_pub_key=self.alice.profile_pub_key)
        settings   = SimpleNamespace(max_number_of_group_members=5)
        self.group = Group(GroupName('Work'),
                           GroupID(b'WORK'),
                           BoolLogMessages(True),
                           BoolShowNotifications(True),
                           [self.alice, self.bob],
                           cast(Settings, cast(object, settings)),
                           lambda: None,
                           self.alice.profile_pub_key)

        self.contact_uid = WindowUID.for_contact(self.alice)
        self.group_uid   = WindowUID.for_group(self.group)

        self.contact_window = SimpleNamespace(is_group_window   = False,
                                              is_contact_window = True,
                                              contact           = self.alice,
                                              group             = None,
                                              window_contacts   = [self.alice],
                                              window_type       = 'contact',
                                              window_name       = 'Alice')

        self.group_window = SimpleNamespace(is_group_window   = True,
                                            is_contact_window = False,
                                            contact           = None,
                                            group             = self.group,
                                            window_contacts   = [self.alice, self.bob],
                                            window_type       = 'group',
                                            window_name       = 'Work')

        self.windows  = Windows({self.contact_uid : self.contact_window,
                                 self.group_uid   : self.group_window})
        self.contacts = Stores([self.alice, self.bob])
        self.groups   = Stores([self.group])

    def test_missing_window_is_rejected_without_persistent_write(self) -> None:
        """Reject an unknown UID before reading or changing contact state."""
        with self.assertRaisesRegex(SoftError, 'Found no window'):
            change_setting_for_one_window(ContactSettingAttr.LOG_MESSAGES,
                                          BoolIsFileCommand(False),
                                          BoolSettingValue(False),
                                          cast(ContactList, cast(object, self.contacts)),
                                          cast(GroupList, cast(object, self.groups)),
                                          cast(WindowList, cast(object, self.windows)),
                                          WindowUID(b'unknown'))
        self.contacts.store_contacts.assert_not_called()
        self.groups.store_groups.assert_not_called()

    def test_preview_commands_persist_only_the_addressed_contact_or_group(self) -> None:
        """Enable, repeat, and disable previews independently for each window."""
        ts     = datetime(2026, 1, 2)
        scopes = ((self.contact_uid, self.alice, self.contacts, 'contact Alice'),
                  (self.group_uid, self.group, self.groups, 'group Work'))
        for uid, target, store, label in scopes:
            for enabled, status in ((True, 'has been'), (True, 'was already'),
                                    (False, 'has been'), (False, 'was already')):
                with self.subTest(window=label, enabled=enabled, status=status):
                    self.contacts.store_contacts.reset_mock()
                    self.groups.store_groups.reset_mock()
                    value   = ContactSettingValueHeader.ENABLE if enabled else ContactSettingValueHeader.DISABLE
                    command = SerializedCommand(RxCommand.CH_MSG_PREVIEW, bytes(value) + uid.raw_bytes)
                    change_contact_setting(command, ts,
                                           cast(WindowList, cast(object, self.windows)),
                                           cast(ContactList, cast(object, self.contacts)),
                                           cast(GroupList, cast(object, self.groups)),
                                           RxCommand.CH_MSG_PREVIEW)

                    self.assertEqual(target.show_message_preview, enabled)
                    self.assertFalse(self.bob.show_message_preview)
                    other = self.group if target is self.alice else self.alice
                    self.assertFalse(other.show_message_preview)
                    self.assertTrue(all(item.notifications for item in (self.alice, self.bob, self.group)))
                    if store is self.contacts:
                        self.contacts.store_contacts.assert_called_once_with()
                        self.groups.store_groups.assert_not_called()
                    else:
                        self.groups.store_groups.assert_called_once_with()
                        self.contacts.store_contacts.assert_not_called()
                    action = 'enabled' if enabled else 'disabled'
                    self.assertEqual(self.windows.messages[-1],
                                     (ts, f'Message preview {status} {action} for {label}.', {}))

    def test_bulk_preview_commands_persist_contacts_and_groups_before_feedback(self) -> None:
        """Apply both all-window values without changing other preferences."""
        ts = datetime(2026, 1, 2)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.contacts.store_contacts.reset_mock()
                self.groups.store_groups.reset_mock()
                value   = ContactSettingValueHeader.ENABLE_ALL if enabled else ContactSettingValueHeader.DISABLE_ALL
                command = SerializedCommand(RxCommand.CH_MSG_PREVIEW, bytes(value))
                previous_messages = len(self.windows.messages)

                def observe_persistence() -> None:
                    """Require no success feedback before the new state is saved."""
                    self.assertEqual(len(self.windows.messages), previous_messages)

                self.contacts.store_contacts.side_effect = observe_persistence
                self.groups.store_groups.side_effect = observe_persistence
                change_contact_setting(command, ts,
                                       cast(WindowList, cast(object, self.windows)),
                                       cast(ContactList, cast(object, self.contacts)),
                                       cast(GroupList, cast(object, self.groups)),
                                       RxCommand.CH_MSG_PREVIEW)

                self.assertTrue(all(item.show_message_preview == enabled for item in (self.alice, self.bob, self.group)))
                self.assertTrue(all(item.log_messages and item.notifications for item in (self.alice, self.bob, self.group)))
                self.contacts.store_contacts.assert_called_once_with()
                self.groups.store_groups.assert_called_once_with()
                action = 'enabled' if enabled else 'disabled'
                self.assertEqual(self.windows.messages[-1],
                                 (ts, f'Message preview has been {action} for every contact and group.', {}))

    def test_contact_and_group_window_changes_report_changed_or_existing_state(self) -> None:
        """Persist settings in the repository that owns the selected window."""
        window_list  = cast(WindowList, cast(object, self.windows))
        contact_list = cast(ContactList, cast(object, self.contacts))
        group_list   = cast(GroupList, cast(object, self.groups))

        result = change_setting_for_one_window(ContactSettingAttr.LOG_MESSAGES,
                                               BoolIsFileCommand(False),
                                               BoolSettingValue(False),
                                               contact_list,
                                               group_list,
                                               window_list,
                                               self.contact_uid)
        self.assertEqual(result, ('has been', '', 'contact', ' Alice.'))
        self.assertFalse(self.alice.log_messages)
        self.contacts.store_contacts.assert_called_once_with()

        result = change_setting_for_one_window(ContactSettingAttr.NOTIFICATIONS,
                                               BoolIsFileCommand(False),
                                               BoolSettingValue(True),
                                               contact_list,
                                               group_list,
                                               window_list,
                                               self.group_uid)
        self.assertEqual(result, ('was already', '', 'group', ' Work.'))
        self.groups.store_groups.assert_called_once_with()

    def test_group_file_change_updates_every_member_and_member_specifier(self) -> None:
        """Apply file reception to contacts because groups do not own that field."""
        self.alice.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY
        self.bob.file_reception   = FileReceptionMode.ACCEPT_AUTOMATICALLY

        result = change_setting_for_one_window(ContactSettingAttr.FILE_RECEPTION,
                                               BoolIsFileCommand(True),
                                               FileReceptionMode.REJECT_AUTOMATICALLY,
                                               cast(ContactList, cast(object, self.contacts)),
                                               cast(GroupList, cast(object, self.groups)),
                                               cast(WindowList, cast(object, self.windows)),
                                               self.group_uid)
        self.assertEqual(result, ('has been', 'members in ', 'group', ' Work.'))
        self.assertFalse(self.alice.file_reception)
        self.assertFalse(self.bob.file_reception)

    def test_non_contact_non_group_window_has_no_persistent_effect(self) -> None:
        """Return display metadata without mutating repositories for a neutral window."""
        uid = WindowUID.system_messages()
        self.windows.windows[uid] = SimpleNamespace(is_group_window   = False,
                                                    is_contact_window = False,
                                                    contact           = None,
                                                    group             = None,
                                                    window_contacts   = [],
                                                    window_type       = 'system',
                                                    window_name       = 'Messages')

        result = change_setting_for_one_window(ContactSettingAttr.FILE_RECEPTION,
                                               BoolIsFileCommand(True),
                                               FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                               cast(ContactList, cast(object, self.contacts)),
                                               cast(GroupList, cast(object, self.groups)),
                                               cast(WindowList, cast(object, self.windows)),
                                               uid)
        self.assertEqual(result, ('was already', '', 'system', ' Messages.'))
        self.contacts.store_contacts.assert_not_called()
        self.groups.store_groups.assert_not_called()

    def test_global_contact_and_group_changes_cover_file_and_nonfile_modes(self) -> None:
        """Update every applicable entity and skip group persistence for file reception."""
        contact_list = cast(ContactList, cast(object, self.contacts))
        group_list   = cast(GroupList, cast(object, self.groups))

        first = change_setting_for_all_contacts(ContactSettingAttr.LOG_MESSAGES,
                                                BoolIsFileCommand(False),
                                                BoolSettingValue(False),
                                                contact_list,
                                                group_list)

        self.assertEqual(first, ('has been', 'every ', 'contact', ' and group.'))
        self.assertTrue(all(not item.log_messages for item in (self.alice, self.bob, self.group)))

        second = change_setting_for_all_contacts(ContactSettingAttr.FILE_RECEPTION,
                                                 BoolIsFileCommand(True),
                                                 FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                                 contact_list,
                                                 group_list)

        self.assertEqual(second, ('was already', 'every ', 'contact', '.'))
        self.assertEqual(self.contacts.store_contacts.call_count, 2)
        self.groups.store_groups.assert_called_once_with()

    def test_repeated_preference_commands_preserve_scope_and_report_existing_state(self) -> None:
        """Repeat disable and enable commands for contacts, groups, and everyone."""
        settings = ((RxCommand.CH_LOGGING, 'log_messages'),
                    (RxCommand.CH_FILE_RECV, 'file_reception'),
                    (RxCommand.CH_NOTIFY, 'notifications'))
        for scope in ('contact', 'group', 'all'):
            for header, field in settings:
                for entity in (self.alice, self.bob, self.group):
                    if entity is not self.group or field != 'file_reception':
                        setattr(entity, field, FileReceptionMode.ACCEPT_AUTOMATICALLY
                                if field == 'file_reception' else True)
                uid = self.group_uid if scope == 'group' else self.contact_uid
                targets: list[Contact | Group]
                if scope == 'all' or (scope == 'group' and field == 'file_reception'):
                    targets = [self.alice, self.bob]
                elif scope == 'group':
                    targets = [self.group]
                else:
                    targets = [self.alice]
                if scope == 'all' and field != 'file_reception':
                    targets.append(self.group)

                for value, status in ((False, 'has been'), (False, 'was already'),
                                      (True, 'has been'), (True, 'was already')):
                    with self.subTest(scope=scope, setting=field, value=value, status=status):
                        action = (ContactSettingValueHeader.ENABLE_ALL if value else
                                  ContactSettingValueHeader.DISABLE_ALL) if scope == 'all' else (
                                      ContactSettingValueHeader.ENABLE if value else
                                      ContactSettingValueHeader.DISABLE)
                        if header == RxCommand.CH_FILE_RECV:
                            expected = FileReceptionMode.ACCEPT_AUTOMATICALLY if value else FileReceptionMode.REJECT_AUTOMATICALLY
                            payload  = expected.to_byte() + (b'' if scope == 'all' else uid.raw_bytes)
                        else:
                            expected = value
                            payload  = bytes(action) + uid.raw_bytes
                        command = SerializedCommand(header, payload)
                        change_contact_setting(command, datetime(2026, 1, 2),
                                               cast(WindowList, cast(object, self.windows)),
                                               cast(ContactList, cast(object, self.contacts)),
                                               cast(GroupList, cast(object, self.groups)),
                                               header)
                        self.assertIn(status, self.windows.messages[-1][1])
                        for entity in targets:
                            self.assertEqual(getattr(entity, field), expected)
                        for entity in (self.alice, self.bob, self.group):
                            if entity not in targets and (entity is not self.group or field != 'file_reception'):
                                self.assertTrue(getattr(entity, field))

    def test_file_reception_command_rejects_an_invalid_mode_or_window(self) -> None:
        """Leave contact settings untouched for malformed file policy commands."""
        for payload in (b'', b'\x03', b'\x01short', b'es' + self.contact_uid.raw_bytes, b'da'):
            with self.subTest(payload=payload), self.assertRaisesRegex(SoftError, 'invalid file reception setting'):
                change_contact_setting(SerializedCommand(RxCommand.CH_FILE_RECV, payload),
                                       datetime(2026, 1, 2),
                                       cast(WindowList, cast(object, self.windows)),
                                       cast(ContactList, cast(object, self.contacts)),
                                       cast(GroupList, cast(object, self.groups)),
                                       RxCommand.CH_FILE_RECV)
        self.contacts.store_contacts.assert_not_called()

    def test_authenticated_command_selects_scope_action_and_exact_feedback(self) -> None:
        """Decode every header family and both one-window and global actions."""
        ts    = datetime(2026, 1, 2)
        cases = [(RxCommand.CH_LOGGING,   ContactSettingValueHeader.DISABLE,     self.contact_uid, 'Logging of messages has been disabled for contact Alice.'),
                 (RxCommand.CH_FILE_RECV, b'\x01', WindowUID(b''), 'File reception has been set to “Accept manually” for every contact.'),
                 (RxCommand.CH_NOTIFY,    ContactSettingValueHeader.ENABLE_ALL,  self.contact_uid, 'Unread counter was already enabled for every contact and group.'),
                 (RxCommand.CH_LOGGING,   ContactSettingValueHeader.ENABLE,      self.contact_uid, 'Logging of messages has been enabled for contact Alice.')]

        for header, setting, uid, expected in cases:
            with self.subTest(header=header, setting=setting):
                command = SerializedCommand(header, bytes(setting) + uid.raw_bytes)
                change_contact_setting(command,
                                       ts,
                                       cast(WindowList, cast(object, self.windows)),
                                       cast(ContactList, cast(object, self.contacts)),
                                       cast(GroupList, cast(object, self.groups)),
                                       header)
                self.assertEqual(self.windows.messages[-1], (ts, expected, {}))


if __name__ == '__main__':
    unittest.main()
