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

from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

from src.backend.transmitter.commands.management.manage_window import WindowManagementBackend
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import TxQueue
from src.common.statics import KexStatus, RxCommand, WinSelectHeader
from src.common.types_custom import BoolLogMessages, BoolShowNotifications, BoolTrafficMasking
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


class Contacts:
    """In-memory selector over real contacts."""

    def __init__(self) -> None:
        self.alice   = create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        self.pending = create_contact('Bob', profile_pub_key=self.alice.profile_pub_key,
                                      kex_status=KexStatus.PUB_KEY_PENDING)

    def get_contact_by_address_or_nick(self, selector: str) -> Any:
        """Resolve a contact by nickname or account."""
        for contact in (self.alice, self.pending):
            if selector in (contact.nick.value, contact.onion_address):
                return contact
        raise KeyError(selector)

    def has_onion_pub_key(self, public_key: Any) -> bool:
        """Return whether the refresh repository retains Alice."""
        return public_key == self.alice.onion_pub_key

    def get_contact_by_pub_key(self, public_key: Any) -> Any:
        """Return Alice by immutable public key."""
        if public_key == self.alice.onion_pub_key:
            return self.alice
        raise KeyError(public_key)


class Groups:
    """In-memory selector over one real group."""

    def __init__(self, contact: Any) -> None:
        self.group = Group(GroupName('Work'),
                           GroupID(b'WORK'),
                           BoolLogMessages(True),
                           BoolShowNotifications(True),
                           [contact],
                           cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))), lambda: None,
                           contact.profile_pub_key)

    def has_group(self, name: GroupName) -> bool:
        """Match the stored group name."""
        return name == self.group.group_name

    def get_group(self, name: GroupName) -> Group:
        """Return the group by name."""
        if self.has_group(name):
            return self.group
        raise KeyError(name)

    def has_group_id(self, group_id: GroupID) -> bool:
        """Match the stored group ID."""
        return group_id == self.group.group_id

    def get_group_by_id(self, group_id: GroupID) -> Group:
        """Return the group by ID."""
        if self.has_group_id(group_id):
            return self.group
        raise KeyError(group_id)


class Backend(WindowManagementBackend):
    """Compose window management with real state and in-memory repositories."""

    def __init__(self) -> None:
        self.settings                    = Settings.__new__(Settings)
        self.settings.traffic_masking    = BoolTrafficMasking(False)
        self.queues                      = cast(TxQueue, object())
        self.contacts                    = Contacts()
        self.groups                      = Groups(self.contacts.alice)
        self.contact_list                = cast(ContactList, cast(object, self.contacts))
        self.group_list                  = cast(GroupList, cast(object, self.groups))
        self.window                      = TxWindow(self.contact_list, self.group_list)
        self._traffic_masking_window_uid = self.resolve_uid

    def resolve_uid(self, selector: str | GroupID) -> bytes:
        """Resolve profile-scoped contact or group identity."""
        if isinstance(selector, GroupID):
            return WindowUID.for_group(self.group_list.get_group_by_id(selector)).raw_bytes

        try:
            return WindowUID.for_contact(self.contact_list.get_contact_by_address_or_nick(selector)).raw_bytes
        except KeyError:
            group = self._resolve_group_selector(selector)
            if group is None:
                raise KeyError(selector)
            return WindowUID.for_group(group).raw_bytes


class TestWindowManagementBackend(unittest.TestCase):
    """Test selection, Receiver synchronization, resets, and selector resolution."""

    def test_select_contact_returns_display_and_queues_profile_scoped_uid(self) -> None:
        backend = Backend()
        with patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
            display = backend.select_contact('Alice')
        self.assertEqual(display.nick, 'Alice')
        command = queue.call_args.args[2]
        self.assertEqual(command.raw_bytes[:2], bytes(RxCommand.WIN_SELECT))
        self.assertEqual(command.command_bytes, backend.window.uid_bytes)

    def test_contact_selection_can_remain_local_and_rejects_pending_exchange(self) -> None:
        backend = Backend()
        with patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
            backend.select_contact('Alice', queue_receiver=False)
            queue.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, 'Complete key exchange'):
                backend.select_contact('Bob')
        self.assertEqual(backend.window.contact, backend.contacts.alice)

    def test_select_group_and_system_log_honor_receiver_choice(self) -> None:
        backend  = Backend()
        group_id = backend.groups.group.group_id.hr_value
        with patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
            display = backend.select_group(group_id)
            self.assertEqual(display.group_id, group_id)
            self.assertEqual(queue.call_args.args[2].command_bytes, backend.window.uid_bytes)
            queue.reset_mock()
            backend.select_group(group_id, queue_receiver=False)
            queue.assert_not_called()
            backend.select_system_log(queue_receiver=False)
            queue.assert_not_called()
            backend.select_system_log()
            self.assertEqual(queue.call_args.args[2].command_bytes, WinSelectHeader.SYSTEM_MESSAGES)

    def test_pending_contact_receiver_selection_preserves_sending_group(self) -> None:
        """Synchronize a pending contact's window without changing the sending group."""
        backend              = Backend()
        backend.window.group = backend.groups.group
        pending              = backend.contacts.pending

        for selector in (pending.nick.value, pending.onion_address):
            with self.subTest(selector=selector), \
                    patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
                backend.select_receiver_contact_window(selector)
                queue.assert_called_once()
                settings, queues, command = queue.call_args.args
                self.assertIs(settings, backend.settings)
                self.assertIs(queues, backend.queues)
                self.assertEqual(command.raw_bytes[:2], bytes(RxCommand.WIN_SELECT))
                self.assertEqual(command.command_bytes, WindowUID.for_contact(pending).raw_bytes)
                self.assertIsNone(backend.window.contact)
                self.assertIs(backend.window.group, backend.groups.group)

    def test_receiver_contact_selection_honors_queue_choice_and_preserves_recipient(self) -> None:
        """Honor explicit Receiver synchronization choices while retaining the sending contact."""
        backend                = Backend()
        backend.window.contact = backend.contacts.alice

        for queue_receiver in (False, True):
            with self.subTest(queue_receiver=queue_receiver), \
                    patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
                backend.select_receiver_contact_window('Bob', queue_receiver=queue_receiver)
                self.assertEqual(queue.call_count, int(queue_receiver))
                if queue_receiver:
                    self.assertEqual(queue.call_args.args[2].command_bytes,
                                     WindowUID.for_contact(backend.contacts.pending).raw_bytes)
                self.assertIs(backend.window.contact, backend.contacts.alice)
                self.assertIsNone(backend.window.group)

    def test_clear_and_reset_queue_exact_commands_and_selection_state(self) -> None:
        backend                = Backend()
        backend.window.contact = backend.contacts.alice
        uid                    = backend.window.uid_bytes
        with patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
            backend.reset_conversation('Alice')
            self.assertEqual(queue.call_args.args[2].raw_bytes[:2], bytes(RxCommand.RESET_SCREEN))
            self.assertEqual(queue.call_args.args[2].command_bytes, uid)
            backend.clear_conversation()
            self.assertEqual(queue.call_args.args[2].raw_bytes[:2], bytes(RxCommand.CLEAR_SCREEN))
        self.assertFalse(backend.window.is_selected)

    def test_reset_selects_mismatched_recipient_and_supports_system_log(self) -> None:
        backend              = Backend()
        backend.window.group = backend.groups.group
        with patch.object(WindowManagementBackend, '_select_recipient') as select, \
                patch('src.backend.transmitter.commands.management.manage_window.queue_command') as queue:
            backend.reset_conversation('Alice')
            select.assert_called_once_with('Alice')
            backend.reset_system_log()
            self.assertEqual(queue.call_args.args[2].command_bytes, WinSelectHeader.SYSTEM_MESSAGES)

    def test_reset_operations_are_forbidden_during_masking(self) -> None:
        backend                          = Backend()
        backend.settings.traffic_masking = BoolTrafficMasking(True)
        for operation in (lambda: backend.reset_conversation('Alice'), backend.reset_system_log):
            with self.subTest(operation=operation), self.assertRaises(SoftError):
                operation()

    def test_group_selector_handles_name_id_unknown_and_invalid_values(self) -> None:
        backend = Backend()
        group   = backend.groups.group
        self.assertIs(backend._resolve_group_selector('Work'), group)  # noqa: SLF001
        self.assertIs(backend._resolve_group_selector(group.group_id.hr_value), group)  # noqa: SLF001
        self.assertIsNone(backend._resolve_group_selector(GroupID(b'NONE').hr_value))  # noqa: SLF001
        self.assertIsNone(backend._resolve_group_selector('%%%'))  # noqa: SLF001

    def test_recipient_selection_falls_back_to_group_and_matching_handles_failures(self) -> None:
        backend = Backend()
        group_id = backend.groups.group.group_id
        for recipient in (group_id.hr_value, group_id):
            with self.subTest(recipient=recipient):
                backend.window.deselect()
                backend._select_recipient(recipient, queue_receiver=False)  # noqa: SLF001
                self.assertEqual(backend.window.group, backend.groups.group)
                self.assertTrue(backend._window_matches_recipient(recipient))  # noqa: SLF001
        self.assertTrue(backend._window_matches_recipient('Work'))  # noqa: SLF001
        backend.window.deselect()
        self.assertFalse(backend._window_matches_recipient('Work'))  # noqa: SLF001
        backend.window.contact = backend.contacts.alice
        self.assertFalse(backend._window_matches_recipient('unknown'))  # noqa: SLF001


if __name__ == '__main__':
    unittest.main()
