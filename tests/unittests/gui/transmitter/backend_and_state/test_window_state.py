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

from typing import cast
from unittest.mock import Mock, patch

from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.nick import Nick
from src.common.entities.window_name import WindowName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, SoftError
from src.common.statics import WindowType
from src.common.types_custom import BoolLogMessages, BoolShowNotifications, BytesWindowUID
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


class TestTransmitterWindowState(unittest.TestCase):
    """Keep recipient domain objects real and isolate authenticated database access."""

    def setUp(self) -> None:
        """Create two profile-owned contacts and a group with independent logging policy."""
        self.alice = create_contact()
        self.bob = create_contact('Bob')
        self.settings = Mock(spec=Settings)
        self.settings.max_number_of_group_members = 10
        self.group = Group(GroupName('Friends'), GroupID(b'abcd'), BoolLogMessages(False),
                           BoolShowNotifications(True), [self.alice, self.bob], self.settings, Mock(),
                           self.alice.profile_pub_key)
        self.contacts = Mock(spec=ContactList)
        self.groups = Mock(spec=GroupList)
        self.window = TxWindow(cast(ContactList, self.contacts), cast(GroupList, self.groups))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient identity and policy                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_selection_has_no_members_or_identity(self) -> None:
        """Expose empty membership and fail loudly for operations requiring a recipient."""
        self.assertEqual(len(self.window), 0)
        self.assertEqual(list(self.window), [])
        self.assertEqual(self.window.window_contacts, [])
        self.assertFalse(self.window.is_selected)
        self.assertFalse(self.window.is_contact_window)
        self.assertFalse(self.window.is_group_window)
        self.assertIsNone(self.window.group_id)
        requests = ((lambda: self.window.message_log_selection, 'Unable to determine message log selection.'),
                    (lambda: self.window.window_uid, 'Unable to determine WindowUID.'),
                    (lambda: self.window.window_name, 'Unable to determine WindowName.'),
                    (lambda: self.window.log_messages, 'Unable to determine message logging setting.'))
        for request, error in requests:
            with self.subTest(error=error), patch('src.common.exceptions.graceful_exit') as exit_program:
                with self.assertRaises(CriticalError) as raised:
                    request()
                self.assertEqual(str(raised.exception), error)
                self.assertIn(error, exit_program.call_args.args[0])

    def test_contact_selection_exports_address_and_logging_setting(self) -> None:
        """Use the contact's profile, public key and policy without inferring identity from its name."""
        self.window.contact = self.alice
        self.assertEqual(len(self.window), 1)
        self.assertEqual(list(self.window), [self.alice])
        self.assertIs(self.window.window_contacts[0], self.alice)
        self.assertTrue(self.window.is_selected)
        self.assertTrue(self.window.is_contact_window)
        self.assertFalse(self.window.is_group_window)
        self.assertIs(self.window.window_type, WindowType.CONTACT)
        self.assertEqual(self.window.window_type_hr, WindowType.CONTACT)
        self.assertEqual(self.window.message_log_selection, MessageLogSelection.for_contact(self.alice))
        self.assertEqual(self.window.window_uid, WindowUID.for_contact(self.alice))
        self.assertEqual(self.window.uid_bytes, WindowUID.for_contact(self.alice).raw_bytes)
        self.assertEqual(self.window.uid_tbytes, BytesWindowUID(self.window.uid_bytes))
        self.assertIsNone(self.window.group_id)
        self.assertEqual(self.window.window_name, WindowName('Alice'))
        self.assertTrue(self.window.log_messages)
        self.assertEqual(self.window.log_messages_tbytes, BoolLogMessages(True))

    def test_group_selection_exports_ordered_members_and_group_policy(self) -> None:
        """Use the group's profile and immutable ID, retaining its distinct logging policy."""
        self.window.group = self.group
        self.assertEqual(len(self.window), 2)
        self.assertEqual(list(self.window), [self.alice, self.bob])
        self.assertEqual(self.window.window_contacts, [self.alice, self.bob])
        self.assertTrue(self.window.is_selected)
        self.assertFalse(self.window.is_contact_window)
        self.assertTrue(self.window.is_group_window)
        self.assertIs(self.window.window_type, WindowType.GROUP)
        self.assertEqual(self.window.window_type_hr, WindowType.GROUP)
        self.assertEqual(self.window.message_log_selection, MessageLogSelection.for_group(self.group))
        self.assertEqual(self.window.window_uid, WindowUID.for_group(self.group))
        self.assertEqual(self.window.uid_bytes, WindowUID.for_group(self.group).raw_bytes)
        self.assertIs(self.window.group_id, self.group.group_id)
        self.assertEqual(self.window.window_name, WindowName('Friends'))
        self.assertFalse(self.window.log_messages)
        self.assertEqual(self.window.log_messages_tbytes, BoolLogMessages(False))

    def test_conflicting_public_recipient_assignments_fail_before_counting(self) -> None:
        """Retain the fatal guard for independently assignable backend selection fields."""
        self.window.group = self.group
        self.window.contact = self.alice
        with patch('src.common.exceptions.graceful_exit') as exit_program:
            with self.assertRaises(CriticalError) as raised:
                len(self.window)
        error = 'Contact and Group can not be selected at the same time.'
        self.assertEqual(str(raised.exception), error)
        self.assertIn(error, exit_program.call_args.args[0])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Traffic-masking destination                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_clear_and_other_profile_selection_preserve_masking_destination(self) -> None:
        """A shared peer key in another profile must not retarget an existing masking lock."""
        self.window.contact = self.alice
        self.window.bind_traffic_masking()
        uid = WindowUID.for_contact(self.alice).raw_bytes
        self.window.deselect()
        self.assertFalse(self.window.is_selected)
        self.assertIsNone(self.window.contact)
        self.assertIsNone(self.window.group)
        self.assertEqual(self.window.traffic_masking_uid, uid)
        self.assertEqual(self.window.traffic_masking_name, 'Alice')
        self.assertEqual(self.window.traffic_masking_contacts, (self.alice,))
        family_alice = create_contact(profile_name='Family')
        self.assertEqual(family_alice.onion_pub_key, self.alice.onion_pub_key)
        self.window.contact = family_alice
        with self.assertRaisesRegex(SoftError, 'already bound to another conversation'):
            self.window.bind_traffic_masking()
        self.assertEqual(self.window.traffic_masking_uid, uid)
        self.assertEqual(self.window.traffic_masking_contacts, (self.alice,))
        self.window.clear_traffic_masking_lock()
        self.assertIsNone(self.window.traffic_masking_uid)
        self.assertEqual(self.window.traffic_masking_name, '')
        self.assertEqual(self.window.traffic_masking_contacts, ())
        self.window.bind_traffic_masking()
        self.assertEqual(self.window.traffic_masking_uid, WindowUID.for_contact(family_alice).raw_bytes)

    def test_rebinding_same_group_refreshes_name_and_members(self) -> None:
        """Refresh a lock explicitly for the same group without changing its identity."""
        self.window.group = self.group
        self.window.bind_traffic_masking()
        self.group.group_name = GroupName('Renamed')
        self.group.members = [self.bob]
        self.assertEqual(self.window.traffic_masking_name, 'Friends')
        self.assertEqual(self.window.traffic_masking_contacts, (self.alice, self.bob))
        self.window.bind_traffic_masking()
        self.assertEqual(self.window.traffic_masking_uid, WindowUID.for_group(self.group).raw_bytes)
        self.assertEqual(self.window.traffic_masking_name, 'Renamed')
        self.assertEqual(self.window.traffic_masking_contacts, (self.bob,))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Authenticated store refresh                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_refresh_replaces_reference_by_public_key(self) -> None:
        """Reload a renamed contact while retaining the previously locked snapshot."""
        replacement = create_contact()
        replacement.nick = Nick('Renamed')
        self.window.contact = self.alice
        self.window.bind_traffic_masking()
        self.contacts.has_onion_pub_key.return_value = True
        self.contacts.get_contact_by_pub_key.return_value = replacement
        self.window.update_window(cast(GroupList, self.groups))
        self.contacts.has_onion_pub_key.assert_called_once_with(self.alice.onion_pub_key)
        self.contacts.get_contact_by_pub_key.assert_called_once_with(self.alice.onion_pub_key)
        self.assertIs(self.window.contact, replacement)
        self.assertEqual(self.window.window_name, WindowName('Renamed'))
        self.assertIs(self.window.traffic_masking_contacts[0], self.alice)
        self.groups.has_group_id.assert_not_called()

    def test_group_refresh_uses_supplied_store_and_immutable_id(self) -> None:
        """Use the latest group store rather than cached names or the constructor's store."""
        self.window.group = self.group
        latest_groups = Mock(spec=GroupList)
        replacement = Group(GroupName('Renamed'), self.group.group_id, BoolLogMessages(True),
                             BoolShowNotifications(True), [self.bob], self.settings, Mock(),
                             self.alice.profile_pub_key)
        latest_groups.has_group_id.return_value = True
        latest_groups.get_group_by_id.return_value = replacement
        self.window.update_window(cast(GroupList, latest_groups))
        latest_groups.has_group_id.assert_called_once_with(self.group.group_id)
        latest_groups.get_group_by_id.assert_called_once_with(self.group.group_id)
        self.assertIs(self.window.group, replacement)
        self.assertEqual(self.window.window_contacts, [self.bob])
        self.groups.has_group_id.assert_not_called()
        self.contacts.has_onion_pub_key.assert_not_called()

    def test_deleted_recipients_clear_selection_without_unlocking_masking(self) -> None:
        """Clear removed recipients while retaining the explicit masking destination."""
        for group_selected in (False, True):
            with self.subTest(group=group_selected):
                self.window.clear_traffic_masking_lock()
                self.window.deselect()
                if group_selected:
                    self.window.group = self.group
                else:
                    self.window.contact = self.alice
                self.window.bind_traffic_masking()
                uid = self.window.uid_bytes
                self.contacts.has_onion_pub_key.return_value = False
                self.groups.has_group_id.return_value = False
                self.window.update_window(cast(GroupList, self.groups))
                self.assertFalse(self.window.is_selected)
                self.assertEqual(self.window.traffic_masking_uid, uid)
        self.window.update_window(cast(GroupList, self.groups))
        self.assertFalse(self.window.is_selected)


if __name__ == '__main__':
    unittest.main()
