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

from src.backend.transmitter.commands.management.manage_groups import group_create
from src.backend.transmitter.commands.profile_group import serialize_group_create_payload
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import TxQueue
from src.common.statics import RxCommand
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_masterkey import MasterKey
from tests.factories import create_contact


class Contacts:
    """Small in-memory contact repository retaining real contacts."""

    def __init__(self) -> None:
        self.alice   = create_contact()
        self.bob     = create_contact('Bob',     profile_pub_key=self.alice.profile_pub_key)
        self.charlie = create_contact('Charlie', profile_pub_key=self.alice.profile_pub_key)
        self.items   = [self.alice, self.bob, self.charlie]

    def get_list_of_group_eligible_pub_keys(self) -> list[Any]:
        """Expose Alice and Bob as eligible group members."""
        return [self.alice.onion_pub_key, self.bob.onion_pub_key]

    def get_list_of_nicks(self) -> list[Any]:
        """Return real nickname wrappers for validation."""
        return [contact.nick for contact in self.items]

    def get_contact_by_address_or_nick(self, selector: str) -> Any:
        """Resolve an eligible address to its real contact."""
        return next(contact for contact in self.items if selector in (contact.onion_address, contact.nick.value))

    def get_contact_by_pub_key(self, public_key: Any) -> Any:
        """Resolve a typed contact key."""
        return next(contact for contact in self.items if contact.onion_pub_key == public_key)


class Groups:
    """Small in-memory group repository constructing real groups."""

    def __init__(self, contacts: Contacts, *, size: int = 0) -> None:
        self.contacts     = contacts
        self.size         = size
        self.generated_id = GroupID(b'NEW1')

        self.groups   : dict[GroupID, Group] = {}
        self.settings : Any = None

    def size_for_profile(self) -> int:
        """Return the configured profile-local group count."""
        return self.size

    def new_group_id(self) -> GroupID:
        """Return the deterministic generated group ID."""
        return self.generated_id

    def add_group(self, name: GroupName, group_id: GroupID, log_messages: Any,
                  notifications: Any, *, members: list[Any]) -> None:
        """Construct and retain a real group."""
        self.groups[group_id] = Group(name, group_id, log_messages, notifications, members,
                                      self.settings, lambda: None, self.contacts.alice.profile_pub_key)

    def get_group_by_id(self, group_id: GroupID) -> Group:
        """Return a group by immutable ID."""
        return self.groups[group_id]

    def get_list_of_group_names(self) -> list[GroupName]:
        """Return the existing names used for validation."""
        return [group.group_name for group in self.groups.values()]


def settings(*, members: int = 3, groups: int = 3) -> Any:
    """Create the typed setting values consumed by group construction."""
    return SimpleNamespace(max_number_of_group_members   = members,
                           max_number_of_groups          = groups,
                           log_messages_by_default       = BoolLogMessages(True),
                           show_notifications_by_default = BoolShowNotifications(False))


class TestGroupCreate(unittest.TestCase):
    """Test validation, eligibility filtering, capacity, and command output."""

    def test_creates_real_group_from_eligible_unique_members(self) -> None:
        """Intersect purported members with eligible contacts and serialize accepted identities."""
        contacts        = Contacts()
        groups          = Groups(contacts)
        config          = settings()
        groups.settings = config
        supplied_id     = GroupID(b'WORK')

        with patch('src.backend.transmitter.commands.management.manage_groups.queue_command') as queue:
            group_create(GroupName('Work'),
                         [contacts.alice.onion_pub_key, contacts.bob.onion_pub_key,
                          contacts.charlie.onion_pub_key, contacts.alice.onion_pub_key],
                         cast(ContactList, cast(object, contacts)),
                         cast(GroupList, cast(object, groups)), config,
                         cast(TxQueue, object()), cast(MasterKey, object()), supplied_id)

        group = groups.get_group_by_id(supplied_id)
        self.assertEqual({contact.onion_pub_key for contact in group.members},
                         {contacts.alice.onion_pub_key, contacts.bob.onion_pub_key})
        command = queue.call_args.args[2]
        self.assertEqual(command.raw_bytes[:2], bytes(RxCommand.GROUP_CREATE))
        self.assertEqual(command.command_bytes,
                         serialize_group_create_payload(group.profile_pub_key, supplied_id,
                                                        GroupName('Work'),
                                                        [contact.onion_pub_key for contact in group.members]))

    def test_generates_group_id_when_none_is_supplied(self) -> None:
        """Use the repository ID generator for an ordinary create request."""
        contacts        = Contacts()
        groups          = Groups(contacts)
        config          = settings()
        groups.settings = config
        with patch('src.backend.transmitter.commands.management.manage_groups.queue_command'):
            group_create(GroupName('Work'), [],
                         cast(ContactList, cast(object, contacts)),
                         cast(GroupList, cast(object, groups)), config,
                         cast(TxQueue, object()), cast(MasterKey, object()))
        self.assertIn(groups.generated_id, groups.groups)

    def test_validation_error_becomes_clear_before_soft_error(self) -> None:
        """Present group-name validation failures without mutating group state."""
        contacts = Contacts()
        groups   = Groups(contacts)
        with patch('src.backend.transmitter.commands.management.manage_groups.validate_group_name',
                   side_effect=ValidationError('bad group')):
            with self.assertRaises(SoftError) as raised:
                group_create(GroupName('bad'), [],
                             cast(ContactList, cast(object, contacts)),
                             cast(GroupList, cast(object, groups)), settings(),
                             cast(TxQueue, object()), cast(MasterKey, object()))
        self.assertEqual(raised.exception.message, 'bad group')
        self.assertTrue(raised.exception.clear_before)
        self.assertEqual(groups.groups, {})

    def test_creation_accepts_last_group_slot_and_exact_unique_member_limit(self) -> None:
        """Duplicates must not prevent filling the final available group slot."""
        contacts = Contacts()
        groups = Groups(contacts, size=2)
        config = settings(members=2)
        groups.settings = config
        with patch('src.backend.transmitter.commands.management.manage_groups.queue_command') as queue:
            group_create(GroupName('Work'),
                         [contacts.alice.onion_pub_key, contacts.bob.onion_pub_key,
                          contacts.alice.onion_pub_key],
                         cast(ContactList, cast(object, contacts)), cast(GroupList, cast(object, groups)), config,
                         cast(TxQueue, object()), cast(MasterKey, object()))

        group = groups.get_group_by_id(groups.generated_id)
        self.assertEqual(len(group), 2)
        self.assertEqual(set(group.get_list_of_member_pub_keys()),
                         {contacts.alice.onion_pub_key, contacts.bob.onion_pub_key})
        queue.assert_called_once()
        self.assertEqual(queue.call_args.args[2].command_bytes,
                         serialize_group_create_payload(group.profile_pub_key, group.group_id,
                                                        group.group_name, group.get_list_of_member_pub_keys()))

    def test_member_and_group_capacity_fail_before_creation(self) -> None:
        """Enforce both configured bounds before adding persistent group state."""
        contacts = Contacts()

        cases: tuple[tuple[Any, Groups, str], ...] = (
            (settings(members=1), Groups(contacts),
             'Error: TFC settings only allow 1 members per group.'),
            (settings(groups=1), Groups(contacts, size=1),
             'Error: TFC settings only allow 1 groups.'))
        for config, groups, message in cases:
            groups.settings = config
            with self.subTest(message=message), self.assertRaises(SoftError) as raised:
                group_create(GroupName('Work'), [contacts.alice.onion_pub_key, contacts.bob.onion_pub_key],
                             cast(ContactList, cast(object, contacts)), cast(GroupList, cast(object, groups)), config,
                             cast(TxQueue, object()), cast(MasterKey, object()))
            self.assertEqual(raised.exception.message, message)
            self.assertEqual(groups.groups, {})


if __name__ == '__main__':
    unittest.main()
