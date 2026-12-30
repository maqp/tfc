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
from typing import Any, Callable, cast, Optional as O
from unittest.mock import Mock

from src.backend.receiver.commands.management.manage_groups import (
    get_contact_pub_keys,
    group_add,
    group_create,
    group_delete,
    group_remove,
    group_rename,
)
from src.backend.receiver.payload_buffer import PayloadBuffer
from src.backend.transmitter.commands.profile_group import (
    serialize_group_add_payload,
    serialize_group_create_payload,
    serialize_group_identity_payload,
    serialize_group_remove_payload,
    serialize_group_rename_payload,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import Origin, RxCommand
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import RxWindow, WindowList
from tests.factories import create_contact


class Contacts:
    """Provide two real contacts owned by one profile."""

    def __init__(self) -> None:
        self.alice = create_contact()
        self.bob = create_contact('Bob', profile_pub_key=self.alice.profile_pub_key)

    def get_contacts_for_profile(self, profile_pub_key: Any) -> list[Any]:
        """Return contacts only for their owning profile."""
        return [contact for contact in (self.alice, self.bob) if contact.profile_pub_key == profile_pub_key]

    def get_contact_by_pub_key(self, public_key: Any, profile_pub_key: Any) -> Any:
        """Resolve a profile-bound contact identity."""
        return next(contact for contact in self.get_contacts_for_profile(profile_pub_key)
                    if contact.onion_pub_key == public_key)

    def get_list_of_nicks(self, **_kwargs: Any) -> list[Any]:
        """Expose nicknames to group-name validation."""
        return [contact.nick for contact in (self.alice, self.bob)]


class Groups:
    """Retain real Group entities behind the handler-facing repository API."""

    def __init__(self, settings: Any) -> None:
        self.settings = settings
        self.stores   = 0
        self.items: list[Group] = []

    def __iter__(self) -> Any:
        return iter(self.items)

    def size_for_profile(self, profile_pub_key: Any) -> int:
        """Count groups owned by one profile."""
        return sum(group.profile_pub_key == profile_pub_key for group in self.items)

    def add_group(self, name: GroupName, group_id: GroupID, log: Any, notify: Any,
                  members: list[Any], profile_pub_key: Any) -> None:
        """Create and retain a real group."""
        self.items.append(Group(name,
                                group_id,
                                BoolLogMessages(log),
                                BoolShowNotifications(notify),
                                members,
                                self.settings,
                                self.store_groups,
                                profile_pub_key))

    def get_group(self, name: GroupName, profile_pub_key: Any) -> Group:
        """Find a group by name within the specified profile."""
        return next(group for group in self.items
                    if group.group_name == name and group.profile_pub_key == profile_pub_key)

    def get_group_by_id(self, group_id: GroupID, profile_pub_key: Any) -> Group:
        """Resolve a group by stable ID and profile."""
        try:
            return next(group for group in self.items
                        if group.group_id == group_id and group.profile_pub_key == profile_pub_key)
        except StopIteration as exc:
            raise KeyError(group_id) from exc

    def has_group_id(self, group_id: GroupID, profile_pub_key: Any) -> bool:
        """Return whether a profile owns the ID."""
        return any(group.group_id == group_id and group.profile_pub_key == profile_pub_key for group in self.items)

    def remove_group_by_id(self, group_id: GroupID, profile_pub_key: Any) -> None:
        """Remove the exact profile-scoped group."""
        self.items.remove(self.get_group_by_id(group_id, profile_pub_key))

    def store_groups(self) -> None:
        """Record a persistent write."""
        self.stores += 1

    def get_list_of_group_names(self) -> list[GroupName]:
        """Expose names to validation."""
        return [group.group_name for group in self.items]


class Windows:
    """Record visible group windows and system messages."""

    def __init__(self) -> None:
        self.created  : list[WindowUID]       = []
        self.removed  : list[WindowUID]       = []
        self.messages : list[tuple[Any, ...]] = []
        self.sys_msg_win = SimpleNamespace(
            add_new_system_message=lambda *args, **kwargs: self.messages.append(args + (kwargs,)))

    def get_or_create_window(self, uid: WindowUID) -> object:
        """Record group-window creation."""
        self.created.append(uid)
        return object()

    def remove_window(self, uid: WindowUID) -> None:
        """Record group-window removal."""
        self.removed.append(uid)


class TestReceiverGroupManagement(unittest.TestCase):
    """Test accepted membership, limits, mutations, and profile isolation."""

    def setUp(self) -> None:
        """Create real contacts and an empty group repository."""
        self.ts       = datetime(2026, 1, 2)
        self.settings = SimpleNamespace(max_number_of_group_members=2, max_number_of_groups=2,
                                        log_messages_by_default=True, show_notifications_by_default=True)
        self.contacts = Contacts()
        self.groups   = Groups(self.settings)
        self.windows  = Windows()
        self.profile  = self.contacts.alice.profile_pub_key
        self.group_id = GroupID(b'WORK')

    @staticmethod
    def command(header: RxCommand, payload: bytes) -> SerializedCommand:
        """Wrap authenticated command payload bytes."""
        return SerializedCommand(header, payload)

    def create_group(self, members: O[tuple[OnionPublicKeyContact, ...]] = None) -> Group:
        """Create the standard Work group through the production handler."""
        selected = members if members is not None else (self.contacts.alice.onion_pub_key,)
        payload  = serialize_group_create_payload(self.profile,
                                                  self.group_id,
                                                  GroupName('Work'), selected)

        group_create(self.command(RxCommand.GROUP_CREATE, payload),
                     self.ts,
                     cast(WindowList, cast(object, self.windows)),
                     cast(ContactList, cast(object, self.contacts)),
                     cast(GroupList, cast(object, self.groups)),
                     cast(Settings, cast(object, self.settings)))

        return self.groups.get_group_by_id(self.group_id, self.profile)

    def test_contact_keys_are_profile_scoped_typed_identities(self) -> None:
        """Return only contacts owned by the authenticated profile."""
        contact_list = cast(ContactList, cast(object, self.contacts))

        other = create_contact('Charlie')
        self.assertEqual(get_contact_pub_keys(contact_list, self.profile),
                         {self.contacts.alice.onion_pub_key, self.contacts.bob.onion_pub_key})
        self.assertNotIn(other.onion_pub_key, get_contact_pub_keys(contact_list, self.profile))

    def test_create_ignores_unknown_members_and_opens_exact_group_window(self) -> None:
        """Create a real group using only known profile contacts."""
        unknown = create_contact('Charlie').onion_pub_key
        group   = self.create_group((self.contacts.alice.onion_pub_key, unknown))

        self.assertEqual(group.get_list_of_member_pub_keys(),
                         [self.contacts.alice.onion_pub_key])
        self.assertEqual(self.windows.created, [WindowUID.for_group(group)])
        self.assertEqual(self.windows.messages[0][1], 'Created new group Work.')

    def test_create_enforces_member_and_group_limits_before_mutation(self) -> None:
        """Reject oversized membership and a full profile group directory."""
        window_list  = cast(WindowList, cast(object, self.windows))
        contact_list = cast(ContactList, cast(object, self.contacts))
        group_list   = cast(GroupList, cast(object, self.groups))
        settings     = cast(Settings, cast(object, self.settings))

        self.settings.max_number_of_group_members = 0

        payload = serialize_group_create_payload(self.profile,
                                                 self.group_id,
                                                 GroupName('Work'),
                                                 (self.contacts.alice.onion_pub_key,))

        with self.assertRaisesRegex(SoftError, 'only allow 0 members'):
            group_create(self.command(RxCommand.GROUP_CREATE, payload),
                         self.ts,
                         window_list,
                         contact_list,
                         group_list,
                         settings)

        self.assertEqual(self.groups.items, [])
        self.settings.max_number_of_group_members = 2
        self.settings.max_number_of_groups        = 0

        with self.assertRaisesRegex(SoftError, 'only allow 0 groups'):
            group_create(self.command(RxCommand.GROUP_CREATE, payload),
                         self.ts,
                         window_list,
                         contact_list,
                         group_list,
                         settings)

        self.assertEqual(self.groups.items, [])

    def test_group_commands_refresh_existing_window_without_losing_history(self) -> None:
        """Keep the same conversation while members and its display name change."""
        window_list  = cast(WindowList, cast(object, self.windows))
        contact_list = cast(ContactList, cast(object, self.contacts))
        group_list   = cast(GroupList, cast(object, self.groups))
        settings     = cast(Settings, cast(object, self.settings))

        group = self.create_group()
        alice, bob = self.contacts.alice, self.contacts.bob
        uid = WindowUID.for_group(group)
        contacts = Mock()
        contacts.get_contact_by_window_uid.side_effect = KeyError(uid)
        contacts.has_pub_key.return_value = True
        contacts.get_nick_by_pub_key.return_value = alice.nick
        groups = Mock()
        groups.get_group_by_window_uid.side_effect = lambda selected: (
            self.groups.get_group_by_id(self.group_id, self.profile) if selected == uid else None)
        window = RxWindow(settings, contacts, groups, PayloadBuffer(), uid)
        window.add_new_message(self.ts, alice, Origin.CONTACT, 'Before the membership change')
        history = list(window)
        self.assertEqual(window.window_contacts, [alice])

        add = serialize_group_add_payload(self.profile, self.group_id, (bob.onion_pub_key,))
        group_add(self.command(RxCommand.GROUP_ADD, add), self.ts, window_list,
                  contact_list, group_list, settings)
        self.assertEqual(window.window_contacts, [alice, bob])

        remove = serialize_group_remove_payload(self.profile, self.group_id, (alice.onion_pub_key,))
        group_remove(self.command(RxCommand.GROUP_REMOVE, remove), self.ts, window_list,
                     contact_list, group_list)
        self.assertEqual(window.window_contacts, [bob])

        rename = serialize_group_rename_payload(self.profile, self.group_id, GroupName('Team'))
        group_rename(self.command(RxCommand.GROUP_RENAME, rename), self.ts, window_list,
                     contact_list, group_list)
        self.assertEqual(window.window_name.value, 'Team')
        self.assertEqual(window.window_uid, uid)
        self.assertEqual(list(window), history)

    def test_add_filters_unknown_and_existing_members_and_enforces_final_capacity(self) -> None:
        """Add only new known members without exceeding configured capacity."""
        window_list  = cast(WindowList, cast(object, self.windows))
        contact_list = cast(ContactList, cast(object, self.contacts))
        group_list   = cast(GroupList, cast(object, self.groups))
        settings     = cast(Settings, cast(object, self.settings))

        group   = self.create_group()
        unknown = create_contact('Charlie').onion_pub_key
        payload = serialize_group_add_payload(self.profile,
                                              self.group_id,
                                              (self.contacts.alice.onion_pub_key, self.contacts.bob.onion_pub_key, unknown))

        group_add(self.command(RxCommand.GROUP_ADD, payload),
                  self.ts,
                  window_list,
                  contact_list,
                  group_list,
                  settings)

        self.assertEqual(set(group.get_list_of_member_pub_keys()),
                         {self.contacts.alice.onion_pub_key, self.contacts.bob.onion_pub_key})
        self.settings.max_number_of_group_members = 1

        group.members = [self.contacts.alice]

        with self.assertRaisesRegex(SoftError, 'only allow 1 members'):
            group_add(self.command(RxCommand.GROUP_ADD, payload),
                      self.ts,
                      window_list,
                      contact_list,
                      group_list,
                      settings)

    def test_add_and_remove_reject_unknown_group_id(self) -> None:
        """Reject mutations outside the authenticated profile group catalog."""
        payload_add    = serialize_group_add_payload(   self.profile, self.group_id, ())
        payload_remove = serialize_group_remove_payload(self.profile, self.group_id, ())

        for handler, payload in ((group_add, payload_add), (group_remove, payload_remove)):
            with self.subTest(handler=handler), self.assertRaisesRegex(SoftError, 'No group with ID'):

                args: list[Any] = [self.command(RxCommand.GROUP_ADD, payload),
                                   self.ts,
                                   self.windows,
                                   self.contacts,
                                   self.groups]

                if handler is group_add:
                    args.append(self.settings)

                handler(*args)

    def test_remove_deletes_only_known_current_members(self) -> None:
        """Preserve members absent from the authenticated removal intersection."""
        group   = self.create_group((self.contacts.alice.onion_pub_key, self.contacts.bob.onion_pub_key))
        unknown = create_contact('Charlie').onion_pub_key
        payload = serialize_group_remove_payload(self.profile,
                                                 self.group_id,
                                                 (self.contacts.alice.onion_pub_key, unknown))

        group_remove(self.command(RxCommand.GROUP_REMOVE, payload),
                     self.ts,
                     cast(WindowList, cast(object, self.windows)),
                     cast(ContactList, cast(object, self.contacts)),
                     cast(GroupList, cast(object, self.groups)))

        self.assertEqual(group.get_list_of_member_pub_keys(), [self.contacts.bob.onion_pub_key])
        self.assertEqual(self.windows.messages[-1][1], 'Removed members from group Work.')

    def test_delete_removes_window_and_only_profile_scoped_group(self) -> None:
        """Delete the selected group and report its trusted name."""
        window_list = cast(WindowList, cast(object, self.windows))
        group_list  = cast(GroupList, cast(object, self.groups))

        group   = self.create_group()
        payload = serialize_group_identity_payload(self.profile, self.group_id)

        group_delete(self.command(RxCommand.GROUP_DELETE, payload),
                     self.ts,
                     window_list,
                     group_list)

        self.assertEqual(self.windows.removed, [WindowUID.for_group(group)])
        self.assertEqual(self.groups.items, [])
        self.assertEqual(self.windows.messages[-1][1], "Removed group 'Work'.")

        with self.assertRaisesRegex(SoftError, 'No group with ID'):
            group_delete(self.command(RxCommand.GROUP_DELETE, payload), self.ts,
                         window_list, group_list)

    def test_rename_validates_name_persists_and_reports_visible_change(self) -> None:
        """Rename an existing group and reject collisions or absent IDs."""
        window_list  = cast(WindowList, cast(object, self.windows))
        contact_list = cast(ContactList, cast(object, self.contacts))
        group_list   = cast(GroupList, cast(object, self.groups))

        group   = self.create_group()
        payload = serialize_group_rename_payload(self.profile, self.group_id, GroupName('Cypherpunks'))

        group_rename(self.command(RxCommand.GROUP_RENAME, payload),
                     self.ts,
                     window_list,
                     contact_list,
                     group_list)

        self.assertEqual(group.group_name, GroupName('Cypherpunks'))
        self.assertEqual(self.windows.messages[-1][1], "Renamed group 'Work' to 'Cypherpunks'.")
        self.assertEqual(self.windows.messages[-1][-1], {})

        missing = serialize_group_rename_payload(self.profile, GroupID(b'NONE'), GroupName('4Alice'))
        with self.assertRaisesRegex(SoftError, 'No group with ID'):
            group_rename(self.command(RxCommand.GROUP_RENAME, missing), self.ts, window_list,
                         contact_list, group_list)

        collision = serialize_group_rename_payload(self.profile, self.group_id, GroupName(self.contacts.alice.nick.value))
        with self.assertRaises(SoftError):
            group_rename(self.command(RxCommand.GROUP_RENAME, collision), self.ts, window_list,
                         contact_list, group_list)

    def test_handlers_translate_malformed_payloads_without_mutation(self) -> None:
        """Reject every malformed command at its parser boundary."""
        handlers: list[tuple[Callable[..., None], str, bool]] = [
            (group_create, 'creation',      True),
            (group_add,    'addition',      True),
            (group_remove, 'removal',       False),
            (group_delete, 'profile scope', False),
            (group_rename, 'rename',        False)]

        for handler, message, has_settings in handlers:
            args: list[Any] = [SerializedCommand(RxCommand.GROUP_CREATE, b'invalid'),
                               self.ts,
                               self.windows,
                               self.contacts,
                               self.groups]

            if handler is group_delete:
                args = [args[0], self.ts, self.windows, self.groups]
            elif has_settings:
                args.append(self.settings)
            with self.subTest(handler=handler), self.assertRaisesRegex(SoftError, message):
                handler(*args)

        self.assertEqual(self.groups.items, [])


if __name__ == '__main__':
    unittest.main()
