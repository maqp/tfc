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

from queue import Queue
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.group_backend import GroupManagementBackend
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import ContactSettingValueHeader, KexStatus, RxCommand
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.db_settings import Settings
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin
from tests.factories import create_contact, nick_to_profile_pub_key


def create_eligible_contact(nick: str = 'Alice'):
    """Create a real contact eligible for group membership."""
    contact = create_contact(nick)
    contact.kex_status = KexStatus.PUB_KEY_UNVERIFIED_TOFU
    return contact


class ContactRepository:
    """Resolve real contacts by account or public key."""

    def __init__(self, *contacts) -> None:
        self.contacts = list(contacts)

    def get_contact_by_address_or_nick(self, selector):
        """Resolve a contact by its exact nickname or account."""
        return next(contact for contact in self.contacts
                    if selector in (contact.nick.value, contact.onion_address))

    def get_contact_by_pub_key(self, public_key):
        """Resolve a contact by its public key."""
        return next(contact for contact in self.contacts if contact.onion_pub_key == public_key)

    def get_list_of_nicks(self):
        """Return all stored contact nicknames."""
        return [contact.nick for contact in self.contacts]


class GroupRepository:
    """Retain real groups and record persistence."""

    def __init__(self, *groups) -> None:
        self.groups = list(groups)
        self.stores = 0

    def __iter__(self):
        return iter(self.groups)

    def get_groups_for_profile(self, profile_pub_key):
        """Return groups owned by one local profile."""
        return [group for group in self.groups if group.profile_pub_key == profile_pub_key]

    def get_group(self, group_name):
        """Resolve a group by name."""
        return next(group for group in self.groups if group.group_name == group_name)

    def get_group_by_id(self, group_id):
        """Resolve a group by its typed identifier."""
        return next(group for group in self.groups if group.group_id == group_id)

    def has_group_id(self, group_id):
        """Report whether a group identifier is already stored."""
        return any(group.group_id == group_id for group in self.groups)

    def get_list_of_group_names(self):
        """Return all stored group names."""
        return [group.group_name for group in self.groups]

    def store_groups(self) -> None:
        """Record one persistent write."""
        self.stores += 1

    def remove_group_by_id(self, group_id) -> None:
        """Remove a group by ID and persist the change."""
        self.groups = [group for group in self.groups if group.group_id != group_id]
        self.stores += 1


def create_group(name='Workroom', *, members=None, profile_pub_key=None) -> Group:
    """Create a deterministic real group."""
    owner = profile_pub_key or nick_to_profile_pub_key('Work')
    return Group(GroupName(name), GroupID(b'GRP1'), BoolLogMessages(True),
                 BoolShowNotifications(True), list(members or []),
                 cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))), Mock(), owner)


class Backend(GroupManagementBackend):
    """Compose group management with deterministic repositories."""

    contact_list  : Any
    group_list    : Any
    settings      : Any
    queues        : Any
    window        : Any
    master_key    : Any
    onion_service : Any

    def __init__(self, *contacts, group=None, masking=False) -> None:
        self.contact_list = ContactRepository(*contacts)
        self.group_list   = GroupRepository(*(()) if group is None else (group,))
        self.settings     = SimpleNamespace(traffic_masking=masking, max_number_of_group_members=10)
        self.queues       = SimpleNamespace(log_setting=Queue())
        self.window       = SimpleNamespace(group                = None,
                                            traffic_masking_uid  = None,
                                            traffic_masking_name = '',
                                            deselect             = Mock())
        self.master_key   = object()
        active = contacts[0].profile_pub_key if contacts else nick_to_profile_pub_key('Work')
        self.onion_service = SimpleNamespace(profiles=SimpleNamespace(active_profile_pub_key=active))


class TestGroupValidation(unittest.TestCase):
    """Test group display and input validation."""

    def setUp(self) -> None:
        """Create one eligible member and its group."""
        self.alice   = create_eligible_contact()
        self.group   = create_group(members=[self.alice])
        self.backend = Backend(self.alice, group=self.group)

    def test_lists_only_groups_for_the_active_profile(self) -> None:
        """Return immutable summaries scoped to the selected local profile."""
        other = create_group('Other', profile_pub_key=nick_to_profile_pub_key('Cypherpunks'))
        self.backend.group_list.groups.append(other)
        displays = self.backend.list_groups()
        self.assertEqual([display.name for display in displays], ['Workroom'])

    def test_lists_an_explicit_profiles_groups_without_changing_active_owner(self) -> None:
        """Scope the same group ID to its chosen owner without switching profiles."""
        other = create_group('Home room', profile_pub_key=nick_to_profile_pub_key('Home'))
        self.backend.group_list.groups.append(other)

        displays = self.backend.list_groups(other.profile_pub_key)

        self.assertEqual([(display.name, display.group_id) for display in displays],
                         [('Home room', other.group_id.hr_value)])
        self.assertEqual(self.backend.onion_service.profiles.active_profile_pub_key, self.alice.profile_pub_key)
        self.assertEqual([display.name for display in self.backend.list_groups()], ['Workroom'])
        self.assertEqual(self.backend.group_list.stores, 0)

    @patch('src.backend.transmitter.commands.management.group_backend.validate_group_name')
    def test_strips_group_name_before_shared_validation(self, validate: Mock) -> None:
        """Trim surrounding whitespace before validating the group name."""
        self.backend.validate_new_group_name(' Workroom ')
        validate.assert_called_once_with('Workroom', self.backend.contact_list, self.backend.group_list)

    def test_validates_new_group_id_and_rejects_invalid_or_duplicate_values(self) -> None:
        """Translate malformed IDs and prevent duplicate local group identities."""
        self.backend.validate_new_group_id(str(GroupID(b'NEW1')))
        with self.assertRaisesRegex(ValidationError, 'Invalid group ID'):
            self.backend.validate_new_group_id('bad')
        with self.assertRaisesRegex(ValidationError, 'matching ID already exists'):
            self.backend.validate_new_group_id(str(self.group.group_id))


class TestGroupCreation(unittest.TestCase):
    """Test creation and join announcements."""

    def setUp(self) -> None:
        """Create eligible contacts for group creation and joining."""
        self.alice   = create_eligible_contact()
        self.bob     = create_eligible_contact('Bob')
        self.backend = Backend(self.alice, self.bob)

    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.group_create')
    @patch('src.backend.transmitter.commands.management.group_backend.validate_group_name')
    def test_create_announces_only_eligible_members(self,
                                                    validate_name: Mock,
                                                    group_create: Mock,
                                                    queue_relay: Mock,
                                                    ) -> None:
        """Create Receiver state before emitting the profile-scoped Relay invite."""
        self.bob.kex_status = KexStatus.PUB_KEY_PENDING

        group = create_group(members=[self.alice])
        self.backend.group_list.groups.append(group)

        display = self.backend.create_group(' Workroom ', ['Alice', 'Bob'])
        self.assertEqual(display.name, 'Workroom')
        self.assertEqual(group_create.call_args.args[1], [self.alice.onion_pub_key])

        datagram = queue_relay.call_args.args[1]
        self.assertIsInstance(datagram, DatagramGroupInvite)
        self.assertEqual(list(datagram), [self.alice.onion_pub_key])

    @patch('src.backend.transmitter.commands.management.group_backend.group_create')
    @patch('src.backend.transmitter.commands.management.group_backend.validate_group_name')
    def test_create_rejects_empty_or_masked_membership(self, validate_name: Mock, group_create: Mock) -> None:
        """Do not create or disclose an empty group or any group while masking."""
        self.alice.kex_status = KexStatus.PUB_KEY_PENDING
        with self.assertRaisesRegex(ValidationError, 'Select at least one contact'):
            self.backend.create_group('Workroom', ['Alice'])
        self.backend.settings.traffic_masking = True
        with self.assertRaises(SoftError):
            self.backend.create_group('Workroom', ['Alice'])
        group_create.assert_not_called()

    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.group_create')
    @patch('src.backend.transmitter.commands.management.group_backend.validate_group_name')
    @patch.object(GroupManagementBackend, 'validate_new_group_id')
    def test_join_preserves_supplied_group_id(self,
                                              validate_id: Mock,
                                              validate_name: Mock,
                                              group_create: Mock,
                                              queue_relay: Mock,
                                              ) -> None:
        """Use the validated external ID for local creation and the Relay join."""
        group = create_group(members=[self.alice])
        self.backend.group_list.groups.append(group)
        group_id = str(GroupID(b'GRP1'))
        self.backend.join_group('Workroom', group_id, ['Alice'])
        self.assertEqual(group_create.call_args.kwargs['group_id'], GroupID(b'GRP1'))
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramGroupJoin)


class TestGroupChanges(unittest.TestCase):
    """Test atomic group edits and serialized effects."""

    def setUp(self) -> None:
        """Create a persisted group for updates and removal."""
        self.alice   = create_eligible_contact()
        self.bob     = create_eligible_contact('Bob')
        self.charlie = create_eligible_contact('Charlie')
        self.group   = create_group(members=[self.alice, self.bob])
        self.backend = Backend(self.alice, self.bob, self.charlie, group=self.group)

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_rename_queues_profile_identity_and_updates_masking_label(self, queue_command: Mock) -> None:
        """Persist a changed name and bind the Receiver command to the group identity."""
        self.backend.window.traffic_masking_uid = WindowUID.for_group(self.group).raw_bytes
        display = self.backend.change_group_name(str(self.group.group_id), ' Friends ')
        self.assertEqual(display.name, 'Friends')
        self.assertEqual(self.backend.window.traffic_masking_name, 'Friends')
        self.assertEqual(self.backend.group_list.stores, 1)
        self.assertEqual(queue_command.call_args.args[2].raw_bytes[:2], RxCommand.GROUP_RENAME)
        queue_command.reset_mock()
        self.backend.change_group_name(str(self.group.group_id), 'Friends')
        queue_command.assert_not_called()

    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_member_edit_adds_then_removes_with_exact_snapshots(self,
                                                                queue_command: Mock,
                                                                queue_relay: Mock,
                                                                ) -> None:
        """Expose additions and removals against their respective membership snapshots."""
        self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                          ['Bob', 'Charlie'], True, True)
        self.assertEqual(set(self.group.get_list_of_member_pub_keys()),
                         {self.bob.onion_pub_key, self.charlie.onion_pub_key})
        commands = [call.args[2].raw_bytes[:2] for call in queue_command.call_args_list]
        self.assertEqual(commands, [RxCommand.GROUP_ADD, RxCommand.GROUP_REMOVE])
        datagrams = [call.args[1] for call in queue_relay.call_args_list]
        self.assertIsInstance(datagrams[0], DatagramGroupAddMember)
        self.assertIsInstance(datagrams[1], DatagramGroupRemMember)
        self.assertEqual(set(datagrams[0]) - {self.alice.onion_pub_key, self.bob.onion_pub_key},
                         {self.charlie.onion_pub_key})
        self.assertEqual(set(datagrams[1]) - {self.bob.onion_pub_key, self.charlie.onion_pub_key},
                         {self.alice.onion_pub_key})

    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_member_replacement_accepts_a_group_already_at_capacity(self,
                                                                    queue_command: Mock,
                                                                    queue_relay: Mock,
                                                                    ) -> None:
        """Replacing Alice with Charlie should keep a full two-member group valid."""
        self.backend.settings.max_number_of_group_members = 2
        self.group.settings.max_number_of_group_members = 2
        self.assertEqual(len(self.group), 2)

        # Remove Alice first so neither endpoint exceeds the two-member capacity.
        self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                          ['Bob', 'Charlie'], True, True)

        self.assertEqual(set(self.group.get_list_of_member_pub_keys()),
                         {self.bob.onion_pub_key, self.charlie.onion_pub_key})
        self.assertEqual([call.args[2].raw_bytes[:2] for call in queue_command.call_args_list],
                         [RxCommand.GROUP_REMOVE, RxCommand.GROUP_ADD])
        self.assertEqual([type(call.args[1]) for call in queue_relay.call_args_list],
                         [DatagramGroupRemMember, DatagramGroupAddMember])
        removal, addition = [call.args[1] for call in queue_relay.call_args_list]
        self.assertEqual(set(removal), {self.alice.onion_pub_key, self.bob.onion_pub_key})
        self.assertEqual(set(addition), {self.bob.onion_pub_key, self.charlie.onion_pub_key})

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_settings_queue_in_order_and_store_once(self, queue_command: Mock) -> None:
        """Apply changed logging and notifications as one persistent update."""
        self.backend._apply_group_setting_changes(self.group, False, False)  # noqa: SLF001
        self.assertFalse(self.group.log_messages)
        self.assertFalse(self.group.notifications)
        self.assertEqual(self.backend.group_list.stores, 1)
        commands = [call.args[2] for call in queue_command.call_args_list]
        self.assertEqual([command.raw_bytes[:2] for command in commands], [RxCommand.CH_LOGGING, RxCommand.CH_NOTIFY])
        expected_suffix = WindowUID.for_group(self.group).raw_bytes
        self.assertTrue(all(command.command_bytes == bytes(ContactSettingValueHeader.DISABLE) + expected_suffix
                            for command in commands))

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_preview_toggle_persists_and_queues_the_profile_scoped_value(self, queue_command: Mock) -> None:
        """Enable and disable previews through group details, with no effects for a repeated value."""
        for enabled, header in ((True, ContactSettingValueHeader.ENABLE),
                                (False, ContactSettingValueHeader.DISABLE)):
            with self.subTest(enabled=enabled):
                queue_command.reset_mock()
                stores_before = self.backend.group_list.stores

                display = self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                                             ['Alice', 'Bob'], True, True,
                                                             show_message_preview=enabled)

                self.assertEqual(self.group.show_message_preview, enabled)
                self.assertEqual(display.show_message_preview, enabled)
                self.assertTrue(self.group.log_messages)
                self.assertTrue(self.group.notifications)
                self.assertEqual(self.group.members, [self.alice, self.bob])
                self.assertEqual(self.backend.group_list.stores, stores_before + 1)
                queue_command.assert_called_once()
                self.assertEqual(queue_command.call_args.args[2].raw_bytes,
                                 RxCommand.CH_MSG_PREVIEW + bytes(header) + WindowUID.for_group(self.group).raw_bytes)
                self.assertTrue(self.backend.queues.log_setting.empty())

                queue_command.reset_mock()
                self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                                  ['Alice', 'Bob'], True, True,
                                                  show_message_preview=enabled)
                queue_command.assert_not_called()
                self.assertEqual(self.backend.group_list.stores, stores_before + 1)

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_combined_settings_queue_preview_last_and_store_once(self, queue_command: Mock) -> None:
        """Persist all three preferences together and preserve their Receiver command order."""
        self.backend.change_group_details(str(self.group.group_id), 'Workroom', ['Alice', 'Bob'], False, False,
                                          show_message_preview=True)
        suffix   = WindowUID.for_group(self.group).raw_bytes
        commands = [call.args[2].raw_bytes for call in queue_command.call_args_list]
        self.assertEqual(commands, [RxCommand.CH_LOGGING + bytes(ContactSettingValueHeader.DISABLE) + suffix,
                                    RxCommand.CH_NOTIFY + bytes(ContactSettingValueHeader.DISABLE) + suffix,
                                    RxCommand.CH_MSG_PREVIEW + bytes(ContactSettingValueHeader.ENABLE) + suffix])
        self.assertEqual((self.group.log_messages, self.group.notifications, self.group.show_message_preview),
                         (False, False, True))
        self.assertEqual(self.backend.group_list.stores, 1)

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_masking_rejects_preview_change_before_mutation(self, queue_command: Mock) -> None:
        """Keep the group and Receiver unchanged when masking prevents a preview update."""
        self.backend.settings.traffic_masking = True
        with self.assertRaises(SoftError):
            self.backend.change_group_details(str(self.group.group_id), 'Friends', ['Alice', 'Bob'], True, True,
                                              show_message_preview=True)
        self.assertFalse(self.group.show_message_preview)
        self.assertEqual(self.group.group_name, GroupName('Workroom'))
        self.assertEqual(self.backend.group_list.stores, 0)
        queue_command.assert_not_called()

    def test_rejects_oversized_or_masked_edits_before_mutation(self) -> None:
        """Validate the complete requested state before changing local membership."""
        self.backend.settings.max_number_of_group_members = 1
        with self.assertRaisesRegex(RuntimeError, 'only allow 1 members'):
            self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                              ['Alice', 'Bob'], True, True)
        self.backend.settings.max_number_of_group_members = 10
        self.backend.settings.traffic_masking = True
        with self.assertRaises(SoftError):
            self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                              ['Alice'], True, True)
        with self.assertRaises(SoftError):
            self.backend.change_group_details(str(self.group.group_id), 'Workroom',
                                              ['Alice', 'Bob'], False, True)
        self.assertEqual(set(self.group.get_list_of_member_pub_keys()),
                         {self.alice.onion_pub_key, self.bob.onion_pub_key})

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_masking_sender_receives_changed_log_setting(self, queue_command: Mock) -> None:
        """Synchronize the next masking packet with an authorized logging change."""
        self.backend.settings.traffic_masking = True
        with patch('src.backend.transmitter.commands.management.group_backend.raise_if_traffic_masking'):
            self.backend._apply_group_setting_changes(self.group, False, True)  # noqa: SLF001
        self.assertEqual(self.backend.queues.log_setting.get_nowait(), BoolLogMessages(False))

    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_member_changes_support_addition_only_removal_only_and_noop(self,
                                                                        queue_command: Mock,
                                                                        queue_relay: Mock,
                                                                        ) -> None:
        """Apply one-sided membership deltas and avoid effects for identical membership."""
        self.backend._apply_group_member_changes(  # noqa: SLF001
            self.group, {self.alice.onion_pub_key})
        self.assertEqual(self.group.get_list_of_member_pub_keys(), [self.alice.onion_pub_key])
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramGroupRemMember)

        queue_command.reset_mock()
        queue_relay.reset_mock()
        self.backend._apply_group_member_changes(  # noqa: SLF001
            self.group, {self.alice.onion_pub_key, self.charlie.onion_pub_key})
        self.assertEqual(set(self.group.get_list_of_member_pub_keys()),
                         {self.alice.onion_pub_key, self.charlie.onion_pub_key})
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramGroupAddMember)

        queue_command.reset_mock()
        queue_relay.reset_mock()
        self.backend._apply_group_member_changes(  # noqa: SLF001
            self.group, set(self.group.get_list_of_member_pub_keys()))
        queue_command.assert_not_called()
        queue_relay.assert_not_called()

    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_rename_without_matching_masking_lock_preserves_label(self, queue_command: Mock) -> None:
        """Keep an unrelated masking-window label intact during group rename."""
        self.backend.window.traffic_masking_uid  = b'other-window'
        self.backend.window.traffic_masking_name = 'Other'
        self.backend._apply_group_name_change(self.group, 'Friends')  # noqa: SLF001
        self.assertEqual(self.backend.window.traffic_masking_name, 'Other')


class TestGroupRemoval(unittest.TestCase):
    """Test local, Receiver, and Relay group cleanup."""

    @patch('src.backend.transmitter.commands.management.group_backend.MessageLog')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_removal_orders_commands_and_suppresses_missing_local_logs(self,
                                                                       queue_command: Mock,
                                                                       queue_relay: Mock,
                                                                       message_log: Mock,
                                                                       ) -> None:
        """Remove history and group state while preserving exact profile scope."""
        alice   = create_eligible_contact()
        group   = create_group(members=[alice])
        backend = Backend(alice, group=group)

        backend.window.group = group
        message_log.return_value.remove_logs.side_effect = SoftError('missing', output=False)
        message = backend.remove_group(str(group.group_id))
        self.assertEqual(message, "Removed group 'Workroom'.")

        commands = [call.args[2] for call in queue_command.call_args_list]
        self.assertEqual([command.raw_bytes[:2] for command in commands], [RxCommand.LOG_REMOVE, RxCommand.GROUP_DELETE])
        self.assertEqual(commands[0].command_bytes,
                         group.profile_pub_key.public_bytes_raw + group.group_id.raw_bytes)
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramGroupExit)
        self.assertEqual(backend.group_list.groups, [])
        backend.window.deselect.assert_called_once_with()

    @patch('src.backend.transmitter.commands.management.group_backend.MessageLog')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.group_backend.queue_command')
    def test_removing_unselected_group_preserves_window(self,
                                                        queue_command: Mock,
                                                        queue_relay: Mock,
                                                        message_log: Mock,
                                                        ) -> None:
        """Do not deselect a window that points at a different group."""
        alice   = create_eligible_contact()
        removed = create_group(members=[alice])
        backend = Backend(alice, group=removed)
        backend.window.group          = create_group('Other', members=[alice])
        backend.window.group.group_id = GroupID(b'GRP2')
        backend.remove_group(str(removed.group_id))
        backend.window.deselect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
