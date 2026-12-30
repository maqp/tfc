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

from typing import Callable, cast
from unittest.mock import Mock, patch

from src.backend.receiver.commands.management.manage_order import parse_order
from src.backend.transmitter.commands.management.manage_order import OrderManagementBackend, serialize_order
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.entities.group_id import GroupID
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.order_mgmt import ConversationOrder
from src.common.queues import TxQueue
from src.common.statics import RxCommand
from src.common.types_custom import BoolTrafficMasking
from src.database.db_onion import OnionService
from tests.factories import nick_to_profile_pub_key
from tests.unittests.database import test_db_groups, test_db_onion


class TestSerializeOrder(unittest.TestCase):
    """Test bounded, unique raw-byte prefixes in order-command payloads."""

    def test_encodes_empty_single_unique_and_colliding_ids_without_changing_order(self) -> None:
        """Use the shortest shared width that uniquely identifies every complete ID."""
        self.assertEqual(serialize_order([]), b'\x01')
        self.assertEqual(serialize_order([b'ab']), b'\x01a')
        self.assertEqual(serialize_order([b'bb', b'aa']), b'\x01ba')
        self.assertEqual(serialize_order([b'abce', b'abcd']), b'\x04abceabcd')
        ids = [b'a' * 254 + b'b', b'a' * 254 + b'c']
        self.assertEqual(serialize_order(ids), b'\xff' + b''.join(ids))

    def test_rejects_duplicate_empty_mismatched_and_overlong_ids(self) -> None:
        """Reject payloads whose IDs cannot have a unique constant-width prefix."""
        for ids in ([b'ab', b'ab'], [b''], [b'ab', b'a'], [b'a' * 256]):
            with self.subTest(ids=ids), self.assertRaises(ValidationError):
                serialize_order(ids)


class TestOrderManagementBackend(unittest.TestCase):
    """Test persisted moves and the exact commands queued for Receiver."""

    def setUp(self) -> None:
        """Populate the databases and capture outgoing encrypted commands."""
        self.conversations = test_db_groups.TestGroupList()
        self.conversations.setUp()
        self.addCleanup(self.conversations.doCleanups)
        self.conversations.settings.traffic_masking = BoolTrafficMasking(False)
        self.charlie = self.conversations.add_contact(self.conversations.work_profile, 'Charlie')
        self.conversations.add_group('Friends', b'FRND', [self.conversations.alice])
        self.group = self.conversations.groups.get_group_by_id(GroupID(b'FRND'), self.conversations.work_profile)
        self.uids = [WindowUID.for_contact(self.conversations.alice),
                     WindowUID.for_contact(self.charlie), WindowUID.for_group(self.group)]

        self.profile_fixture = test_db_onion.TestProfileListChanges()
        self.profile_fixture.setUp()
        self.addCleanup(self.profile_fixture.doCleanups)
        keys = [OnionServicePrivateKey(bytes([seed]) * 32) for seed in (1, 6, 2, 3)]
        with patch('src.database.db_onion.OnionServicePrivateKey', side_effect=keys):
            self.profiles, self.profile_database = self.profile_fixture._profile_list()
            for name in ('Work', 'Personal', 'Family'):
                self.profiles.create_profile(name)
        self.profile_ids = list(self.profiles.profile_pub_keys())

        self.backend = OrderManagementBackend()
        self.backend.contact_list  = self.conversations.contacts
        self.backend.group_list    = self.conversations.groups
        self.backend.settings      = self.conversations.settings
        self.backend.queues        = Mock(spec=TxQueue)
        self.backend.onion_service = Mock(spec=OnionService, profiles=self.profiles)
        self.conversations.profiles.active_profile_pub_key = self.conversations.cypherpunks_profile

        queue_patch = patch('src.backend.transmitter.commands.management.manage_order.queue_command', autospec=True)
        self.queue_command = queue_patch.start()
        self.addCleanup(queue_patch.stop)

    def assert_conversation_command(self,
                                    expected : list[WindowUID],
                                    *,
                                    pinned   : bool = False,
                                    ) -> None:
        """Resolve the queued command through Receiver's parser and check its owner."""
        self.assertEqual(self.queue_command.call_count, 1)
        command: SerializedCommand
        settings, queues, command = self.queue_command.call_args.args
        self.assertIs(settings, self.backend.settings)
        self.assertIs(queues, self.backend.queues)

        header = RxCommand.SORT_CONVERSATIONS_PINNED if pinned else RxCommand.SORT_CONVERSATIONS
        self.assertEqual(command.raw_bytes[:2], header.value)
        self.assertEqual(command.command_bytes[:32], self.conversations.work_profile.public_bytes_raw)
        resolved = parse_order(command.command_bytes[32:], [uid.raw_bytes for uid in self.uids], complete=not pinned)
        self.assertEqual(resolved, [uid.raw_bytes for uid in expected])

    def assert_profile_command(self,
                               expected : list[OnionPublicKeyProfile],
                               *,
                               pinned   : bool = False,
                               ) -> None:
        """Check profile command framing against the complete known-profile scope."""
        self.assertEqual(self.queue_command.call_count, 1)
        command: SerializedCommand = self.queue_command.call_args.args[2]

        header = RxCommand.SORT_PROFILES_PINNED if pinned else RxCommand.SORT_PROFILES
        self.assertEqual(command.raw_bytes[:2], header.value)
        resolved = parse_order(command.command_bytes, [uid.public_bytes_raw for uid in self.profile_ids], complete=not pinned)
        self.assertEqual(resolved, [uid.public_bytes_raw for uid in expected])
        self.assertEqual(self.profiles.active_profile_pub_key, self.profile_ids[0])

    def test_moves_contacts_and_groups_together_persists_both_stores_and_uses_their_owner(self) -> None:
        """Sort either conversation kind under its own profile rather than the active one."""
        for uid, index, expected in ((self.uids[2], 0, [self.uids[2], self.uids[0], self.uids[1]]),
                                     (self.uids[0], 0, [self.uids[0], self.uids[2], self.uids[1]])):
            with self.subTest(uid=uid):
                self.queue_command.reset_mock()
                contacts_before = len(self.conversations.contacts_database.store_calls)
                groups_before   = len(self.conversations.database.store_calls)
                self.backend.move_conversation_to_index(uid, index)
                self.assertEqual(self.conversations.contacts.conversation_order.ordered_window_uids(
                    self.conversations.work_profile), expected)
                self.assertEqual(len(self.conversations.contacts_database.store_calls), contacts_before + 1)
                self.assertEqual(len(self.conversations.database.store_calls), groups_before + 1)
                self.assertEqual(self.conversations.bob.order_no, 0)
                self.assert_conversation_command(expected)

    def test_pins_reorders_and_unpins_contacts_and_groups_without_changing_the_normal_order(self) -> None:
        """Synchronize one-based pinned indices and clear omitted conversations on unpinning."""
        for uid, expected in ((self.uids[0], [self.uids[0]]), (self.uids[2], [self.uids[0], self.uids[2]])):
            self.queue_command.reset_mock()
            self.backend.set_conversation_pinned(uid, pinned=True)
            self.assert_conversation_command(expected, pinned=True)
        self.queue_command.reset_mock()
        self.backend.move_conversation_to_index(self.uids[2], 0, pinned=True)
        self.assert_conversation_command([self.uids[2], self.uids[0]], pinned=True)
        self.assertEqual((self.group.order_no_pinned, self.conversations.alice.order_no_pinned), (1, 2))
        for uid, expected in ((self.uids[0], [self.uids[2]]), (self.uids[2], [])):
            self.queue_command.reset_mock()
            self.backend.set_conversation_pinned(uid, pinned=False)
            self.assert_conversation_command(expected, pinned=True)
        self.assertEqual(self.conversations.contacts.conversation_order.ordered_window_uids(self.conversations.work_profile),
                         self.uids)
        self.assertEqual(self.conversations.bob.order_no_pinned, 0)

    def test_pinned_conversation_prefixes_are_unique_among_unpinned_ids_too(self) -> None:
        """Use the full profile scope when a pinned ID shares its first byte with an unpinned ID."""
        known = [WindowUID(b'a' + b'b' * 31), WindowUID(b'a' + b'c' * 31)]
        order = Mock(spec=ConversationOrder)
        order.ordered_window_uids.side_effect = [known, [known[0]]]
        with patch.object(self.backend.contact_list, 'conversation_order', order):
            self.backend.sync_conversation_order(self.conversations.work_profile, pinned=True)
        command: SerializedCommand = self.queue_command.call_args.args[2]
        self.assertEqual(command.command_bytes, self.conversations.work_profile.public_bytes_raw + b'\x02ab')

    def test_moves_profiles_only_within_their_sections_and_preserves_pinned_normal_slots(self) -> None:
        """Keep pinned order and its normal slots while rearranging the unpinned profiles."""
        first, second, third, fourth = self.profile_ids
        self.backend.set_profile_pinned(second, pinned=True)
        self.backend.set_profile_pinned(fourth, pinned=True)
        self.queue_command.reset_mock()
        self.backend.move_profile_to_index(third, 0)
        self.assertEqual(self.profiles.profile_pub_keys(), (third, second, first, fourth))
        self.assertEqual(self.profiles.get_profile(second).order_no, 1)
        self.assertEqual(self.profiles.get_profile(fourth).order_no, 3)
        self.assert_profile_command([third, second, first, fourth])

        self.queue_command.reset_mock()
        self.backend.move_profile_to_index(fourth, 0, pinned=True)
        self.assert_profile_command([fourth, second], pinned=True)
        self.assertEqual(self.profiles.profile_pub_keys(), (third, second, first, fourth))
        restored, _ = self.profile_fixture._profile_list(plaintext=self.profile_database.load_database(), name='restored')
        self.assertEqual([(p.profile_pub_key, p.order_no, p.order_no_pinned) for p in restored],
                         [(p.profile_pub_key, p.order_no, p.order_no_pinned) for p in self.profiles])

    def test_profile_pinning_appends_and_compacts_with_stable_positions_on_repeat(self) -> None:
        """Append new pins, remove old pins and retain indices when repeating either action."""
        first, second = self.profile_ids[:2]
        operations = [(second, True,  [second]), (first, True, [second, first]),
                      (second, True, [second, first]), (second, False, [first]),
                      (second, False, [first]), (first, False, [])]
        for profile_id, pinned, expected in operations:
            with self.subTest(profile_id=profile_id, pinned=pinned):
                self.queue_command.reset_mock()
                self.backend.set_profile_pinned(profile_id, pinned=pinned)
                self.assert_profile_command(expected, pinned=True)
                self.assertEqual(self.profiles.profile_pub_keys(), tuple(self.profile_ids))
                self.assertEqual([self.profiles.get_profile(uid).order_no_pinned for uid in expected],
                                 list(range(1, len(expected) + 1)))
                for uid in set(self.profile_ids) - set(expected):
                    self.assertEqual(self.profiles.get_profile(uid).order_no_pinned, 0)

    def test_pinned_profile_prefix_width_includes_unpinned_profiles(self) -> None:
        """Retain sufficient prefix bytes when only one of two colliding profiles is pinned."""
        first, second = self.profile_ids[:2]
        self.assertEqual(first.public_bytes_raw[:1], second.public_bytes_raw[:1])
        self.assertNotEqual(first.public_bytes_raw[:2], second.public_bytes_raw[:2])
        self.backend.set_profile_pinned(first, pinned=True)
        command: SerializedCommand = self.queue_command.call_args.args[2]
        self.assertEqual(command.command_bytes, b'\x02' + first.public_bytes_raw[:2])
        self.assert_profile_command([first], pinned=True)

    def test_invalid_profile_indices_unknown_ids_and_wrong_sections_do_not_store_or_send(self) -> None:
        """Reject invalid moves before changing profile state or queueing commands."""
        first, second = self.profile_ids[:2]
        self.backend.set_profile_pinned(second, pinned=True)
        self.queue_command.reset_mock()
        before = self.profile_database.load_database()

        cases: list[tuple[OnionPublicKeyProfile, int, bool]] = []
        for index in (-1, 3, True, '0'):
            cases.append((first, cast(int, index), False))
        cases.extend([(nick_to_profile_pub_key('4Alice'), 0, False), (second, 0, False), (first, 0, True)])
        for profile_id, index, pinned in cases:
            with self.subTest(profile_id=profile_id, index=index, pinned=pinned), self.assertRaises(ValidationError):
                self.backend.move_profile_to_index(profile_id, index, pinned=pinned)
            self.assertEqual(self.profile_database.load_database(), before)
            self.queue_command.assert_not_called()
        with self.assertRaises(KeyError):
            self.backend.set_profile_pinned(nick_to_profile_pub_key('4Alice'), pinned=True)
        self.assertEqual(self.profile_database.load_database(), before)

    def test_traffic_masking_rejects_all_moves_and_pin_changes_before_any_mutation(self) -> None:
        """Keep database snapshots and outgoing queues unchanged during Traffic Masking."""
        self.backend.settings.traffic_masking = BoolTrafficMasking(True)
        profiles_before = self.profile_database.load_database()
        contacts_before = self.conversations.contacts_database.load_database()
        groups_before   = self.conversations.database.load_database()
        actions: list[Callable[[], None]] = [
            lambda: self.backend.move_conversation_to_index(self.uids[0], 1),
            lambda: self.backend.set_conversation_pinned(self.uids[0], pinned=True),
            lambda: self.backend.move_profile_to_index(self.profile_ids[0], 1),
            lambda: self.backend.set_profile_pinned(self.profile_ids[0], pinned=True)]
        for action in actions:
            with self.assertRaises(SoftError):
                action()
            self.assertEqual(self.profile_database.load_database(), profiles_before)
            self.assertEqual(self.conversations.contacts_database.load_database(), contacts_before)
            self.assertEqual(self.conversations.database.load_database(), groups_before)
            self.queue_command.assert_not_called()
