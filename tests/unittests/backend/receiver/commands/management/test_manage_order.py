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

from src.backend.receiver.commands.management.manage_order import parse_order, sort_conversations, sort_profiles
from src.backend.transmitter.commands.management.manage_order import serialize_order
from src.common.entities.group_id import GroupID
from src.common.entities.profile import ProfileReplica
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import RxCommand
from src.common.types_custom import IntOrderNo
from tests.factories import nick_to_profile_pub_key
from tests.unittests.database import test_db_groups, test_db_profiles


class TestParseOrder(unittest.TestCase):
    """Test complete orders and pinned subsets at the encrypted-command boundary."""

    def test_resolves_exact_prefixes_and_preserves_the_serialized_order(self) -> None:
        """Resolve reordered prefixes, including IDs with a shared first byte."""
        self.assertEqual(parse_order(b'\x02aczzab', [b'ab', b'ac', b'zz']), [b'ac', b'zz', b'ab'])
        self.assertEqual(parse_order(b'\x01ba', [b'aa', b'bb']), [b'bb', b'aa'])
        self.assertEqual(parse_order(b'\x02ac', [b'ab', b'ac'], complete=False), [b'ac'])
        self.assertEqual(parse_order(b'\x02', [b'ab', b'ac'], complete=False), [])
        self.assertEqual(parse_order(b'\x01', []), [])
        self.assertEqual(parse_order(b'\x01', [], complete=False), [])

    def test_rejects_malformed_complete_orders_and_pinned_subsets(self) -> None:
        """Reject malformed framing, missing IDs, duplicates, unknown and ambiguous prefixes."""
        cases = [(b'',           [b'ab'],        True,  'missing its prefix length'),
                 (b'\x02',       [],             False, 'one-byte prefix length'),
                 (b'\x00',       [b'ab'],        True,  'prefix length is invalid'),
                 (b'\x03abc',    [b'ab'],        True,  'exceeds the ID length'),
                 (b'\x02a',      [b'ab'],        False, 'incomplete ID prefix'),
                 (b'\x02ab',     [b'ab', b'ac'], True,  'every known ID'),
                 (b'\x01a',      [b'ab', b'ac'], False, 'ambiguous'),
                 (b'\x02zz',     [b'ab', b'ac'], False, 'unknown ID'),
                 (b'\x02abab',   [b'ab', b'ac'], True,  'duplicate IDs'),
                 (b'\x02abab',   [b'ab', b'ac'], False, 'duplicate IDs')]
        for payload, known, complete, message in cases:
            with self.subTest(payload=payload, complete=complete), self.assertRaisesRegex(ValidationError, message):
                parse_order(payload, known, complete=complete)


class TestOrderCommands(unittest.TestCase):
    """Test authenticated ordering updates against the contact, group, and profile stores."""

    def setUp(self) -> None:
        """Create isolated databases with two profiles and a mixed conversation list."""
        self.conversations = test_db_groups.TestGroupList()
        self.conversations.setUp()
        self.addCleanup(self.conversations.doCleanups)
        self.charlie = self.conversations.add_contact(self.conversations.work_profile, 'Charlie')
        self.conversations.add_group('Friends', b'FRND', [self.conversations.alice])
        self.group = self.conversations.groups.get_group_by_id(GroupID(b'FRND'), self.conversations.work_profile)
        self.uids = [WindowUID.for_contact(self.conversations.alice),
                     WindowUID.for_contact(self.charlie), WindowUID.for_group(self.group)]

        self.profile_fixture = test_db_profiles.ProfileDirectoryTestCase()
        self.profile_fixture.setUp()
        self.addCleanup(self.profile_fixture.doCleanups)
        self.profiles, self.profile_database = self.profile_fixture.directory()
        self.work  = self.conversations.work_profile
        self.other = self.conversations.cypherpunks_profile
        self.profiles.apply_snapshot((ProfileReplica(self.work, 'Work', IntOrderNo(0), 0),
                                      ProfileReplica(self.other, 'Personal', IntOrderNo(1), 0)), self.other)
        self.conversations.profiles.active_profile_pub_key = self.other

    def conversation_command(self,
                             uids   : list[WindowUID],
                             *,
                             pinned : bool = False,
                             ) -> SerializedCommand:
        """Frame an order for Work independently of the currently active profile."""
        header  = RxCommand.SORT_CONVERSATIONS_PINNED if pinned else RxCommand.SORT_CONVERSATIONS
        payload = self.work.public_bytes_raw + serialize_order([uid.raw_bytes for uid in uids])
        return SerializedCommand(header, payload)

    def test_sorts_mixed_conversations_and_persists_only_the_explicit_profile(self) -> None:
        """Renumber contacts and groups together without changing another profile or selection."""
        contacts_before = len(self.conversations.contacts_database.store_calls)
        groups_before   = len(self.conversations.database.store_calls)
        sort_conversations(self.conversation_command(list(reversed(self.uids))), self.profiles,
                           self.conversations.contacts, self.conversations.groups)
        self.assertEqual((self.group.order_no, self.charlie.order_no, self.conversations.alice.order_no), (0, 1, 2))
        self.assertEqual(self.conversations.bob.order_no, 0)
        self.assertEqual(self.profiles.active_profile_pub_key, self.other)
        self.assertEqual(len(self.conversations.contacts_database.store_calls), contacts_before + 1)
        self.assertEqual(len(self.conversations.database.store_calls), groups_before + 1)
        self.assertEqual(self.conversations.new_group_list().get_group_by_id(GroupID(b'FRND'), self.work).order_no, 0)

    def test_pinned_subset_reorders_unpins_omitted_rows_and_preserves_normal_positions(self) -> None:
        """Apply pinned sequences with one-based indices and clear pinning with an empty sequence."""
        for ids, expected in (([self.uids[1], self.uids[2]], (0, 1, 2)),
                              ([self.uids[2], self.uids[1]], (0, 2, 1)),
                              ([self.uids[2]],               (0, 0, 1)),
                              ([],                           (0, 0, 0))):
            with self.subTest(ids=ids):
                sort_conversations(self.conversation_command(ids, pinned=True), self.profiles,
                                   self.conversations.contacts, self.conversations.groups, pinned=True)
                self.assertEqual((self.conversations.alice.order_no_pinned, self.charlie.order_no_pinned,
                                  self.group.order_no_pinned), expected)
                self.assertEqual((self.conversations.alice.order_no, self.charlie.order_no, self.group.order_no), (0, 1, 2))
                self.assertEqual(self.conversations.bob.order_no_pinned, 0)

    def test_invalid_conversation_commands_leave_both_databases_unchanged(self) -> None:
        """Reject unknown owners, cross-profile IDs and malformed orders before persistence."""
        owner       = self.work.public_bytes_raw
        foreign_uid = WindowUID.for_contact(self.conversations.bob).raw_bytes
        payloads = [b'', nick_to_profile_pub_key('4Alice').public_bytes_raw + b'\x01',
                    owner, owner + b'\x20' + self.uids[0].raw_bytes * 3,
                    owner + b'\x20' + foreign_uid * 3]
        for pinned in (False, True):
            for payload in payloads:
                with self.subTest(pinned=pinned, payload=payload):
                    contacts_before = list(self.conversations.contacts_database.store_calls)
                    groups_before   = list(self.conversations.database.store_calls)
                    with self.assertRaisesRegex(SoftError, 'invalid conversation order') as raised:
                        sort_conversations(SerializedCommand(RxCommand.SORT_CONVERSATIONS, payload), self.profiles,
                                           self.conversations.contacts, self.conversations.groups, pinned=pinned)
                    self.assertIsInstance(raised.exception.__cause__, (KeyError, ValidationError))
                    self.assertEqual(self.conversations.contacts_database.store_calls, contacts_before)
                    self.assertEqual(self.conversations.database.store_calls, groups_before)
                    self.assertEqual(self.conversations.contacts.conversation_order.ordered_window_uids(self.work), self.uids)

    def test_profile_normal_and_pinned_orders_preserve_selection_and_the_other_order_field(self) -> None:
        """Save full normal orders and pinned subsets without changing the selected profile."""
        sort_profiles(SerializedCommand(RxCommand.SORT_PROFILES,
                                        serialize_order([self.other.public_bytes_raw, self.work.public_bytes_raw])),
                      self.profiles)
        self.assertEqual(self.profiles.profile_pub_keys(), (self.other, self.work))
        for ids, expected in (([self.work, self.other], (1, 2)),
                              ([self.other, self.work], (2, 1)),
                              ([self.work],             (1, 0)),
                              ([],                      (0, 0))):
            with self.subTest(ids=ids):
                sort_profiles(SerializedCommand(RxCommand.SORT_PROFILES_PINNED,
                                                serialize_order([profile_id.public_bytes_raw for profile_id in ids])),
                              self.profiles, pinned=True)
                self.assertEqual((self.profiles.get_profile(self.work).order_no_pinned,
                                  self.profiles.get_profile(self.other).order_no_pinned), expected)
                self.assertEqual(self.profiles.profile_pub_keys(), (self.other, self.work))
                self.assertEqual(self.profiles.active_profile_pub_key, self.other)
        restored, _ = self.profile_fixture.directory(plaintext=self.profile_database.plaintext)
        self.assertEqual(tuple(restored), tuple(self.profiles))
        self.assertEqual(restored.active_profile_pub_key, self.other)

    def test_invalid_profile_orders_leave_the_directory_unchanged(self) -> None:
        """Reject incomplete, duplicate and unknown profile orders before replacing replicas."""
        known = [self.work.public_bytes_raw, self.other.public_bytes_raw]
        for pinned in (False, True):
            payloads = [b'', b'\x00', b'\x20' + known[0] * 2, b'\x20' + b'\xff' * 32]
            if not pinned:
                payloads.append(serialize_order([known[0]]))
            for payload in payloads:
                with self.subTest(pinned=pinned, payload=payload):
                    before = tuple(self.profiles)
                    stores = list(self.profile_database.store_calls)
                    with self.assertRaisesRegex(SoftError, 'invalid profile order') as raised:
                        sort_profiles(SerializedCommand(RxCommand.SORT_PROFILES, payload), self.profiles, pinned=pinned)
                    self.assertIsInstance(raised.exception.__cause__, ValidationError)
                    self.assertEqual(tuple(self.profiles), before)
                    self.assertEqual(self.profile_database.store_calls, stores)
