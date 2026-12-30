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
from unittest.mock import MagicMock

from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.order_mgmt import ConversationOrder
from src.common.types_custom import BoolLogMessages, BoolShowNotifications, IntOrderNo, IntOrderNoPinned
from tests.factories import create_contact, nick_to_profile_pub_key


class TestConversationOrder(unittest.TestCase):
    """Test independent normal and pinned positions for mixed profile conversations."""

    def setUp(self) -> None:
        """Create two contacts and a group under one profile, plus a foreign contact."""
        self.owner = nick_to_profile_pub_key('Work')
        self.other = nick_to_profile_pub_key('Personal')

        self.alice   = create_contact(profile_pub_key=self.owner)
        self.charlie = create_contact('Charlie', profile_pub_key=self.owner)
        self.foreign = create_contact(profile_pub_key=self.other)
        self.group   = Group(GroupName('Friends'), GroupID(b'FRND'), BoolLogMessages(True),
                             BoolShowNotifications(True), [], MagicMock(max_number_of_group_members=3),
                             lambda: None, self.owner, IntOrderNo(1))
        self.charlie.order_no = IntOrderNo(2)

        self.uids = [WindowUID.for_contact(self.alice), WindowUID.for_group(self.group),
                     WindowUID.for_contact(self.charlie)]
        self.order = ConversationOrder()
        self.order.update_contacts([self.alice, self.charlie, self.foreign])
        self.order.update_groups([self.group])

    def test_empty_profile_has_no_rows_and_starts_at_zero(self) -> None:
        """Start new profiles at zero and accept their empty normal and pinned orders."""
        order = ConversationOrder()
        self.assertEqual(order.next_order_numbers(self.owner), (0, 0))
        self.assertEqual(order.ordered_window_uids(self.owner), [])
        self.assertEqual(order.ordered_window_uids(self.owner, pinned=True), [])
        order.reassign_order_numbers(self.owner, [])
        order.reassign_order_numbers(self.owner, [], pinned=True)

    def test_contact_refresh_replaces_removed_contacts_and_retains_groups(self) -> None:
        """Use replacement contact objects without retaining deleted contacts or losing groups."""
        replacement = create_contact(profile_pub_key=self.owner)
        replacement.order_no = IntOrderNo(7)
        self.order.update_contacts([replacement, self.foreign])
        self.alice.order_no = IntOrderNo(99)

        self.assertEqual(self.order.ordered_window_uids(self.owner), [self.uids[1], self.uids[0]])
        self.assertEqual(self.order.next_order_numbers(self.owner), (8, 0))
        self.assertEqual(self.order.ordered_window_uids(self.other), [WindowUID.for_contact(self.foreign)])
        self.order.update_contacts([])
        self.assertEqual(self.order.ordered_window_uids(self.owner), [self.uids[1]])
        self.assertEqual(self.order.ordered_window_uids(self.other), [])

    def test_group_refresh_replaces_removed_groups_and_retains_contacts(self) -> None:
        """Use replacement group objects without removing either profile's contacts."""
        replacement = Group(GroupName('Renamed'), self.group.group_id, BoolLogMessages(True),
                            BoolShowNotifications(True), [], self.group.settings, lambda: None,
                            self.owner, IntOrderNo(4))
        self.order.update_groups([replacement])
        self.group.order_no = IntOrderNo(99)

        self.assertEqual(self.order.ordered_window_uids(self.owner), [self.uids[0], self.uids[2], self.uids[1]])
        self.assertEqual(self.order.next_order_numbers(self.owner), (5, 0))
        self.order.update_groups([])
        self.assertEqual(self.order.ordered_window_uids(self.owner), [self.uids[0], self.uids[2]])
        self.assertEqual(self.order.ordered_window_uids(self.other), [WindowUID.for_contact(self.foreign)])

    def test_next_order_uses_the_largest_normal_position_in_the_requested_profile(self) -> None:
        """Append after gaps and pinned rows without using another profile's positions."""
        self.assertEqual(self.order.next_order_numbers(self.owner), (3, 0))
        self.alice.order_no        = IntOrderNo(9)
        self.alice.order_no_pinned = IntOrderNoPinned(99)
        self.foreign.order_no      = IntOrderNo(100)

        self.assertEqual(self.order.next_order_numbers(self.owner), (10, 0))
        self.assertEqual(self.order.next_order_numbers(self.other), (101, 0))
        self.assertEqual(self.order.ordered_window_uids(self.owner, pinned=True), [self.uids[0]])

    def test_unpinned_move_preserves_pinned_normal_slots_and_foreign_positions(self) -> None:
        """Move unpinned rows around a pinned group without changing its reserved normal slot."""
        self.order.set_conversation_pinned(self.uids[1], pinned=True)
        self.order.move_conversation_to_index(self.uids[2], 0)

        self.assertEqual(self.order.ordered_window_uids(self.owner), list(reversed(self.uids)))
        self.assertEqual((self.alice.order_no, self.group.order_no, self.charlie.order_no), (2, 1, 0))
        self.assertEqual(self.group.order_no_pinned, 1)
        self.assertEqual(self.foreign.order_no, 0)

    def test_pinned_move_preserves_normal_order_and_foreign_pins(self) -> None:
        """Reorder only pinned rows while retaining normal positions and another profile's pin."""
        self.order.set_conversation_pinned(self.uids[0], pinned=True)
        self.order.set_conversation_pinned(self.uids[2], pinned=True)
        self.order.set_conversation_pinned(WindowUID.for_contact(self.foreign), pinned=True)
        self.order.move_conversation_to_index(self.uids[2], 0, pinned=True)

        self.assertEqual(self.order.ordered_window_uids(self.owner, pinned=True), [self.uids[2], self.uids[0]])
        self.assertEqual((self.alice.order_no_pinned, self.group.order_no_pinned, self.charlie.order_no_pinned), (2, 0, 1))
        self.assertEqual(self.order.ordered_window_uids(self.owner), self.uids)
        self.assertEqual(self.foreign.order_no_pinned, 1)

    def test_pinning_appends_and_compacts_with_stable_positions_on_repeat(self) -> None:
        """Append new pins once, compact on removal, and clear the section after the last unpin."""
        operations = [(self.uids[0], True,  [self.uids[0]],               (1, 0)),
                      (self.uids[1], True,  [self.uids[0], self.uids[1]], (1, 2)),
                      (self.uids[0], True,  [self.uids[0], self.uids[1]], (1, 2)),
                      (self.uids[0], False, [self.uids[1]],               (0, 1)),
                      (self.uids[0], False, [self.uids[1]],               (0, 1)),
                      (self.uids[1], False, [],                          (0, 0))]
        for uid, pinned, expected, positions in operations:
            with self.subTest(uid=uid, pinned=pinned):
                self.order.set_conversation_pinned(uid, pinned=pinned)
                self.assertEqual(self.order.ordered_window_uids(self.owner, pinned=True), expected)
                self.assertEqual(self.order.ordered_window_uids(self.owner), self.uids)
                self.assertEqual((self.alice.order_no_pinned, self.group.order_no_pinned), positions)

    def test_invalid_moves_preserve_all_order_fields(self) -> None:
        """Reject invalid indices, wrong sections, and unknown UIDs before mutating positions."""
        self.order.set_conversation_pinned(self.uids[1], pinned=True)
        conversations: list[Contact | Group] = [self.alice, self.group, self.charlie, self.foreign]
        before = [(item.order_no, item.order_no_pinned) for item in conversations]
        for value in (-1, 2, True, False, 1.5, '0', None):
            with self.subTest(index=value), self.assertRaisesRegex(ValidationError, 'index is outside'):
                self.order.move_conversation_to_index(self.uids[0], cast(int, value))
            self.assertEqual([(item.order_no, item.order_no_pinned) for item in conversations], before)
        for uid, pinned in ((self.uids[0], True), (self.uids[1], False)):
            with self.subTest(uid=uid, pinned=pinned), self.assertRaisesRegex(ValidationError, 'selected order section'):
                self.order.move_conversation_to_index(uid, 0, pinned=pinned)
            self.assertEqual([(item.order_no, item.order_no_pinned) for item in conversations], before)
        with self.assertRaises(KeyError):
            self.order.move_conversation_to_index(WindowUID(b'?' * 32), 0)
        with self.assertRaises(KeyError):
            self.order.set_conversation_pinned(WindowUID(b'?' * 32), pinned=True)
        self.assertEqual([(item.order_no, item.order_no_pinned) for item in conversations], before)

    def test_reassign_rejects_missing_duplicate_unknown_and_cross_profile_uids(self) -> None:
        """Validate complete orders and pinned subsets before changing any conversation."""
        self.order.set_conversation_pinned(self.uids[1], pinned=True)
        conversations: list[Contact | Group] = [self.alice, self.group, self.charlie, self.foreign]
        before = [(item.order_no, item.order_no_pinned) for item in conversations]
        for pinned in (False, True):
            orders = [[self.uids[0], self.uids[0]], [WindowUID(b'?' * 32)], [WindowUID.for_contact(self.foreign)]]
            if not pinned:
                orders.extend([[], self.uids[:2]])
            for uids in orders:
                with self.subTest(uids=uids, pinned=pinned), self.assertRaises(ValidationError):
                    self.order.reassign_order_numbers(self.owner, uids, pinned=pinned)
                self.assertEqual([(item.order_no, item.order_no_pinned) for item in conversations], before)
