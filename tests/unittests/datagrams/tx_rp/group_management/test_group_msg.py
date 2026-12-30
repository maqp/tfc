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

from unittest.mock import patch

from src.common.entities.group_id import GroupID
from src.common.exceptions import CriticalError
from src.datagrams.tx_rp.group_management.group_msg import DatagramGroupMessage
from tests.unittests.datagrams.helpers import ALICE, BOB, TIMESTAMP, WORK


class ConcreteGroupMessage(DatagramGroupMessage):
    """Provide the minimal concrete form needed to exercise shared group state."""


class TestDatagramGroupMessage(unittest.TestCase):
    """Test iteration, recipient selection, profile scope, and member encodings."""

    def test_shared_properties_preserve_order_and_selected_recipient(self) -> None:
        """Expose group state and exclude only the selected recipient where required."""
        group_id = GroupID(b'grp1')
        members  = [ALICE, BOB]
        datagram = ConcreteGroupMessage(
            group_id, members, BOB, timestamp=TIMESTAMP, profile_pub_key=WORK)

        self.assertEqual(list(datagram), [ALICE, BOB])
        self.assertEqual(datagram.group_id_bytes, group_id.raw_bytes)
        self.assertIs(datagram.pub_key_contact, BOB)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.serialized_members_all, ALICE.serialize() + BOB.serialize())
        self.assertEqual(datagram.serialized_members_other, ALICE.serialize())

    def test_member_list_is_deliberately_retained_by_reference(self) -> None:
        """Reflect later mutations because the shared base stores the caller's list."""
        members  = [ALICE]
        datagram = ConcreteGroupMessage(GroupID(b'grp2'), members)

        members.append(BOB)

        self.assertEqual(list(datagram), [ALICE, BOB])

    def test_absent_recipient_keeps_all_members_in_other_serialization(self) -> None:
        """Serialize every member when no recipient has been selected yet."""
        datagram = ConcreteGroupMessage(GroupID(b'grp3'), [ALICE, BOB])

        self.assertEqual(datagram.serialized_members_other, ALICE.serialize() + BOB.serialize())
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Datagram recipient is missing'):
                _ = datagram.pub_key_contact

    def test_recipient_absent_from_members_excludes_nothing(self) -> None:
        """Keep all stored members when the selected delivery target is external."""
        datagram = ConcreteGroupMessage(GroupID(b'grp4'), [ALICE], BOB)

        self.assertIs(datagram.pub_key_contact, BOB)
        self.assertEqual(datagram.serialized_members_other, ALICE.serialize())
