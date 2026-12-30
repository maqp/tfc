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

from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, FieldLength, RelayCommand, SettingLimitsInt
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from tests.unittests.datagrams.helpers import ALICE, BOB, TIMESTAMP, unchecked, WORK


class TestDatagramRelayGroupStructure(unittest.TestCase):
    """Test profile-scoped group snapshots, ordered members, and validation."""

    def test_empty_snapshot_has_exact_wire_format(self) -> None:
        """Preserve a profile-owned group with no members."""
        group_id = GroupID(b'none')
        payload  = WORK.public_bytes_raw + group_id.raw_bytes
        datagram = DatagramRelayGroupStructure(group_id, (), WORK)
        restored = DatagramRelayGroupStructure.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + RelayCommand.GROUP_STRUCTURE + payload)
        self.assertIs(datagram.group_id, group_id)
        self.assertEqual(datagram.members, ())
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(restored.group_id, group_id)
        self.assertEqual(restored.members, ())
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_profiled_snapshot_preserves_ordered_members_and_profile(self) -> None:
        """Serialize and parse the profile key and complete member list."""
        group_id = GroupID(b'work')
        payload  = WORK.public_bytes_raw + group_id.raw_bytes + ALICE.serialize() + BOB.serialize()
        datagram = DatagramRelayGroupStructure(group_id, (ALICE, BOB), profile_pub_key=WORK)
        restored = DatagramRelayGroupStructure.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + RelayCommand.GROUP_STRUCTURE + payload)
        self.assertEqual(restored.group_id, group_id)
        self.assertEqual(restored.members, (ALICE, BOB))
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_member_sequence_is_snapshotted_as_a_tuple(self) -> None:
        """Detach the stored member snapshot from a mutable caller sequence."""
        members  = [ALICE]
        datagram = DatagramRelayGroupStructure(GroupID(b'copy'), members, WORK)

        members.append(BOB)

        self.assertEqual(datagram.members, (ALICE,))

    def test_group_id_starting_with_0x01_is_preserved(self) -> None:
        """Keep a leading 0x01 GroupID byte separate from the profile prefix."""
        group_id = GroupID(b'\x01abc')
        payload  = WORK.public_bytes_raw + group_id.raw_bytes + ALICE.serialize()

        restored = DatagramRelayGroupStructure.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(restored.group_id, group_id)
        self.assertEqual(restored.members, (ALICE,))
        self.assertEqual(restored.profile_pub_key, WORK)

    def test_constructor_rejects_invalid_roles_collections_and_duplicates(self) -> None:
        """Validate group identity, member sequence, member roles, and metadata."""
        group_id = GroupID(b'bad!')
        cases = (
            (unchecked(b'bad!'), (),                  WORK,             None,         'invalid GroupID'),
            (group_id,           unchecked(b'bytes'), WORK,             None,         'must be a sequence'),
            (group_id,           unchecked((WORK,)),  WORK,             None,         'invalid member'),
            (group_id,           (ALICE, ALICE),      WORK,             None,         'duplicate members'),
            (group_id,           (),                  unchecked(ALICE), None,         'invalid OnionPublicKeyProfile'),
            (group_id,           (),                  WORK,             unchecked(0), 'invalid timestamp'),
        )

        for supplied_group, members, profile_key, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayGroupStructure(supplied_group, members, profile_key, timestamp)

    def test_constructor_rejects_member_count_above_bound(self) -> None:
        """Apply the configured member bound before duplicate validation."""
        members = (ALICE,) * (SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX + 1)

        with self.assertRaisesRegex(ValidationError, 'count exceeded'):
            DatagramRelayGroupStructure(GroupID(b'max!'), members, WORK)

    def test_parser_rejects_bad_framing_and_profile_material(self) -> None:
        """Reject truncated, misaligned, oversized, or malformed profile framing."""
        profile_payload = WORK.public_bytes_raw + GroupID(b'grp!').raw_bytes
        max_payload     = b'x' * (32 + FieldLength.GROUP_ID
                                  + SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX * FieldLength.ONION_ADDRESS)

        for payload in (b'', b'abc', b'abcde', profile_payload + b'x', max_payload + b'x'):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramRelayGroupStructure.from_txp_rep_bytes(TIMESTAMP, payload)
        with self.assertRaisesRegex(ValidationError, 'invalid framing'):
            DatagramRelayGroupStructure.from_txp_rep_bytes(
                TIMESTAMP, b'\x01' + WORK.public_bytes_raw + GroupID(b'grp!').raw_bytes)
        with self.assertRaises(ValidationError):
            DatagramRelayGroupStructure.from_txp_rep_bytes(
                TIMESTAMP, bytes(32) + GroupID(b'grp!').raw_bytes)

    def test_parser_translates_invalid_member_address(self) -> None:
        """Report malformed member accounts as group-command errors."""
        payload = WORK.public_bytes_raw + GroupID(b'addr').raw_bytes + b'a' * FieldLength.ONION_ADDRESS

        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramRelayGroupStructure.from_txp_rep_bytes(TIMESTAMP, payload)
