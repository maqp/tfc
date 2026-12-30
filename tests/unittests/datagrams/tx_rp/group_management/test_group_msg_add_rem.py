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

import base64
import unittest

from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.common.utils.encoding import int_to_bytes
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from tests.unittests.datagrams.helpers import ALICE, BOB, contact, TIMESTAMP, unchecked, WORK


class TestDatagramGroupMessageDelta(unittest.TestCase):
    """Test member ordering, delta counts, fan-out, scope, and server framing."""

    def test_outbound_delta_orders_unchanged_then_delta_members(self) -> None:
        """Encode the trailing delta count after a stable complete member ordering."""
        charlie  = contact('Charlie')
        group_id = GroupID(b'add1')
        datagram = DatagramGroupAddMember(group_id, [charlie, ALICE, BOB], [charlie], profile_pub_key=WORK)
        payload  = (WORK.public_bytes_raw + group_id.raw_bytes + int_to_bytes(1)
                    + ALICE.serialize() + BOB.serialize() + charlie.serialize())

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.GROUP_ADD_MEMBER)
        self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.GROUP_ADD_MEMBER) + payload)
        self.assertEqual(list(datagram), [ALICE, BOB, charlie])

    def test_zero_some_and_all_delta_counts_parse_into_expected_segments(self) -> None:
        """Separate the encoded suffix for empty, partial, and complete deltas."""
        charlie = contact('Charlie')
        members = [ALICE, BOB, charlie]

        for count, expected_members, expected_delta in (
                (0, members, []),
                (1, [ALICE, BOB], [charlie]),
                (3, [], members)):
            with self.subTest(count=count):
                payload = WORK.public_bytes_raw + GroupID(b'segm').raw_bytes + int_to_bytes(count) + b''.join(
                    member.serialize() for member in members)

                profile, group_id, parsed_members, delta = DatagramGroupAddMember.bytes_to_members_and_delta(payload)

                self.assertEqual(profile, WORK)
                self.assertEqual(group_id, GroupID(b'segm'))
                self.assertEqual(parsed_members, expected_members)
                self.assertEqual(delta, expected_delta)

    def test_addition_fanout_delivers_new_and_context_members(self) -> None:
        """Give existing members the delta and new members every other group member."""
        charlie  = contact('Charlie')
        david    = contact('David')
        group_id = GroupID(b'add2')
        payload  = (WORK.public_bytes_raw
                    + group_id.raw_bytes
                    + int_to_bytes(2)
                    + ALICE.serialize()
                    + BOB.serialize()
                    + charlie.serialize()
                    + david.serialize())

        restored = DatagramGroupAddMember.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual([item.pub_key_contact for item in restored], [ALICE, BOB, charlie, david])
        self.assertEqual([list(item) for item in restored],
                         [[charlie, david], [charlie, david], [ALICE, BOB, david], [ALICE, BOB, charlie]])
        self.assertTrue(all(item.profile_pub_key == WORK for item in restored))
        self.assertTrue(all(item.ts is TIMESTAMP for item in restored))
        self.assertTrue(all(type(item) is DatagramGroupAddMember for item in restored))

    def test_removal_fanout_only_targets_remaining_members(self) -> None:
        """Notify Alice and Bob that Charlie was removed without notifying Charlie."""
        charlie  = contact('Charlie')
        group_id = GroupID(b'rem1')
        payload = (WORK.public_bytes_raw + group_id.raw_bytes + int_to_bytes(1)
                   + ALICE.serialize() + BOB.serialize() + charlie.serialize())

        restored = DatagramGroupRemMember.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual([item.pub_key_contact for item in restored], [ALICE, BOB])
        self.assertEqual([list(item) for item in restored], [[charlie], [charlie]])
        self.assertTrue(all(type(item) is DatagramGroupRemMember for item in restored))

    def test_all_member_removal_produces_no_recipients(self) -> None:
        """Return no deliveries when no group member remains after removal."""
        charlie = contact('Charlie')
        removal = (WORK.public_bytes_raw + GroupID(b'rem2').raw_bytes
                   + int_to_bytes(1) + charlie.serialize())

        self.assertEqual(DatagramGroupRemMember.from_txp_rep_bytes(TIMESTAMP, removal), [])

    def test_server_side_none_and_explicit_empty_delta_keep_stored_members(self) -> None:
        """Distinguish received delivery lists from outbound empty-delta construction."""
        group_id = GroupID(b'srvr')
        received = DatagramGroupAddMember(group_id, [ALICE], delta=unchecked(None), timestamp=TIMESTAMP)
        outbound = DatagramGroupAddMember(group_id, [ALICE], delta=[], profile_pub_key=WORK)
        encoded  = base64.b85encode(group_id.raw_bytes + ALICE.serialize())

        self.assertEqual(received.to_server_b85(), bytes(DatagramHeader.GROUP_ADD_MEMBER) + encoded)
        self.assertEqual(outbound.to_txp_rep_bytes(),
                         bytes(DatagramHeader.GROUP_ADD_MEMBER)
                         + WORK.public_bytes_raw
                         + group_id.raw_bytes + int_to_bytes(0) + ALICE.serialize())
        self.assertEqual(outbound.to_server_b85(), bytes(DatagramHeader.GROUP_ADD_MEMBER) + encoded)

    def test_server_parser_preserves_group_members_and_timestamp(self) -> None:
        """Decode only the group and delivery member list from contact-server bytes."""
        group_id = GroupID(b'srv2')
        encoded  = base64.b85encode(group_id.raw_bytes + ALICE.serialize() + BOB.serialize())

        restored = DatagramGroupRemMember.from_server_b85(TIMESTAMP, encoded)

        self.assertEqual(restored.group_id_bytes, group_id.raw_bytes)
        self.assertEqual(list(restored), [ALICE, BOB])
        self.assertIsNone(restored.profile_pub_key)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_local_parser_rejects_bad_count_framing_profile_and_addresses(self) -> None:
        """Validate fixed count width, count bounds, aligned members, and identities."""
        group_id = GroupID(b'bad!')

        prefix = WORK.public_bytes_raw
        for payload in (b'', prefix + group_id.raw_bytes + b'1234567',
                        prefix + group_id.raw_bytes + int_to_bytes(0) + b'x'):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramGroupAddMember.bytes_to_members_and_delta(payload)
        with self.assertRaises(ValidationError):
            DatagramGroupAddMember.bytes_to_members_and_delta(
                prefix + group_id.raw_bytes + int_to_bytes(2) + ALICE.serialize())
        with self.assertRaises(CheckInputError):
            DatagramGroupAddMember.bytes_to_members_and_delta(
                prefix + group_id.raw_bytes + int_to_bytes(1) + b'a' * 56)
        with self.assertRaises(ValidationError):
            DatagramGroupAddMember.bytes_to_members_and_delta(
                bytes(32) + group_id.raw_bytes + int_to_bytes(0))

    def test_profileless_transmitter_payload_is_rejected(self) -> None:
        """Require the current profile scope on local group traffic."""
        payload = GroupID(b'\x01abc').raw_bytes + int_to_bytes(1) + ALICE.serialize()

        with self.assertRaises(ValidationError):
            DatagramGroupAddMember.bytes_to_members_and_delta(payload)

        profileless = DatagramGroupAddMember(GroupID(b'add3'), [ALICE], delta=[])
        with self.assertRaisesRegex(ValidationError, 'no profile key'):
            profileless.to_txp_rep_bytes()

        old_framing = (b'\x01' + WORK.public_bytes_raw + GroupID(b'add4').raw_bytes
                       + int_to_bytes(0) + ALICE.serialize())
        with self.assertRaisesRegex(ValidationError, 'multiple of 56'):
            DatagramGroupAddMember.bytes_to_members_and_delta(old_framing)

    def test_server_parser_rejects_bad_base85_group_and_member_fields(self) -> None:
        """Reject malformed encoding, truncated GroupIDs, and invalid member accounts."""
        with self.assertRaises(ValueError):
            DatagramGroupAddMember.from_server_b85(TIMESTAMP, b'\xff')
        with self.assertRaises(ValidationError):
            DatagramGroupAddMember.from_server_b85(TIMESTAMP, base64.b85encode(b'abc'))
        with self.assertRaises(CheckInputError):
            DatagramGroupAddMember.from_server_b85(
                TIMESTAMP, base64.b85encode(GroupID(b'bad!').raw_bytes + b'a' * 56))
