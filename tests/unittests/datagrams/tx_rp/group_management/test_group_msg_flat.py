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
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin
from tests.unittests.datagrams.helpers import ALICE, BOB, contact, TIMESTAMP, WORK


class TestDatagramGroupMessageFlat(unittest.TestCase):
    """Test flat group announcements, fan-out, profile scope, and server framing."""

    def test_three_subclasses_have_distinct_profile_scoped_formats(self) -> None:
        """Bind invite, join, and exit behavior to their protocol headers and result types."""
        group_id = GroupID(b'grp1')
        cases = (
            (DatagramGroupInvite, DatagramHeader.GROUP_INVITE,     DatagramTypeHR.GROUP_INVITE),
            (DatagramGroupJoin,   DatagramHeader.GROUP_JOIN,       DatagramTypeHR.GROUP_JOIN),
            (DatagramGroupExit,   DatagramHeader.GROUP_EXIT_GROUP, DatagramTypeHR.GROUP_EXIT),
        )

        for datagram_type, header, human_type in cases:
            with self.subTest(datagram_type=datagram_type.__name__):
                payload  = WORK.public_bytes_raw + group_id.raw_bytes + ALICE.serialize()
                datagram = datagram_type(group_id, [ALICE], profile_pub_key=WORK)
                restored = datagram_type.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertIs(datagram.DATAGRAM_TYPE_HR, human_type)
                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 bytes(header) + payload)
                self.assertEqual(len(restored), 1)
                self.assertIs(type(restored[0]), datagram_type)
                self.assertEqual(restored[0].pub_key_contact, ALICE)
                self.assertEqual(list(restored[0]), [])
                self.assertIs(restored[0].ts, TIMESTAMP)

    def test_profiled_three_member_payload_fans_out_with_recipient_omitted(self) -> None:
        """Create one scoped delivery per member with the other two retained in order."""
        charlie  = contact('Charlie')
        group_id = GroupID(b'grp2')
        members  = [ALICE, BOB, charlie]
        payload  = WORK.public_bytes_raw + group_id.raw_bytes + b''.join(member.serialize() for member in members)
        datagram = DatagramGroupInvite(group_id, members, profile_pub_key=WORK)
        restored = DatagramGroupInvite.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.GROUP_INVITE) + payload)
        self.assertEqual([item.pub_key_contact for item in restored], members)
        self.assertEqual([list(item) for item in restored],
                         [[BOB, charlie], [ALICE, charlie], [ALICE, BOB]])
        self.assertTrue(all(item.profile_pub_key == WORK for item in restored))
        self.assertTrue(all(type(item) is DatagramGroupInvite for item in restored))

    def test_empty_membership_produces_empty_fanout(self) -> None:
        """Accept a group snapshot with no delivery recipients."""
        group_id = GroupID(b'none')
        restored = DatagramGroupJoin.from_txp_rep_bytes(
            TIMESTAMP, WORK.public_bytes_raw + group_id.raw_bytes)

        self.assertEqual(restored, [])

    def test_profileless_transmitter_payload_is_rejected(self) -> None:
        """Require the current profile scope on local group traffic."""
        payload = GroupID(b'\x01abc').raw_bytes + ALICE.serialize()

        with self.assertRaises(ValidationError):
            DatagramGroupExit.bytes_to_group_and_members(payload)

        profileless = DatagramGroupExit(GroupID(b'grp3'), [ALICE])
        with self.assertRaisesRegex(ValidationError, 'no profile key'):
            profileless.to_txp_rep_bytes()

        old_framing = b'\x01' + WORK.public_bytes_raw + GroupID(b'grp4').raw_bytes + ALICE.serialize()
        with self.assertRaisesRegex(ValidationError, 'multiple of 56'):
            DatagramGroupExit.bytes_to_group_and_members(old_framing)

    def test_server_format_contains_group_and_other_members_without_profile(self) -> None:
        """Serialize one recipient delivery and independently parse its server payload."""
        group_id = GroupID(b'srvr')
        datagram = DatagramGroupInvite(group_id, [ALICE, BOB], ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK)
        payload  = group_id.raw_bytes + BOB.serialize()
        encoded  = base64.b85encode(payload)
        restored = DatagramGroupInvite.from_server_b85(TIMESTAMP, encoded)

        self.assertEqual(datagram.to_server_b85(), bytes(DatagramHeader.GROUP_INVITE) + encoded)
        self.assertEqual(restored.group_id_bytes, group_id.raw_bytes)
        self.assertEqual(list(restored), [BOB])
        self.assertIsNone(restored.profile_pub_key)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_transmitter_parser_rejects_bad_group_member_and_profile_fields(self) -> None:
        """Reject malformed group framing, member tails, accounts, and profile material."""
        group_id = GroupID(b'bad!')

        for payload in (b'', b'abc', group_id.raw_bytes + b'x'):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramGroupInvite.from_txp_rep_bytes(TIMESTAMP, payload)
        with self.assertRaises(CheckInputError):
            DatagramGroupInvite.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + group_id.raw_bytes + b'a' * 56)
        with self.assertRaises(ValidationError):
            DatagramGroupInvite.from_txp_rep_bytes(
                TIMESTAMP, bytes(32) + group_id.raw_bytes)

    def test_server_parser_rejects_malformed_encoding_and_decoded_fields(self) -> None:
        """Reject invalid Base85, truncated GroupIDs, and malformed member accounts."""
        with self.assertRaises(ValueError):
            DatagramGroupJoin.from_server_b85(TIMESTAMP, b'\xff')
        with self.assertRaises(ValidationError):
            DatagramGroupJoin.from_server_b85(TIMESTAMP, base64.b85encode(b'abc'))
        with self.assertRaises(CheckInputError):
            DatagramGroupJoin.from_server_b85(
                TIMESTAMP, base64.b85encode(GroupID(b'bad!').raw_bytes + b'a' * 56))
