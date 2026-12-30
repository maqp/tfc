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
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from tests.unittests.datagrams.helpers import ALICE, CYPHERPUNKS, TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


class TestDatagramWhoisGroupID(unittest.TestCase):
    """Protect exact group-ID lookup framing, owning profiles, and validation."""

    def test_request_exposes_group_owner_timestamp_and_exact_wire_format(self) -> None:
        """Serialize a lookup with a full profile key and four-byte group ID."""
        group_id = GroupID(b'abcd')
        datagram = DatagramWhoisGroupID(group_id, TIMESTAMP, WORK)

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.WHOIS)
        self.assertIs(datagram.group_id, group_id)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         bytes(DatagramHeader.WHOIS_GROUP_ID) + TIMESTAMP_BYTES
                         + WORK.public_bytes_raw + b'abcd')

    def test_parser_preserves_group_id_and_profile_across_exact_round_trips(self) -> None:
        """Keep the same public group ID separate under distinct owning profiles."""
        for profile in (WORK, CYPHERPUNKS):
            for group_bytes in (b'abcd', b'wxyz'):
                with self.subTest(profile=profile.onion_address, group=group_bytes):
                    payload = profile.public_bytes_raw + group_bytes
                    restored = DatagramWhoisGroupID.from_rep_rxp_bytes(TIMESTAMP, payload)

                    self.assertEqual(restored.group_id, GroupID(group_bytes))
                    self.assertEqual(restored.profile_pub_key, profile)
                    self.assertIs(restored.ts, TIMESTAMP)
                    self.assertEqual(restored.to_rep_rxp_bytes(),
                                     bytes(DatagramHeader.WHOIS_GROUP_ID) + TIMESTAMP_BYTES + payload)

    def test_constructor_rejects_invalid_group_ids_profile_roles_and_timestamps(self) -> None:
        """Reject primitive IDs, contact keys, missing owners, and invalid timestamps."""
        group_id = GroupID(b'abcd')
        cases = ((b'abcd',  TIMESTAMP, WORK,  'group ID'),
                 ('abcd',  TIMESTAMP, WORK,  'group ID'),
                 (group_id, TIMESTAMP, ALICE, 'profile key'),
                 (group_id, TIMESTAMP, None,  'profile key'),
                 (group_id, None,      WORK,  'timestamp'),
                 (group_id, 'now',     WORK,  'timestamp'))

        for requested_id, timestamp, profile, message in cases:
            with self.subTest(value=(requested_id, timestamp, profile)):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramWhoisGroupID(unchecked(requested_id), unchecked(timestamp), unchecked(profile))

    def test_parser_rejects_invalid_lengths_old_prefixes_and_zero_profile_keys(self) -> None:
        """Reject truncated, extended, prefixed, and invalid-identity payloads."""
        payload = WORK.public_bytes_raw + b'abcd'
        cases = ((b'',                              'invalid length'),
                 (payload[:1],                      'invalid length'),
                 (payload[:32],                     'invalid length'),
                 (payload[:-1],                     'invalid length'),
                 (payload + b'x',                   'invalid length'),
                 (b'\x01' + payload,                'invalid length'),
                 (b'\x00' + payload,                'invalid length'),
                 (b'\x02' + payload,                'invalid length'),
                 (b'\xff' + payload,                'invalid length'),
                 (bytes(32) + b'abcd',              'all zeroes'))

        for malformed, message in cases:
            with self.subTest(payload=malformed):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramWhoisGroupID.from_rep_rxp_bytes(TIMESTAMP, malformed)

    def test_transmitter_to_relay_direction_is_unsupported(self) -> None:
        """Reject group-ID lookups on the unsupported transport direction."""
        datagram = DatagramWhoisGroupID(GroupID(b'abcd'), TIMESTAMP, WORK)

        with self.assertRaises(NotImplementedError):
            datagram.to_txp_rep_bytes()
        with self.assertRaises(NotImplementedError):
            DatagramWhoisGroupID.from_txp_rep_bytes(TIMESTAMP, b'')
