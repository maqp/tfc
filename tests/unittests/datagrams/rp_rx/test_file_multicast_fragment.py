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

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, RelayLimits
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.tx_rp.file_multicast import FILE_CHECKSUM_LENGTH, FILE_MAX_FRAGMENT_COUNT
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


PAYLOAD  = b'ciphertext fragment'
CHECKSUM = b'c' * FILE_CHECKSUM_LENGTH


class TestDatagramFileMulticastFragment(unittest.TestCase):
    """Test fragment sequencing, checksum placement, and wire validation."""

    def test_nonfinal_fragment_properties_and_exact_profile_format(self) -> None:
        """Serialize a profile-owned nonfinal fragment without a checksum trailer."""
        datagram = DatagramFileMulticastFragment(ALICE, 1, 2, PAYLOAD,
                                                 timestamp=TIMESTAMP, profile_pub_key=WORK)

        expected = (DatagramHeader.FILE
                    + TIMESTAMP_BYTES
                    + WORK.public_bytes_raw
                    + ALICE.serialize()
                    + (1).to_bytes(8)
                    + (2).to_bytes(8)
                    + PAYLOAD)

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.FILE)
        self.assertIs(datagram.pub_key_contact,  ALICE)
        self.assertEqual(datagram.packet_number, 1)
        self.assertEqual(datagram.packet_total,  2)
        self.assertIs(datagram.payload_fragment, PAYLOAD)
        self.assertIsNone(datagram.payload_checksum)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_rep_rxp_bytes(), expected)

    def test_profiled_final_fragment_parses_with_checksum_trailer(self) -> None:
        """Preserve the final payload, checksum, profile, sender, and timestamp."""
        payload = (WORK.public_bytes_raw
                   + ALICE.serialize()
                   + (2).to_bytes(8)
                   + (2).to_bytes(8)
                   + PAYLOAD
                   + CHECKSUM)

        restored = DatagramFileMulticastFragment.from_rep_rxp_bytes(TIMESTAMP, payload)

        self.assertEqual(restored.pub_key_contact,  ALICE)
        self.assertEqual(restored.packet_number,    2)
        self.assertEqual(restored.packet_total,     2)
        self.assertEqual(restored.payload_fragment, PAYLOAD)
        self.assertEqual(restored.payload_checksum, CHECKSUM)
        self.assertEqual(restored.profile_pub_key,  WORK)
        self.assertIs(restored.ts,                  TIMESTAMP)
        self.assertEqual(restored.to_rep_rxp_bytes(), DatagramHeader.FILE + TIMESTAMP_BYTES + payload)

    def test_single_fragment_requires_and_carries_a_checksum(self) -> None:
        """Treat a one-packet file as its final checksummed fragment."""
        datagram = DatagramFileMulticastFragment(ALICE, 1, 1, PAYLOAD, CHECKSUM, TIMESTAMP, WORK)

        self.assertEqual(datagram.payload_checksum, CHECKSUM)
        self.assertTrue(datagram.to_rep_rxp_bytes().endswith(PAYLOAD + CHECKSUM))

    def test_packet_number_boundaries_are_accepted(self) -> None:
        """Accept the first and largest representable fragment coordinates."""
        first = DatagramFileMulticastFragment(ALICE, 1, FILE_MAX_FRAGMENT_COUNT, PAYLOAD,
                                              timestamp=TIMESTAMP, profile_pub_key=WORK)
        final = DatagramFileMulticastFragment(ALICE, FILE_MAX_FRAGMENT_COUNT, FILE_MAX_FRAGMENT_COUNT,
                                              PAYLOAD, CHECKSUM, TIMESTAMP, WORK)

        self.assertEqual(first.packet_number, 1)
        self.assertEqual(final.packet_total, FILE_MAX_FRAGMENT_COUNT)

    def test_constructor_rejects_invalid_identity_number_and_payload_fields(self) -> None:
        """Reject malformed fields before constructing a fragment."""
        cases = ((unchecked(WORK), 1, 1, PAYLOAD, CHECKSUM, TIMESTAMP, WORK, 'contact public key'),
                 (ALICE, 1, 1, PAYLOAD, CHECKSUM, None, WORK, 'timestamp'),
                 (ALICE, 1, 1, PAYLOAD, CHECKSUM, TIMESTAMP, unchecked(ALICE), 'OnionPublicKeyProfile'),
                 (ALICE, unchecked(True), 1, PAYLOAD, CHECKSUM, TIMESTAMP, WORK, 'must be integers'),
                 (ALICE, 1, unchecked(False), PAYLOAD, CHECKSUM, TIMESTAMP, WORK, 'must be integers'),
                 (ALICE, 0, 1, PAYLOAD, CHECKSUM, TIMESTAMP, WORK, 'at least 1'),
                 (ALICE, 1, FILE_MAX_FRAGMENT_COUNT + 1, PAYLOAD, CHECKSUM, TIMESTAMP, WORK, 'at most'),
                 (ALICE, 2, 1, PAYLOAD, CHECKSUM, TIMESTAMP, WORK, 'exceeded packet count'),
                 (ALICE, 1, 1, b'', CHECKSUM, TIMESTAMP, WORK, 'it was empty'))

        for contact, number, total, fragment, checksum, timestamp, profile, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramFileMulticastFragment(contact, number, total, fragment, checksum, timestamp, profile)

    def test_constructor_enforces_payload_and_checksum_placement_bounds(self) -> None:
        """Bound fragments and allow a checksum only on the final packet."""
        cases = ((1, 1, b'x' * (RelayLimits.FILE_FRAGMENT_SIZE + 1), CHECKSUM, 'at most'),
                 (1, 1, PAYLOAD, None, 'missing payload checksum'),
                 (1, 2, PAYLOAD, CHECKSUM, 'Only the final'),
                 (1, 1, PAYLOAD, CHECKSUM[:-1], 'exactly'))

        for number, total, fragment, checksum, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramFileMulticastFragment(ALICE, number, total, fragment, checksum, TIMESTAMP, WORK)

    def test_parser_rejects_truncated_final_and_oversized_payloads(self) -> None:
        """Reject fragments whose payload cannot satisfy its declared framing."""
        fixed = (WORK.public_bytes_raw
                 + ALICE.serialize() + (1).to_bytes(8) + (1).to_bytes(8))
        cases = ((fixed,                         'at least'),
                 (fixed + CHECKSUM,              'payload was too short'),
                 (fixed + b'x' * (RelayLimits.FILE_FRAGMENT_SIZE + 1) + CHECKSUM,
                  'exceeded its size bound'))

        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramFileMulticastFragment.from_rep_rxp_bytes(TIMESTAMP, payload)

    def test_parser_translates_invalid_contact_and_rejects_incomplete_profile(self) -> None:
        """Reject malformed identities at the Relay-to-Receiver boundary."""
        invalid_contact = (WORK.public_bytes_raw
                           + b'a' * 56
                           + (1).to_bytes(8)
                           + (2).to_bytes(8)
                           + PAYLOAD)
        incomplete_profile = WORK.public_bytes_raw + invalid_contact[:10]

        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramFileMulticastFragment.from_rep_rxp_bytes(TIMESTAMP, invalid_contact)
        with self.assertRaisesRegex(ValidationError, 'at least'):
            DatagramFileMulticastFragment.from_rep_rxp_bytes(TIMESTAMP, incomplete_profile)
