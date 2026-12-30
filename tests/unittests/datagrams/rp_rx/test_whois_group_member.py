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
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


class TestDatagramWhoisGroupMember(unittest.TestCase):
    """Test member identity framing, profile scope, and validation."""

    def test_request_exposes_identity_and_exact_wire_format(self) -> None:
        """Serialize a profile-owned nickname lookup for one validated member."""
        datagram = DatagramWhoisGroupMember(ALICE, TIMESTAMP, WORK)

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.WHOIS)
        self.assertIs(datagram.pub_key_contact,  ALICE)
        self.assertEqual(datagram.onion_address, ALICE.onion_address)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         DatagramHeader.WHOIS_GROUP_MEMBER + TIMESTAMP_BYTES
                         + WORK.public_bytes_raw + ALICE.serialize())

    def test_profiled_request_parses_and_reserializes_exactly(self) -> None:
        """Preserve profile ownership across the Receiver payload."""
        payload = WORK.public_bytes_raw + ALICE.serialize()

        restored = DatagramWhoisGroupMember.from_rep_rxp_bytes(TIMESTAMP, payload)

        self.assertEqual(restored.pub_key_contact,  ALICE)
        self.assertEqual(restored.profile_pub_key,  WORK)
        self.assertIs(restored.ts,                 TIMESTAMP)
        self.assertEqual(restored.to_rep_rxp_bytes(),
                         DatagramHeader.WHOIS_GROUP_MEMBER + TIMESTAMP_BYTES + payload)

    def test_constructor_rejects_invalid_roles_and_timestamp(self) -> None:
        """Require a contact, a profile, and a real timestamp."""
        cases = ((unchecked(WORK), TIMESTAMP, WORK,  'contact key'),
                 (ALICE,           TIMESTAMP, ALICE, 'profile key'),
                 (ALICE,           None,      WORK,  'timestamp'))

        for member, timestamp, profile_key, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramWhoisGroupMember(member, unchecked(timestamp), unchecked(profile_key))

    def test_parser_rejects_invalid_framing_and_identities(self) -> None:
        """Reject malformed lookup payloads with stable boundary errors."""
        profiled = WORK.public_bytes_raw + ALICE.serialize()
        cases = ((profiled[:-1],                    'invalid length'),
                 (profiled + b'x',                  'invalid length'),
                 (b'\x01' + profiled,               'invalid length'),
                 (bytes(32) + profiled[32:],        'all zeroes'),
                 (profiled[:32] + b'a' * 56,        'invalid Onion Address'))

        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramWhoisGroupMember.from_rep_rxp_bytes(TIMESTAMP, payload)

    def test_transmitter_to_relay_direction_is_unsupported(self) -> None:
        """Reject group-member lookups on the wrong transport direction."""
        datagram = DatagramWhoisGroupMember(ALICE, TIMESTAMP, WORK)

        with self.assertRaises(NotImplementedError):
            datagram.to_txp_rep_bytes()
        with self.assertRaises(NotImplementedError):
            DatagramWhoisGroupMember.from_txp_rep_bytes(TIMESTAMP, b'')
