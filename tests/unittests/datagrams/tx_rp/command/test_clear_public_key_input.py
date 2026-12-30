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
from src.common.statics import DatagramHeader, PublicKeyEncoding, RelayCommand
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayClearPublicKeyInput(unittest.TestCase):
    """Test raw identities, encoding markers, framing, and validation."""

    def test_supported_encodings_serialize_and_parse_as_enum_members(self) -> None:
        """Accept enum and byte markers and preserve both raw public keys."""
        cases = (
            (PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE32),
            (b'\x58', PublicKeyEncoding.BASE58),
        )

        for supplied, expected in cases:
            with self.subTest(encoding=expected):
                payload  = WORK.public_bytes_raw + ALICE.public_bytes_raw + expected
                datagram = DatagramRelayClearPublicKeyInput(WORK, ALICE, supplied)
                restored = DatagramRelayClearPublicKeyInput.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.CLEAR_PUBLIC_KEY_INPUT + payload)
                self.assertIs(datagram.profile_pub_key, WORK)
                self.assertIs(datagram.contact_pub_key, ALICE)
                self.assertIs(datagram.encoding, expected)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertEqual(restored.contact_pub_key, ALICE)
                self.assertIs(restored.encoding, expected)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_invalid_roles_encoding_and_timestamp(self) -> None:
        """Reject swapped identities and invalid optional metadata."""
        cases = (
            (unchecked(ALICE), ALICE, PublicKeyEncoding.BASE32, None, 'invalid profile key'),
            (WORK, unchecked(WORK), PublicKeyEncoding.BASE32, None, 'invalid contact key'),
            (WORK, ALICE, unchecked(b'\xff'), None, 'invalid encoding'),
            (WORK, ALICE, PublicKeyEncoding.BASE32, unchecked(0), 'invalid timestamp'),
        )

        for profile_key, contact_key, encoding, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayClearPublicKeyInput(profile_key, contact_key, encoding, timestamp)

    def test_parser_rejects_bad_lengths_encoding_and_raw_keys(self) -> None:
        """Require two valid raw keys and at most one supported encoding byte."""
        payload = WORK.public_bytes_raw + ALICE.public_bytes_raw

        for malformed in (b'', payload[:-1], payload, payload + b'xx'):
            with self.subTest(length=len(malformed)):
                with self.assertRaisesRegex(ValidationError, 'public_key_input_clear'):
                    DatagramRelayClearPublicKeyInput.from_txp_rep_bytes(TIMESTAMP, malformed)
        with self.assertRaisesRegex(ValidationError, 'invalid encoding'):
            DatagramRelayClearPublicKeyInput.from_txp_rep_bytes(TIMESTAMP, payload + b'\xff')
        with self.assertRaises(ValidationError):
            DatagramRelayClearPublicKeyInput.from_txp_rep_bytes(
                TIMESTAMP, bytes(32) + ALICE.public_bytes_raw)
        with self.assertRaises(ValidationError):
            DatagramRelayClearPublicKeyInput.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + bytes(32))
