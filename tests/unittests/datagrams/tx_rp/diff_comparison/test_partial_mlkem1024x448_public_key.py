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
from src.common.statics import CryptoVarLength, DatagramHeader, PublicKeyEncoding, RelayCommand
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayPartialMLKEM1024X448PublicKey(unittest.TestCase):
    """Test scoped manual hybrid-key prefixes in both supported encodings."""

    def test_encoding_markers_use_exact_wire_formats(self) -> None:
        """Preserve each marker and its distinct accepted alphabet."""
        cases = (
            (b'Ab2 z', b'\x32',                  PublicKeyEncoding.BASE32),
            (b'1Az 9', PublicKeyEncoding.BASE58, PublicKeyEncoding.BASE58),
        )

        for partial, supplied_encoding, expected_encoding in cases:
            with self.subTest(encoding=expected_encoding):
                payload = (WORK.public_bytes_raw
                           + ALICE.serialize()
                           + expected_encoding
                           + partial)
                datagram = DatagramRelayPartialMLKEM1024X448PublicKey(WORK, ALICE, partial, supplied_encoding)
                restored = DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.PARTIAL_PUBLIC_KEY_INPUT + payload)
                self.assertIs(datagram.profile_pub_key, WORK)
                self.assertIs(datagram.onion_pub_key_contact, ALICE)
                self.assertEqual(datagram.partial_key, partial)
                self.assertIs(datagram.encoding, expected_encoding)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertEqual(restored.onion_pub_key_contact, ALICE)
                self.assertEqual(restored.partial_key, partial)
                self.assertIs(restored.encoding, expected_encoding)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_empty_and_each_encoding_maximum_are_accepted(self) -> None:
        """Allow clearing live input and the separate Base32/Base58 size bounds."""
        cases = (
            (b'',                                               PublicKeyEncoding.BASE58),
            (b'a' * CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY, PublicKeyEncoding.BASE32),
            (b'1' * CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY, PublicKeyEncoding.BASE58),
        )

        for partial, encoding in cases:
            with self.subTest(encoding=encoding, length=len(partial)):
                self.assertEqual(
                    DatagramRelayPartialMLKEM1024X448PublicKey(WORK, ALICE, partial, encoding).partial_key,
                    partial)

    def test_constructor_rejects_wrong_roles_encoding_and_timestamp(self) -> None:
        """Validate both identity roles, encoding marker, and receive metadata."""
        cases = (
            (unchecked(ALICE), ALICE,           b'', PublicKeyEncoding.BASE58, None,         'invalid profile key'),
            (WORK,             unchecked(WORK), b'', PublicKeyEncoding.BASE58, None,         'invalid contact key'),
            (WORK,             ALICE,           b'', unchecked(b'\xff'),       None,         'invalid encoding'),
            (WORK,             ALICE,           b'', PublicKeyEncoding.BASE58, unchecked(0), 'invalid timestamp'),
        )

        for profile_key, contact_key, partial, encoding, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayPartialMLKEM1024X448PublicKey(
                        profile_key, contact_key, partial, encoding, timestamp)

    def test_partial_keys_reject_wrong_types_lengths_and_encoding_alphabets(self) -> None:
        """Apply the selected alphabet and maximum without requiring a complete key."""
        cases = (
            (unchecked('abc'),                                        PublicKeyEncoding.BASE32),
            (b'a' * (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY + 1), PublicKeyEncoding.BASE32),
            (b'1' * (CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY + 1), PublicKeyEncoding.BASE58),
            (b'0',                                                    PublicKeyEncoding.BASE32),
            (b'0',                                                    PublicKeyEncoding.BASE58),
            (b'OIl',                                                  PublicKeyEncoding.BASE58),
            (b'\xff',                                                 PublicKeyEncoding.BASE32),
        )

        for partial, encoding in cases:
            with self.subTest(encoding=encoding, length=len(partial) if isinstance(partial, bytes) else None):
                with self.assertRaises(ValidationError):
                    DatagramRelayPartialMLKEM1024X448PublicKey(WORK, ALICE, partial, encoding)

    def test_parser_rejects_bad_framing_encoding_and_identities(self) -> None:
        """Validate every fixed prefix field before accepting partial key material."""
        prefix : bytes = WORK.public_bytes_raw + ALICE.serialize()
        fixed  : bytes = prefix + PublicKeyEncoding.BASE58

        for payload in (b'', fixed[:-1], fixed + b'a' * (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY + 1)):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'partial_public_key_input'):
                    DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(TIMESTAMP, payload)
        with self.assertRaisesRegex(ValidationError, 'invalid contact Onion Address'):
            DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(
                TIMESTAMP, b'\x01' + WORK.public_bytes_raw + ALICE.serialize() + PublicKeyEncoding.BASE58)
        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(
                TIMESTAMP, bytes(32) + ALICE.serialize() + PublicKeyEncoding.BASE58)
        with self.assertRaisesRegex(ValidationError, 'invalid contact Onion Address'):
            DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + b'a' * 56 + PublicKeyEncoding.BASE58)
        with self.assertRaisesRegex(ValidationError, 'invalid encoding'):
            DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(
                TIMESTAMP, prefix + b'\xff')
