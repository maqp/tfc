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

from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMPrivateKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, MLKEMKeyMaterialType
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


X448_KEY        = X448PrivKey.from_private_bytes(b'x' * CryptoVarLength.X448_PUBLIC_KEY).x448_pub_key
X448_BYTES      = X448_KEY.x448_public_key.public_bytes_raw()
MLKEM_KEY       = MLKEMPrivateKey.from_private_bytes(b'm' * CryptoVarLength.ML_KEM_PRIVATE_KEY).public_key
MLKEM_BYTES     = MLKEM_KEY.public_bytes
PUBLIC_MATERIAL = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + MLKEM_BYTES
CIPHER_MATERIAL = bytes(MLKEMKeyMaterialType.CIPHERTEXT) + b'c' * CryptoVarLength.ML_KEM_CIPHERTEXT


class TestDatagramHybridPublicKey(unittest.TestCase):
    """Test X448 and ML-KEM key formats and byte order on the wire."""

    def test_typed_public_key_is_serialized_in_manual_key_order(self) -> None:
        """Place the ML-KEM material marker before X448 and its value after X448."""
        datagram = DatagramHybridPublicKey(ALICE, X448_KEY, MLKEM_KEY)
        expected = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + X448_BYTES + MLKEM_BYTES

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.HYBRID_PUBLIC_KEY)
        self.assertEqual(datagram.ml_kem_key_material, PUBLIC_MATERIAL)
        self.assertEqual(datagram.hybrid_public_key_bytes, expected)

    def test_public_and_ciphertext_material_parse_profiled_layouts(self) -> None:
        """Preserve both typed material variants and required local profile scope."""
        cases = ((PUBLIC_MATERIAL, True), (CIPHER_MATERIAL, False))

        for material, is_new in cases:
            with self.subTest(marker=material[:1]):
                hybrid_bytes = material[:1] + X448_BYTES + material[1:]

                payload  = WORK.public_bytes_raw + ALICE.serialize() + bytes([is_new]) + hybrid_bytes
                datagram = DatagramHybridPublicKey(ALICE, X448_KEY, material, is_new, profile_pub_key=WORK)
                restored = DatagramHybridPublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.HYBRID_PUBLIC_KEY) + payload)
                self.assertEqual(restored.ml_kem_key_material, material)
                self.assertEqual(restored.x448_public_key, X448_KEY)
                self.assertEqual(restored.pub_key_contact, ALICE)
                self.assertIs(restored.is_new_key_exchange, is_new)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_server_format_omits_profile_and_parses_ciphertext_material(self) -> None:
        """Base85-encode contact-facing hybrid fields without local scope."""
        hybrid_bytes = CIPHER_MATERIAL[:1] + X448_BYTES + CIPHER_MATERIAL[1:]
        payload      = ALICE.serialize() + b'\x01' + hybrid_bytes
        encoded      = base64.b85encode(payload)
        datagram     = DatagramHybridPublicKey(ALICE, X448_KEY, CIPHER_MATERIAL,
                                               timestamp=TIMESTAMP, profile_pub_key=WORK)

        restored = DatagramHybridPublicKey.from_server_b85(TIMESTAMP, encoded)

        self.assertEqual(datagram.to_server_b85(), bytes(DatagramHeader.HYBRID_PUBLIC_KEY) + encoded)
        self.assertEqual(restored.ml_kem_key_material, CIPHER_MATERIAL)
        self.assertIsNone(restored.profile_pub_key)

    def test_material_rejects_bad_type_marker_length_zeros_and_public_encoding(self) -> None:
        """Validate typed material and run public-key bytes through the real decoder."""
        cases = (unchecked('material'),
                 b'\x02' + b'x' *  CryptoVarLength.ML_KEM_PUBLIC_KEY,
                 b'\x00' + bytes(  CryptoVarLength.ML_KEM_PUBLIC_KEY),
                 b'\x01' + b'x' * (CryptoVarLength.ML_KEM_CIPHERTEXT - 1),
                 b'\x01' + b'x' * (CryptoVarLength.ML_KEM_CIPHERTEXT + 1))

        for material in cases:
            with self.subTest(length=len(material) if isinstance(material, bytes) else None):
                with self.assertRaises(ValidationError):
                    DatagramHybridPublicKey(ALICE, X448_KEY, material)

        with self.assertRaises(ValueError):
            DatagramHybridPublicKey(
                ALICE, X448_KEY, b'\x00' + b'\xff' * CryptoVarLength.ML_KEM_PUBLIC_KEY)

    def test_local_serialization_requires_profile_scope(self) -> None:
        """Reject a hybrid public key without ownership on the local boundary."""
        with self.assertRaises(ValidationError):
            DatagramHybridPublicKey(ALICE, X448_KEY, MLKEM_KEY).to_txp_rep_bytes()

    def test_parser_rejects_lengths_contact_x448_and_base85(self) -> None:
        """Validate the complete hybrid framing around already typed material."""
        hybrid_bytes = CIPHER_MATERIAL[:1] + X448_BYTES + CIPHER_MATERIAL[1:]
        unscoped_payload = ALICE.serialize() + b'\x01' + hybrid_bytes
        payload          = WORK.public_bytes_raw + unscoped_payload

        for malformed in (b'', unscoped_payload, payload[:-1], payload + b'x'):
            with self.subTest(length=len(malformed)):
                with self.assertRaises(ValidationError):
                    DatagramHybridPublicKey.from_txp_rep_bytes(TIMESTAMP, malformed)
        with self.assertRaisesRegex(ValidationError, 'contain exactly'):
            DatagramHybridPublicKey.from_txp_rep_bytes(
                TIMESTAMP, b'\x01' + WORK.public_bytes_raw + unscoped_payload)
        with self.assertRaises(CheckInputError):
            DatagramHybridPublicKey.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + b'a' * 56 + b'\x01' + hybrid_bytes)
        with self.assertRaises(ValidationError):
            DatagramHybridPublicKey.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + ALICE.serialize() + b'\x01' + CIPHER_MATERIAL[:1]
                + bytes(56) + CIPHER_MATERIAL[1:])
        with self.assertRaises(ValueError):
            DatagramHybridPublicKey.from_server_b85(TIMESTAMP, b'\xff')

    def test_parser_coerces_exchange_flag_outside_zero_and_one(self) -> None:
        """Record the current nonzero-byte boolean conversion for hybrid input."""
        hybrid_bytes = CIPHER_MATERIAL[:1] + X448_BYTES + CIPHER_MATERIAL[1:]
        payload      = WORK.public_bytes_raw + ALICE.serialize() + b'\x02' + hybrid_bytes
        restored     = DatagramHybridPublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertTrue(restored.is_new_key_exchange)
