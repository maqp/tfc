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

import pickle
import unittest

from typing import Any
from unittest import mock
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey

from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              RFC 7748 Vectors                             │
# └───────────────────────────────────────────────────────────────────────────┘

ALICE_PRIVATE_BYTES = bytes.fromhex(
    '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d'
    'd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b')
ALICE_PUBLIC_BYTES = bytes.fromhex(
    '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c'
    '22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0')

BOB_PRIVATE_BYTES = bytes.fromhex(
    '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d'
    '6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d')
BOB_PUBLIC_BYTES = bytes.fromhex(
    '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430'
    '27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_BYTE = b'a'
ZERO_BYTE  = b'\x00'

ZERO_PUBLIC_BYTES      =  CryptoVarLength.X448_PUBLIC_KEY      * ZERO_BYTE
TOO_SHORT_PUBLIC_BYTES = (CryptoVarLength.X448_PUBLIC_KEY - 1) * VALID_BYTE
TOO_LONG_PUBLIC_BYTES  = (CryptoVarLength.X448_PUBLIC_KEY + 1) * VALID_BYTE

ZERO_PRIVATE_BYTES      =  KeyLength.X448_PRIVATE_KEY      * ZERO_BYTE
TOO_SHORT_PRIVATE_BYTES = (KeyLength.X448_PRIVATE_KEY - 1) * VALID_BYTE
TOO_LONG_PRIVATE_BYTES  = (KeyLength.X448_PRIVATE_KEY + 1) * VALID_BYTE


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


class TestX448PubKey(unittest.TestCase):
    """Test immutable X448 public-key validation and serialization."""

    def test_rfc_public_key_reconstructs_the_cryptography_object(self) -> None:
        """Preserve the RFC 7748 public bytes across the typed wrapper boundary."""
        backend = X448PublicKey.from_public_bytes(ALICE_PUBLIC_BYTES)
        public_key = X448PubKey(backend)

        reconstructed = public_key.x448_public_key

        self.assertIsInstance(reconstructed, X448PublicKey)
        self.assertIsNot(reconstructed, backend)
        self.assertEqual(reconstructed.public_bytes_raw(), ALICE_PUBLIC_BYTES)

    def test_equality_hash_and_pickle_use_the_immutable_public_bytes(self) -> None:
        """Use public key bytes for equality, hashing, and serialization across processes."""
        original  = X448PubKey(X448PublicKey.from_public_bytes(ALICE_PUBLIC_BYTES))
        same      = X448PubKey._from_public_bytes(ALICE_PUBLIC_BYTES)
        different = X448PubKey._from_public_bytes(BOB_PUBLIC_BYTES)
        restored  = pickle.loads(pickle.dumps(original))

        self.assertEqual(     original,  same)
        self.assertEqual(     original,  restored)
        self.assertEqual(hash(original), hash(same))
        self.assertNotEqual(  original,  different)
        self.assertNotEqual(  original,  ALICE_PUBLIC_BYTES)

        self.assertEqual({original, same, different, restored}, {original, different})

    def test_constructor_rejects_every_non_public_key_object(self) -> None:
        """Require an actual cryptography X448 public-key object at construction."""
        invalid_values = (ALICE_PUBLIC_BYTES,
                          object(),
                          X448PrivateKey.from_private_bytes(ALICE_PRIVATE_BYTES))

        for invalid_value in invalid_values:
            with self.subTest(invalid_type=type(invalid_value).__name__):
                with self.assertRaisesRegex(ValidationError, '^The public key was not an X448PublicKey key\\.$'):
                    X448PubKey(unchecked(invalid_value))

    @mock.patch('src.common.crypto.keys.keys_asymmetric_hybrid_x448.X448PublicKey')
    def test_invalid_serialized_public_material_is_rejected_before_reconstruction(self,
                                                                                  mock_public_type: MagicMock,
                                                                                  ) -> None:
        """Reject non-bytes, wrong lengths, and zeroes before backend reconstruction."""
        invalid_cases = (('non_bytes', unchecked('a' * CryptoVarLength.X448_PUBLIC_KEY)),
                         ('too_short', TOO_SHORT_PUBLIC_BYTES),
                         ('too_long',  TOO_LONG_PUBLIC_BYTES),
                         ('all_zero',  ZERO_PUBLIC_BYTES))

        for case, invalid_value in invalid_cases:
            with self.subTest(case=case):
                with self.assertRaisesRegex(ValidationError, '^The X448 public key failed validation:'):
                    X448PubKey._from_public_bytes(invalid_value)

        mock_public_type.from_public_bytes.assert_not_called()

    def test_constructor_rejects_an_all_zero_backend_public_key(self) -> None:
        """Apply the serialized material policy to a correctly typed backend key."""
        backend = X448PublicKey.from_public_bytes(ZERO_PUBLIC_BYTES)

        with self.assertRaisesRegex(ValidationError, '^The X448 public key failed validation:'):
            X448PubKey(backend)


class TestX448PrivKey(unittest.TestCase):
    """Test immutable X448 private-key validation, derivation, and serialization."""

    def test_rfc_private_key_round_trips_and_derives_the_expected_public_key(self) -> None:
        """Preserve RFC 7748 private bytes and derive their typed public counterpart."""
        original   = X448PrivKey(X448PrivateKey.from_private_bytes(ALICE_PRIVATE_BYTES))
        from_bytes = X448PrivKey.from_private_bytes(ALICE_PRIVATE_BYTES)
        restored   = pickle.loads(pickle.dumps(original))

        construction_cases = (('constructor',        original),
                              ('from_private_bytes', from_bytes),
                              ('pickle',             restored))

        for construction, private_key in construction_cases:
            with self.subTest(construction=construction):
                self.assertIs(type(private_key),                                                X448PrivKey)
                self.assertEqual(  private_key.x448_private_key.private_bytes_raw(),            ALICE_PRIVATE_BYTES)
                self.assertIs(type(private_key.x448_pub_key),                                   X448PubKey)
                self.assertEqual(  private_key.x448_pub_key.x448_public_key.public_bytes_raw(), ALICE_PUBLIC_BYTES)

    def test_equality_and_hash_use_the_immutable_private_bytes(self) -> None:
        """Compare private keys by their bytes and distinguish them from other types."""
        original  = X448PrivKey.from_private_bytes(ALICE_PRIVATE_BYTES)
        same      = X448PrivKey._from_private_bytes(ALICE_PRIVATE_BYTES)
        different = X448PrivKey.from_private_bytes(BOB_PRIVATE_BYTES)

        self.assertEqual(     original,  same)
        self.assertEqual(hash(original), hash(same))
        self.assertNotEqual(  original,  different)
        self.assertNotEqual(  original,  ALICE_PRIVATE_BYTES)

        self.assertEqual({original, same, different}, {original, different})

    def test_constructor_rejects_every_non_private_key_object(self) -> None:
        """Require an actual cryptography X448 private-key object at construction."""
        invalid_values = (ALICE_PRIVATE_BYTES,
                          object(),
                          X448PublicKey.from_public_bytes(ALICE_PUBLIC_BYTES))

        for invalid_value in invalid_values:
            with self.subTest(invalid_type=type(invalid_value).__name__):
                with self.assertRaisesRegex(ValidationError, '^The private key was not an X448PrivateKey key\\.$'):
                    X448PrivKey(unchecked(invalid_value))

    @mock.patch('src.common.crypto.keys.keys_asymmetric_hybrid_x448.X448PrivateKey')
    def test_invalid_serialized_private_material_is_rejected_before_reconstruction(self, mock_private_type: MagicMock) -> None:
        """Reject non-bytes, wrong lengths, and zeroes before backend reconstruction."""
        invalid_cases = (('non_bytes', unchecked('a' * KeyLength.X448_PRIVATE_KEY)),
                         ('too_short', TOO_SHORT_PRIVATE_BYTES),
                         ('too_long',  TOO_LONG_PRIVATE_BYTES),
                         ('all_zero',  ZERO_PRIVATE_BYTES))

        for case, invalid_value in invalid_cases:
            with self.subTest(case=case):
                with self.assertRaisesRegex(ValidationError, '^The X448 private key failed validation:'):
                    X448PrivKey.from_private_bytes(invalid_value)

        mock_private_type.from_private_bytes.assert_not_called()

    def test_constructor_rejects_an_invalid_derived_public_key(self) -> None:
        """Fail closed if a valid private snapshot derives forbidden public material."""
        zero_public_key = X448PublicKey.from_public_bytes(ZERO_PUBLIC_BYTES)

        class FakeX448PrivateKey:
            """Provide typed-looking private material with an invalid derived key."""

            @staticmethod
            def private_bytes_raw() -> bytes:
                """Return valid serialized private material."""
                return ALICE_PRIVATE_BYTES

            @staticmethod
            def public_key() -> X448PublicKey:
                """Return deliberately forbidden all-zero public material."""
                return zero_public_key

        with mock.patch('src.common.crypto.keys.keys_asymmetric_hybrid_x448.X448PrivateKey', FakeX448PrivateKey):
            with self.assertRaisesRegex(ValidationError, '^The X448 public key failed validation:'):
                X448PrivKey(unchecked(FakeX448PrivateKey()))


if __name__ == '__main__':
    unittest.main(exit=False)
