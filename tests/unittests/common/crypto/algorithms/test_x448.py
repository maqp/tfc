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

from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.algorithms.x448 import X448
from src.common.crypto.keys.keys_symmetric import X448SharedKey
from src.common.statics import CryptoVarLength, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

ZERO_BYTE  = b'\x00'
VALID_BYTE = b'a'

TOO_SHORT_PUBLIC_KEY_BYTES = (CryptoVarLength.X448_PUBLIC_KEY - 1) * VALID_BYTE
TOO_LONG_PUBLIC_KEY_BYTES  = (CryptoVarLength.X448_PUBLIC_KEY + 1) * VALID_BYTE

INVALID_TYPE_SHARED_SECRET =  CryptoVarLength.X448_SHARED_SECRET      * 'a'
TOO_SHORT_SHARED_SECRET    = (CryptoVarLength.X448_SHARED_SECRET - 1) * VALID_BYTE
TOO_LONG_SHARED_SECRET     = (CryptoVarLength.X448_SHARED_SECRET + 1) * VALID_BYTE
ZERO_SHARED_SECRET         =  CryptoVarLength.X448_SHARED_SECRET      * ZERO_BYTE


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                Test Vectors                               │
# └───────────────────────────────────────────────────────────────────────────┘

ALICE_PRIVATE_KEY_BYTES = bytes.fromhex(
    '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d'
    'd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b')

ALICE_PUBLIC_KEY = X448PublicKey.from_public_bytes(bytes.fromhex(
    '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c'
    '22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0'))

BOB_PRIVATE_KEY_BYTES = bytes.fromhex(
    '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d'
    '6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d')

BOB_PUBLIC_KEY = X448PublicKey.from_public_bytes(bytes.fromhex(
    '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430'
    '27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609'))

SHARED_SECRET = bytes.fromhex(
    '07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b'
    'b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d')


class TestX448(unittest.TestCase):
    """\
    Again, since the X448 output (shared secret) is an unpredictable
    value (a random point on the curve), the easiest way to verify the
    correct implementation of the algorithm is with the official test
    vectors:
        https://tools.ietf.org/html/rfc7748#section-6.2

    In addition to the X448 test vectors above, there also exists two
    separate sets of test vectors for the internal functionality of
    X448, namely, for scalar multiplication.
        The first set contains known input scalars and input
    u-coordinates that produce known output u-coordinates.
        The second set contains an input scalar and input u-coordinate,
    plus the output values after the scalar multiplication has been
    performed 1,000 and 1,000,000 times:
        https://tools.ietf.org/html/rfc7748#section-5.2

    The pyca/cryptography library does not provide bindings for the
    OpenSSL's X448 internals, but both KATs are done by OpenSSL tests:
        https://github.com/openssl/openssl/blob/master/test/curve448_internal_test.c#L655
        https://github.com/openssl/openssl/blob/master/test/curve448_internal_test.c#L669
    """

    def test_generate_private_key_function_returns_private_key_object(self) -> None:
        """Return an X448 private-key object from cryptography."""
        self.assertIsInstance(X448.generate_private_key(), X448PrivateKey)

    def test_x448_private_key_size(self) -> None:
        """Generate private keys with the required serialized length."""
        private_key_bytes = X448.generate_private_key().private_bytes_raw()
        self.assertEqual(len(private_key_bytes), KeyLength.X448_PRIVATE_KEY)

    def test_private_key_public_key_returns_public_key_with_correct_type_and_size(self) -> None:
        """Derive an X448 public-key object with the required length."""
        private_key = X448.generate_private_key()
        public_key  = private_key.public_key()

        self.assertIsInstance(public_key, X448PublicKey)
        self.assertEqual(len(public_key.public_bytes_raw()), CryptoVarLength.X448_PUBLIC_KEY)

    def test_invalid_size_public_keys_raise_value_error(self) -> None:
        """Reject serialized public keys with invalid lengths."""
        for public_bytes in [TOO_SHORT_PUBLIC_KEY_BYTES, TOO_LONG_PUBLIC_KEY_BYTES]:
            with self.assertRaises(ValueError):
                X448PublicKey.from_public_bytes(public_bytes)

    def test_deriving_zero_shared_secret_raises_critical_error(self) -> None:
        """Translate cryptography's all-zero shared-secret rejection to a critical error."""
        with self.assertRaises(SystemExit):
            zero_pub_key = X448PublicKey.from_public_bytes(bytes(CryptoVarLength.X448_PUBLIC_KEY))
            X448.shared_key(X448.generate_private_key(), zero_pub_key)

    def test_invalid_type_shared_secret_raises_critical_error(self) -> None:
        """Reject a non-bytes shared secret returned by cryptography."""
        private_key = MagicMock()
        private_key.exchange.return_value = INVALID_TYPE_SHARED_SECRET

        with self.assertRaises(SystemExit):
            X448.shared_key(private_key, BOB_PUBLIC_KEY)

    def test_invalid_size_shared_secret_raises_critical_error(self) -> None:
        """Reject shared secrets of unexpected length returned by cryptography."""
        private_key = MagicMock()
        private_key.exchange.side_effect = [TOO_SHORT_SHARED_SECRET,
                                            TOO_LONG_SHARED_SECRET]

        with self.assertRaises(SystemExit):
            X448.shared_key(private_key, BOB_PUBLIC_KEY)
        with self.assertRaises(SystemExit):
            X448.shared_key(private_key, BOB_PUBLIC_KEY)

    def test_all_zero_shared_secret_raises_critical_error(self) -> None:
        """Reject an all-zero shared secret returned by cryptography."""
        private_key = MagicMock()
        private_key.exchange.return_value = ZERO_SHARED_SECRET

        with self.assertRaises(SystemExit):
            X448.shared_key(private_key, BOB_PUBLIC_KEY)

    def test_x448_with_the_official_test_vectors(self) -> None:
        """Match public and shared key derivation against the RFC 7748 vectors."""
        alice_private_key = X448PrivateKey.from_private_bytes(ALICE_PRIVATE_KEY_BYTES)
        bob_private_key   = X448PrivateKey.from_private_bytes(BOB_PRIVATE_KEY_BYTES)

        self.assertEqual(alice_private_key.public_key(), ALICE_PUBLIC_KEY)
        self.assertEqual(bob_private_key.public_key(),   BOB_PUBLIC_KEY)

        alice_shared_key = X448.shared_key(alice_private_key, BOB_PUBLIC_KEY)
        bob_shared_key   = X448.shared_key(bob_private_key,   ALICE_PUBLIC_KEY)

        expected_shared_key = blake2b(SHARED_SECRET)

        self.assertIsInstance(alice_shared_key,      X448SharedKey)
        self.assertIsInstance(bob_shared_key,        X448SharedKey)
        self.assertEqual(alice_shared_key.raw_bytes, expected_shared_key)
        self.assertEqual(bob_shared_key.raw_bytes,   expected_shared_key)
