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

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey

from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMCiphertextBytes, MLKEMPrivateKey, MLKEMPublicKey
from src.common.crypto.keys.keys_symmetric import MLKEMSharedKey
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_BYTE = b'a'
ZERO_BYTE  = b'\x00'

VALID_PRIVATE_BYTES     =  CryptoVarLength.ML_KEM_PRIVATE_KEY      * VALID_BYTE
ZERO_PRIVATE_BYTES      =  CryptoVarLength.ML_KEM_PRIVATE_KEY      * ZERO_BYTE
TOO_SHORT_PRIVATE_BYTES = (CryptoVarLength.ML_KEM_PRIVATE_KEY - 1) * VALID_BYTE
TOO_LONG_PRIVATE_BYTES  = (CryptoVarLength.ML_KEM_PRIVATE_KEY + 1) * VALID_BYTE

VALID_PUBLIC_BYTES     =  CryptoVarLength.ML_KEM_PUBLIC_KEY      * VALID_BYTE
ZERO_PUBLIC_BYTES      =  CryptoVarLength.ML_KEM_PUBLIC_KEY      * ZERO_BYTE
TOO_SHORT_PUBLIC_BYTES = (CryptoVarLength.ML_KEM_PUBLIC_KEY - 1) * VALID_BYTE
TOO_LONG_PUBLIC_BYTES  = (CryptoVarLength.ML_KEM_PUBLIC_KEY + 1) * VALID_BYTE

VALID_CIPHERTEXT     =  CryptoVarLength.ML_KEM_CIPHERTEXT      * VALID_BYTE
ZERO_CIPHERTEXT      =  CryptoVarLength.ML_KEM_CIPHERTEXT      * ZERO_BYTE
TOO_SHORT_CIPHERTEXT = (CryptoVarLength.ML_KEM_CIPHERTEXT - 1) * VALID_BYTE
TOO_LONG_CIPHERTEXT  = (CryptoVarLength.ML_KEM_CIPHERTEXT + 1) * VALID_BYTE

SHARED_KEY_BYTES = KeyLength.SYMMETRIC_KEY * b's'


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


def public_backend(public_bytes: bytes = VALID_PUBLIC_BYTES) -> MagicMock:
    """Return a public-key backend exposing selected serialized material."""
    backend = MagicMock(spec=MLKEM1024PublicKey)
    backend.public_bytes_raw.return_value = public_bytes
    return backend


def private_backend(private_bytes: bytes = VALID_PRIVATE_BYTES) -> MagicMock:
    """Return a private-key backend exposing selected serialized material."""
    backend = MagicMock(spec=MLKEM1024PrivateKey)
    backend.private_bytes_raw.return_value = private_bytes
    return backend


class TestMLKEMCiphertextBytes(unittest.TestCase):
    """Test typed ML-KEM ciphertext construction and serialization."""

    def test_valid_ciphertext_preserves_the_exact_bytes(self) -> None:
        """Wrap one correctly sized, nonzero ciphertext without transforming it."""
        ciphertext = MLKEMCiphertextBytes(VALID_CIPHERTEXT)

        self.assertIs(ciphertext.raw_bytes, VALID_CIPHERTEXT)
        self.assertEqual(len(ciphertext.raw_bytes), CryptoVarLength.ML_KEM_CIPHERTEXT)

    def test_invalid_ciphertext_material_is_rejected(self) -> None:
        """Reject non-bytes, incorrect lengths, and an all-zero ciphertext."""
        invalid_values = (unchecked('a' * CryptoVarLength.ML_KEM_CIPHERTEXT),
                          TOO_SHORT_CIPHERTEXT,
                          TOO_LONG_CIPHERTEXT,
                          ZERO_CIPHERTEXT)

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValidationError):
                    MLKEMCiphertextBytes(invalid_value)


class TestMLKEMPublicKey(unittest.TestCase):
    """Test ML-KEM public-key validation, serialization, and encapsulation."""

    def test_real_public_key_round_trips_through_bytes_and_pickle(self) -> None:
        """Preserve a generated public key across supported serialization boundaries."""
        private_key  = MLKEM1024PrivateKey.from_seed_bytes(VALID_PRIVATE_BYTES)
        public_bytes = private_key.public_key().public_bytes_raw()
        original     = MLKEMPublicKey(private_key.public_key())
        from_bytes   = MLKEMPublicKey.from_public_bytes(public_bytes)
        restored     = pickle.loads(pickle.dumps(original))

        construction_cases = (('constructor',       original),
                              ('from_public_bytes', from_bytes),
                              ('pickle',            restored))

        for construction, public_key in construction_cases:
            with self.subTest(construction=construction):
                self.assertIs(type(public_key), MLKEMPublicKey)
                self.assertEqual(public_key.public_bytes, public_bytes)

    @mock.patch('src.common.crypto.keys.keys_asymmetric_hybrid_mlkem.MLKEM1024PublicKey')
    def test_from_public_bytes_rejects_invalid_material_before_backend_import(self, mock_public_type: MagicMock) -> None:
        """Validate serialized public material before passing it to cryptography."""
        invalid_values = (unchecked('a' * CryptoVarLength.ML_KEM_PUBLIC_KEY),
                          TOO_SHORT_PUBLIC_BYTES,
                          TOO_LONG_PUBLIC_BYTES,
                          ZERO_PUBLIC_BYTES)

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValidationError):
                    MLKEMPublicKey.from_public_bytes(invalid_value)

        mock_public_type.from_public_bytes.assert_not_called()

    def test_constructor_and_property_reject_invalid_backend_public_material(self) -> None:
        """Validate backend output during both construction and later serialization."""
        invalid_values = (unchecked('a' * CryptoVarLength.ML_KEM_PUBLIC_KEY),
                          TOO_SHORT_PUBLIC_BYTES,
                          TOO_LONG_PUBLIC_BYTES,
                          ZERO_PUBLIC_BYTES)

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValidationError):
                    MLKEMPublicKey(public_backend(invalid_value))

        backend                              = public_backend()
        backend.public_bytes_raw.side_effect = (VALID_PUBLIC_BYTES, ZERO_PUBLIC_BYTES)
        public_key                           = MLKEMPublicKey(backend)

        with self.assertRaises(ValidationError):
            _ = public_key.public_bytes

    @mock.patch('src.common.crypto.algorithms.ml_kem.MLKEM1024.encapsulate')
    def test_encapsulation_delegates_the_wrapped_backend_key(self, mock_encapsulate: MagicMock) -> None:
        """Forward the original cryptography key and return its typed result unchanged."""
        backend    = public_backend()
        public_key = MLKEMPublicKey(backend)
        shared_key = MLKEMSharedKey(SHARED_KEY_BYTES)
        ciphertext = MLKEMCiphertextBytes(VALID_CIPHERTEXT)
        expected   = (shared_key, ciphertext)

        mock_encapsulate.return_value = expected

        result = public_key.encapsulate()

        self.assertIs(result, expected)
        mock_encapsulate.assert_called_once_with(backend)


class TestMLKEMPrivateKey(unittest.TestCase):
    """Test ML-KEM private-key generation, import, validation, and decapsulation."""

    @mock.patch('src.common.crypto.algorithms.ml_kem.MLKEM1024.generate_private_key')
    def test_generate_wraps_the_generated_backend_key(self, mock_generate: MagicMock) -> None:
        """Wrap exactly the private key returned by the ML-KEM implementation."""
        backend                    = private_backend()
        mock_generate.return_value = backend

        private_key = MLKEMPrivateKey.generate()

        self.assertIs(type(private_key), MLKEMPrivateKey)
        self.assertEqual(private_key.private_bytes, VALID_PRIVATE_BYTES)
        mock_generate.assert_called_once_with()

    def test_private_seed_round_trips_and_derives_a_typed_public_key(self) -> None:
        """Import deterministic seed material and expose its corresponding public key."""
        expected_backend = MLKEM1024PrivateKey.from_seed_bytes(VALID_PRIVATE_BYTES)
        private_key      = MLKEMPrivateKey.from_private_bytes(VALID_PRIVATE_BYTES)
        public_key       = private_key.public_key

        self.assertIs(type(private_key),            MLKEMPrivateKey)
        self.assertIs(type(public_key),             MLKEMPublicKey)
        self.assertEqual(private_key.private_bytes, VALID_PRIVATE_BYTES)
        self.assertEqual(public_key.public_bytes,   expected_backend.public_key().public_bytes_raw())

    @mock.patch('src.common.crypto.keys.keys_asymmetric_hybrid_mlkem.MLKEM1024PrivateKey')
    def test_from_private_bytes_rejects_invalid_material_before_backend_import(self, mock_private_type: MagicMock) -> None:
        """Validate serialized private seed material before passing it to cryptography."""
        invalid_values = (unchecked('a' * CryptoVarLength.ML_KEM_PRIVATE_KEY),
                          TOO_SHORT_PRIVATE_BYTES,
                          TOO_LONG_PRIVATE_BYTES,
                          ZERO_PRIVATE_BYTES)

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValidationError):
                    MLKEMPrivateKey.from_private_bytes(invalid_value)

        mock_private_type.from_seed_bytes.assert_not_called()

    def test_constructor_and_property_reject_invalid_backend_private_material(self) -> None:
        """Validate backend seed output during both construction and later serialization."""
        invalid_values = (unchecked('a' * CryptoVarLength.ML_KEM_PRIVATE_KEY),
                          TOO_SHORT_PRIVATE_BYTES,
                          TOO_LONG_PRIVATE_BYTES,
                          ZERO_PRIVATE_BYTES)

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValidationError):
                    MLKEMPrivateKey(private_backend(invalid_value))

        backend                               = private_backend()
        backend.private_bytes_raw.side_effect = (VALID_PRIVATE_BYTES, ZERO_PRIVATE_BYTES)
        private_key                           = MLKEMPrivateKey(backend)

        with self.assertRaises(ValidationError):
            _ = private_key.private_bytes

    @mock.patch('src.common.crypto.algorithms.ml_kem.MLKEM1024.decapsulate')
    def test_decapsulation_delegates_the_wrapped_key_and_ciphertext(self, mock_decapsulate: MagicMock) -> None:
        """Forward typed inputs to ML-KEM and return the shared key unchanged."""
        backend     = private_backend()
        private_key = MLKEMPrivateKey(backend)
        ciphertext  = MLKEMCiphertextBytes(VALID_CIPHERTEXT)
        shared_key  = MLKEMSharedKey(SHARED_KEY_BYTES)

        mock_decapsulate.return_value = shared_key

        result = private_key.decapsulate(ciphertext)

        self.assertIs(result, shared_key)
        mock_decapsulate.assert_called_once_with(backend, ciphertext)

    def test_real_encapsulation_and_decapsulation_recover_the_same_shared_key(self) -> None:
        """Exercise the wrapper boundary with a real ML-KEM-1024 key exchange."""
        private_key = MLKEMPrivateKey.generate()

        encapsulated_key, ciphertext = private_key.public_key.encapsulate()
        decapsulated_key = private_key.decapsulate(ciphertext)

        self.assertIs(type(encapsulated_key), MLKEMSharedKey)
        self.assertIs(type(ciphertext),       MLKEMCiphertextBytes)
        self.assertIs(type(decapsulated_key), MLKEMSharedKey)
        self.assertEqual(encapsulated_key.raw_bytes, decapsulated_key.raw_bytes)
        self.assertEqual(len(ciphertext.raw_bytes), CryptoVarLength.ML_KEM_CIPHERTEXT)


if __name__ == '__main__':
    unittest.main(exit=False)
