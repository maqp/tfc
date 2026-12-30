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

from unittest import mock
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.hybrid_key_exchange import (
    derive_hybrid_subkeys,
    HybridPublicKey,
    HybridSubkeys,
    user_uses_ml_kem_public_key,
)
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser, MLKEMSharedKey, X448SharedKey
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DomainSeparator, FieldLength, KeyLength, MLKEMKeyMaterialType


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

X448_PUBLIC_BYTES          = X448PrivateKey.from_private_bytes(b'x' * KeyLength.X448_PRIVATE_KEY).public_key().public_bytes_raw()
ML_KEM_PUBLIC_MATERIAL     = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + b'm' * CryptoVarLength.ML_KEM_PUBLIC_KEY
ML_KEM_CIPHERTEXT_MATERIAL = bytes(MLKEMKeyMaterialType.CIPHERTEXT) + b'c' * CryptoVarLength.ML_KEM_CIPHERTEXT
HYBRID_PUBLIC_KEY          = ML_KEM_PUBLIC_MATERIAL[:1] + X448_PUBLIC_BYTES + ML_KEM_PUBLIC_MATERIAL[1:]

USER_ONION_KEY    = b'u' * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
CONTACT_ONION_KEY = b'v' * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
X448_SHARED_KEY   = X448SharedKey( b'x' * KeyLength.SYMMETRIC_KEY)
ML_KEM_SHARED_KEY = MLKEMSharedKey(b'm' * KeyLength.SYMMETRIC_KEY)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Hybrid Public Key Encoding                         │
# └───────────────────────────────────────────────────────────────────────────┘

class TestHybridPublicKeyEncoding(unittest.TestCase):
    """Test validated serialization of manually transferred hybrid public keys."""

    def test_split_returns_bound_x448_and_ml_kem_parts(self) -> None:
        """Recover each key component without losing the ML-KEM type tag."""
        parts = HybridPublicKey.from_bytes(HYBRID_PUBLIC_KEY)

        self.assertIsInstance(parts, HybridPublicKey)
        self.assertEqual(     parts.x448_public_key.x448_public_key.public_bytes_raw(), X448_PUBLIC_BYTES)
        self.assertIs(parts.ml_kem_type, MLKEMKeyMaterialType.PUBLIC_KEY)
        self.assertEqual(parts.ml_kem_value, ML_KEM_PUBLIC_MATERIAL[1:])

    def test_split_rejects_wrong_hybrid_key_length(self) -> None:
        """Reject truncated and extended hybrid public keys before parsing fields."""
        for invalid_key in (HYBRID_PUBLIC_KEY[:-1], HYBRID_PUBLIC_KEY + b'x'):
            with self.subTest(length=len(invalid_key)):
                with self.assertRaisesRegex(RuntimeError, 'Invalid public key length'):
                    HybridPublicKey.from_bytes(invalid_key)

    def test_split_rejects_invalid_ml_kem_material(self) -> None:
        """Reject unknown type tags and an all-zero ML-KEM value."""
        invalid_keys = (b'?' + HYBRID_PUBLIC_KEY[1:],
                        bytes(MLKEMKeyMaterialType.PUBLIC_KEY)
                        + X448_PUBLIC_BYTES
                        + bytes(CryptoVarLength.ML_KEM_PUBLIC_KEY))

        for invalid_key in invalid_keys:
            with self.subTest(tag=invalid_key[:1]):
                with self.assertRaises(ValidationError):
                    HybridPublicKey.from_bytes(invalid_key)

    def test_serialization_places_x448_bytes_after_the_ml_kem_tag(self) -> None:
        """Serialize both ML-KEM types in the existing field order."""
        x448_public_key = X448PubKey(X448PrivateKey.from_private_bytes(
            b'x' * KeyLength.X448_PRIVATE_KEY).public_key())

        for material in (ML_KEM_PUBLIC_MATERIAL, ML_KEM_CIPHERTEXT_MATERIAL):
            with self.subTest(tag=material[:1]):
                public_key = HybridPublicKey(x448_public_key = x448_public_key,
                                             ml_kem_type     = MLKEMKeyMaterialType(material[:1]),
                                             ml_kem_value    = material[1:])
                serialized = public_key.serialize()

                self.assertEqual(serialized, material[:1] + X448_PUBLIC_BYTES + material[1:])
                self.assertEqual(HybridPublicKey.from_bytes(serialized), public_key)

    def test_serialization_rejects_invalid_ml_kem_material(self) -> None:
        """Validate ML-KEM material before exposing a serialized hybrid key."""
        x448_public_key = X448PubKey(X448PrivateKey.from_private_bytes(
            b'x' * KeyLength.X448_PRIVATE_KEY).public_key())

        with self.assertRaises(ValidationError):
            HybridPublicKey(x448_public_key = x448_public_key,
                            ml_kem_type     = MLKEMKeyMaterialType.PUBLIC_KEY,
                            ml_kem_value    = ML_KEM_PUBLIC_MATERIAL[1:-1])


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Hybrid Role Selection                           │
# └───────────────────────────────────────────────────────────────────────────┘

class TestHybridRoleSelection(unittest.TestCase):
    """Test deterministic and complementary ML-KEM role selection."""

    @mock.patch('src.common.crypto.hybrid_key_exchange.blake2b', return_value=b'\x00')
    def test_even_digest_assigns_public_key_to_lexicographically_smaller_identity(self,
                                                                                  mock_blake2b: MagicMock,
                                                                                  ) -> None:
        """Assign opposite roles to the endpoints using their sorted Onion identities."""
        self.assertTrue( user_uses_ml_kem_public_key(USER_ONION_KEY,    CONTACT_ONION_KEY))
        self.assertFalse(user_uses_ml_kem_public_key(CONTACT_ONION_KEY, USER_ONION_KEY))

        expected_pair = USER_ONION_KEY + CONTACT_ONION_KEY
        mock_blake2b.assert_called_with(expected_pair,
                                       person      = DomainSeparator.HYBRID_KEX_ROLE,
                                       digest_size = FieldLength.ENCODED_BOOLEAN)

    @mock.patch('src.common.crypto.hybrid_key_exchange.blake2b', return_value=b'\x01')
    def test_odd_digest_assigns_public_key_to_lexicographically_larger_identity(self,
                                                                                _mock_blake2b: MagicMock,
                                                                                ) -> None:
        """Invert both endpoint roles when the shared role bit changes."""
        self.assertFalse(user_uses_ml_kem_public_key(USER_ONION_KEY,    CONTACT_ONION_KEY))
        self.assertTrue( user_uses_ml_kem_public_key(CONTACT_ONION_KEY, USER_ONION_KEY))

    def test_role_selection_rejects_invalid_onion_public_keys(self) -> None:
        """Require nonzero Onion Service public keys for both identities."""
        invalid_keys = (b'',
                        b'x' * (CryptoVarLength.ONION_SERVICE_PUBLIC_KEY - 1),
                        bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY))

        for invalid_key in invalid_keys:
            with self.subTest(side='user', invalid_key=invalid_key):
                with self.assertRaises(ValidationError):
                    user_uses_ml_kem_public_key(invalid_key, CONTACT_ONION_KEY)
            with self.subTest(side='contact', invalid_key=invalid_key):
                with self.assertRaises(ValidationError):
                    user_uses_ml_kem_public_key(USER_ONION_KEY, invalid_key)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Hybrid Subkey Derivation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestHybridSubkeyDerivation(unittest.TestCase):
    """Test the hybrid KDF's direction, types, separation, and collision guard."""

    def test_both_endpoints_derive_matching_directional_keys_and_fingerprints(self) -> None:
        """Bind every derived value to its direction while preserving peer agreement."""
        user    = derive_hybrid_subkeys(X448_SHARED_KEY, ML_KEM_SHARED_KEY, USER_ONION_KEY, CONTACT_ONION_KEY)
        contact = derive_hybrid_subkeys(X448_SHARED_KEY, ML_KEM_SHARED_KEY, CONTACT_ONION_KEY, USER_ONION_KEY)

        self.assertIsInstance(user, HybridSubkeys)
        self.assertIsInstance(user.tx_header_key,  HeaderKeyUser)
        self.assertIsInstance(user.rx_header_key,  HeaderKeyContact)
        self.assertIsInstance(user.tx_message_key, MessageKeyUser)
        self.assertIsInstance(user.rx_message_key, MessageKeyContact)
        self.assertIsInstance(user.tx_fingerprint, FingerprintUser)
        self.assertIsInstance(user.rx_fingerprint, FingerprintContact)

        self.assertEqual(user.tx_header_key.raw_bytes,   contact.rx_header_key.raw_bytes)
        self.assertEqual(user.rx_header_key.raw_bytes,   contact.tx_header_key.raw_bytes)
        self.assertEqual(user.tx_message_key.raw_bytes,  contact.rx_message_key.raw_bytes)
        self.assertEqual(user.rx_message_key.raw_bytes,  contact.tx_message_key.raw_bytes)
        self.assertEqual(user.tx_fingerprint.to_bytes(), contact.rx_fingerprint.to_bytes())
        self.assertEqual(user.rx_fingerprint.to_bytes(), contact.tx_fingerprint.to_bytes())

        user_values = (user.tx_header_key.raw_bytes,
                       user.rx_header_key.raw_bytes,
                       user.tx_message_key.raw_bytes,
                       user.rx_message_key.raw_bytes,
                       user.tx_fingerprint.to_bytes(),
                       user.rx_fingerprint.to_bytes())
        self.assertEqual(len(set(user_values)), len(user_values))

    @mock.patch('src.common.crypto.hybrid_key_exchange.blake2b', return_value=b'k' * KeyLength.SYMMETRIC_KEY)
    def test_duplicate_derived_values_raise_critical_error(self, _mock_blake2b: MagicMock) -> None:
        """Fail closed if domain separation ever produces colliding key material."""
        with self.assertRaises(SystemExit):
            derive_hybrid_subkeys(X448_SHARED_KEY,
                                 ML_KEM_SHARED_KEY,
                                 USER_ONION_KEY,
                                 CONTACT_ONION_KEY)


if __name__ == '__main__':
    unittest.main()
