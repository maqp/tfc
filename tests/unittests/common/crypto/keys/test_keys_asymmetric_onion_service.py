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
import hashlib
import os
import pickle
import unittest

from typing import Any
from unittest import mock
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from nacl.bindings import crypto_sign_seed_keypair

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
    OnionServicePublicKey,
)
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KeyLength


PRIVATE_KEY_BYTES = b'\x01' * KeyLength.ONION_SERVICE_PRIVATE_KEY
OTHER_PRIVATE_KEY = b'\x02' * KeyLength.ONION_SERVICE_PRIVATE_KEY
PUBLIC_KEY_BYTES  = bytes.fromhex('8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c')
ONION_ADDRESS     = 'rkeohxlubhyzl7ks3mwtzos5olfgocn7dwkbeg7toseadnapn5optfad'
BUFFER_KEY_BYTES  = b'b' * KeyLength.SYMMETRIC_KEY


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


def public_key(private_key_bytes: bytes = PRIVATE_KEY_BYTES) -> Ed25519PublicKey:
    """Derive deterministic Ed25519 public-key material for a test role."""
    return Ed25519PrivateKey.from_private_bytes(private_key_bytes).public_key()


class TestOnionServicePublicKey(unittest.TestCase):
    """Test common Onion Service public-key validation and representations."""

    def test_every_public_key_role_exposes_the_known_v3_onion_vector(self) -> None:
        """Preserve the Ed25519 key and its v3 Onion-address encodings."""
        for key_type in (OnionServicePublicKey, OnionPublicKeyProfile, OnionPublicKeyContact):
            with self.subTest(key_type=key_type.__name__):
                ed_public_key = public_key()
                key           = key_type(ed_public_key)

                self.assertIs(       key.ed_25519_pub_key, ed_public_key)
                self.assertEqual(    key.public_bytes_raw, PUBLIC_KEY_BYTES)
                self.assertEqual(    key.onion_address,    ONION_ADDRESS)
                self.assertEqual(    key.short_address,    ONION_ADDRESS[:FieldLength.ONION_ADDRESS_TRUNC])
                self.assertEqual(    key.serialize(),      ONION_ADDRESS.encode())
                self.assertEqual(len(key.serialize()),     FieldLength.ONION_ADDRESS)

    def test_equality_and_hash_preserve_public_key_roles(self) -> None:
        """Keep profile and contact role wrappers distinct even for the same key bytes."""
        profile   = OnionPublicKeyProfile(public_key())
        contact   = OnionPublicKeyContact(public_key())
        different = OnionPublicKeyProfile(public_key(OTHER_PRIVATE_KEY))

        self.assertNotEqual(profile, contact)
        self.assertNotEqual(profile, different)
        self.assertNotEqual(profile, PUBLIC_KEY_BYTES)
        self.assertEqual(len({profile, contact, different}), 3)

    def test_constructor_and_public_material_validation_reject_invalid_values(self) -> None:
        """Accept only nonzero, exactly sized Ed25519 public-key objects."""
        for invalid_value in (PUBLIC_KEY_BYTES, object(), Ed25519PrivateKey.from_private_bytes(PRIVATE_KEY_BYTES)):
            with self.subTest(invalid_type=type(invalid_value).__name__):
                with self.assertRaises(ValidationError) as context:
                    OnionPublicKeyProfile(unchecked(invalid_value))

                self.assertEqual(str(context.exception),
                                 "Expected <class 'Ed25519PublicKey'>, "
                                 f"but type of 'public_key' was <class '{type(invalid_value).__qualname__}'>")

        invalid_public_bytes = (unchecked('a' * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY),
                                b'a' * (CryptoVarLength.ONION_SERVICE_PUBLIC_KEY - 1),
                                b'a' * (CryptoVarLength.ONION_SERVICE_PUBLIC_KEY + 1),
                                bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY))
        for invalid_bytes in invalid_public_bytes:
            with self.subTest(invalid_bytes=invalid_bytes):
                with self.assertRaises(ValidationError):
                    OnionServicePublicKey.validate_public_bytes(invalid_bytes)

        with self.assertRaises(ValidationError):
            OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(
                bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)))

    def test_public_key_roles_round_trip_through_pickle(self) -> None:
        """Keep role and public material intact across multiprocessing serialization."""
        for key_type in (OnionServicePublicKey, OnionPublicKeyProfile, OnionPublicKeyContact):
            with self.subTest(key_type=key_type.__name__):
                original = key_type(public_key())
                restored = pickle.loads(pickle.dumps(original))

                self.assertIs(type(restored), key_type)
                self.assertEqual(restored, original)
                self.assertEqual(restored.public_bytes_raw, PUBLIC_KEY_BYTES)


class TestOnionPublicKeyProfile(unittest.TestCase):
    """Test profile-key construction from local private material and addresses."""

    def test_private_key_derives_the_role_specific_profile_public_key(self) -> None:
        """Derive the profile identity from its Onion Service private key."""
        private_key = OnionServicePrivateKey(PRIVATE_KEY_BYTES)

        profile_key = OnionPublicKeyProfile.from_private_key(private_key)

        self.assertIs(type(profile_key), OnionPublicKeyProfile)
        self.assertEqual(profile_key.public_bytes_raw, PUBLIC_KEY_BYTES)
        self.assertEqual(profile_key.onion_address, ONION_ADDRESS)

    def test_private_key_factory_rejects_other_types(self) -> None:
        """Reject public material and arbitrary objects passed as private keys."""
        for invalid_value in (public_key(), PRIVATE_KEY_BYTES, object()):
            with self.subTest(invalid_type=type(invalid_value).__name__):
                with self.assertRaisesRegex(ValidationError,
                                            '^Profile private key had an invalid type\\.$'):
                    OnionPublicKeyProfile.from_private_key(unchecked(invalid_value))

    def test_valid_onion_address_round_trips_to_the_profile_key(self) -> None:
        """Decode a validated local Onion Address into its profile public key."""
        profile_key = OnionPublicKeyProfile.from_onion_address(ONION_ADDRESS)

        self.assertIs(type(profile_key), OnionPublicKeyProfile)
        self.assertEqual(profile_key.public_bytes_raw, PUBLIC_KEY_BYTES)
        self.assertEqual(profile_key.onion_address, ONION_ADDRESS)

    def test_onion_address_factory_rejects_invalid_addresses(self) -> None:
        """Validate local profile addresses before decoding their public keys."""
        corrupted_address = ('a' if ONION_ADDRESS[0] != 'a' else 'b') + ONION_ADDRESS[1:]

        with self.assertRaises(CheckInputError):
            OnionPublicKeyProfile.from_onion_address(corrupted_address)


class TestOnionPublicKeyContact(unittest.TestCase):
    """Test contact-key construction from externally supplied Onion Addresses."""

    def test_valid_text_and_byte_addresses_round_trip_to_the_contact_key(self) -> None:
        """Decode validated account representations back into the embedded Ed25519 key."""
        from_text  = OnionPublicKeyContact.from_onion_address(ONION_ADDRESS)
        from_bytes = OnionPublicKeyContact.from_onion_address_bytes(ONION_ADDRESS.encode())

        self.assertEqual(from_text,                  from_bytes)
        self.assertEqual(from_text.public_bytes_raw, PUBLIC_KEY_BYTES)
        self.assertEqual(from_text.onion_address,    ONION_ADDRESS)

    def test_invalid_address_is_rejected_unless_validation_is_explicitly_bypassed(self) -> None:
        """Validate external accounts while retaining the deliberate trusted-input escape hatch."""
        corrupted_address = ('a' if ONION_ADDRESS[0] != 'a' else 'b') + ONION_ADDRESS[1:]

        with self.assertRaises(CheckInputError):
            OnionPublicKeyContact.from_onion_address(corrupted_address)
        with self.assertRaises(ValidationError):
            OnionPublicKeyContact.from_onion_address(ONION_ADDRESS.upper())

        unchecked_contact = OnionPublicKeyContact.from_onion_address(corrupted_address, DO_NOT_VALIDATE=True)
        self.assertIs(type(unchecked_contact), OnionPublicKeyContact)
        self.assertNotEqual(unchecked_contact.public_bytes_raw, PUBLIC_KEY_BYTES)

    def test_address_bytes_must_be_utf8(self) -> None:
        """Reject byte representations that cannot be decoded into an Onion Address."""
        with self.assertRaises(UnicodeDecodeError):
            OnionPublicKeyContact.from_onion_address_bytes(b'\xff' * FieldLength.ONION_ADDRESS)

    def test_relay_buffer_subdirectory_is_a_keyed_blake2_digest(self) -> None:
        """Derive the stable opaque Relay cache directory from contact and buffer keys."""
        contact    = OnionPublicKeyContact(public_key())
        buffer_key = BufferKey(BUFFER_KEY_BYTES)
        profile    = OnionPublicKeyProfile(public_key())
        expected   = hashlib.blake2b(profile.public_bytes_raw + PUBLIC_KEY_BYTES,
                                     key         = BUFFER_KEY_BYTES,
                                     digest_size = CryptoVarLength.BLAKE2_DIGEST).hexdigest()

        self.assertEqual(contact.derive_relay_buffer_sub_dir(buffer_key, profile), expected)
        self.assertEqual(len(expected), 2 * CryptoVarLength.BLAKE2_DIGEST)


class TestOnionServicePrivateKey(unittest.TestCase):
    """Test profile Onion Service private-key construction and exports."""

    def test_explicit_private_key_exposes_the_known_profile_vector(self) -> None:
        """Preserve seed bytes and derive the expected strongly typed profile public key."""
        private_key = OnionServicePrivateKey(PRIVATE_KEY_BYTES)

        self.assertIs(type(private_key.onion_pub_key),                 OnionPublicKeyProfile)
        self.assertEqual(  private_key.raw_private_bytes,              PRIVATE_KEY_BYTES)
        self.assertEqual(  private_key.onion_pub_key.public_bytes_raw, PUBLIC_KEY_BYTES)
        self.assertEqual(  private_key.onion_addr,                     ONION_ADDRESS)
        self.assertEqual(  private_key.short_addr,                     ONION_ADDRESS[:FieldLength.ONION_ADDRESS_TRUNC])

    @mock.patch('src.common.crypto.keys.keys_asymmetric_onion_service.csprng', return_value=PRIVATE_KEY_BYTES)
    def test_missing_private_key_material_is_generated(self, mock_csprng: MagicMock) -> None:
        """Generate one correctly sized seed only when no explicit key is supplied."""
        private_key = OnionServicePrivateKey()

        self.assertEqual(private_key.raw_private_bytes, PRIVATE_KEY_BYTES)
        mock_csprng.assert_called_once_with(KeyLength.ONION_SERVICE_PRIVATE_KEY)

    def test_invalid_private_key_material_is_rejected_with_context(self) -> None:
        """Reject non-bytes, wrong lengths, and the all-zero private seed."""
        invalid_values = (unchecked('a' * KeyLength.ONION_SERVICE_PRIVATE_KEY),
                          b'a' * (KeyLength.ONION_SERVICE_PRIVATE_KEY - 1),
                          b'a' * (KeyLength.ONION_SERVICE_PRIVATE_KEY + 1),
                          bytes(KeyLength.ONION_SERVICE_PRIVATE_KEY))

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaisesRegex(ValidationError,
                                            "^The private key of user's Onion Service failed validation:"):
                    OnionServicePrivateKey(invalid_value)

    @mock.patch('src.common.crypto.keys.keys_asymmetric_onion_service.Ed25519PrivateKey')
    def test_derived_all_zero_public_key_is_rejected_with_context(self, mock_private_type: MagicMock) -> None:
        """Fail closed if the Ed25519 backend ever derives invalid public material."""
        mock_private_type.from_private_bytes.return_value.public_key.return_value \
            .public_bytes_raw.return_value = bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)

        with self.assertRaisesRegex(ValidationError,
                                    "^The public key of user's Onion Service failed validation:"):
            OnionServicePrivateKey.validate_key_bytes(PRIVATE_KEY_BYTES)

    def test_private_key_round_trips_through_pickle(self) -> None:
        """Keep the seed and derived profile identity intact across process serialization."""
        original = OnionServicePrivateKey(PRIVATE_KEY_BYTES)
        restored = pickle.loads(pickle.dumps(original))

        self.assertIs(type(restored),                  OnionServicePrivateKey)
        self.assertEqual(  restored.raw_private_bytes, original.raw_private_bytes)
        self.assertEqual(  restored.onion_pub_key,     original.onion_pub_key)

    def test_expansion_against_tor_reference_python2_code(self) -> None:
        """\
        This test compares TFC's expansion of a random Ed25519 seed against
        a Python 3 port of Tor's internal testing code:
        https://github.com/torproject/tor/blob/8e84968ffbf6d284e8a877ddcde6ded40b3f5681/src/test/ed25519_exts_ref.py#L48
        """
        b = 256

        # noinspection pep8-naming
        def H(m: bytes) -> bytes:
            """Hash the Ed25519 seed into scalar source bytes and a nonce prefix."""
            return hashlib.sha512(m).digest()

        def bit(h: bytes, i: int) -> int:
            """Read bit `i` from Tor's little-endian byte representation."""
            return (h[i // 8] >> (i % 8)) & 1

        def encodeint(y: int) -> bytes:
            """Encode a 256-bit scalar as 32 little-endian bytes for Tor."""
            return bytes((y >> i) & 255 for i in range(0, b, 8))

        # noinspection pep8-naming
        def expandSK(sk: bytes) -> bytes:
            """Expand an Ed25519 seed into Tor's clamped scalar and nonce prefix."""
            h = H(sk)
            a = 2 ** (b - 2) + sum(2 ** i * bit(h, i) for i in range(3, b - 2))
            k = b''.join(bytes([h[i]]) for i in range(b // 8, b // 4))
            self.assertEqual(len(k), 32)
            return encodeint(a) + k

        private_key_bytes  = os.urandom(KeyLength.ONION_SERVICE_PRIVATE_KEY)
        private_key        = OnionServicePrivateKey(private_key_bytes)
        expanded_private   = private_key.stem_compatible_expanded_private_key
        reference_expanded = expandSK(private_key_bytes)
        actual_expanded    = base64.b64decode(expanded_private)
        pynacl_public, _   = crypto_sign_seed_keypair(private_key_bytes)

        self.assertEqual(len(expanded_private), 88)
        self.assertEqual(len(actual_expanded), 2 * KeyLength.ONION_SERVICE_PRIVATE_KEY)
        self.assertEqual(    actual_expanded,  reference_expanded)
        self.assertEqual(private_key.onion_pub_key.public_bytes_raw, pynacl_public)


if __name__ == '__main__':
    unittest.main(exit=False)
