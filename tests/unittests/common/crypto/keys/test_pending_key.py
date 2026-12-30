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

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KeyLength, MLKEMKeyMaterialType, PublicKeyEncoding
from src.common.utils.encoding import b58encode


PROFILE = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x91' * 32))
REMOTE  = OnionServicePrivateKey(b'\x92' * 32).onion_addr

BASE32 = bytes(PublicKeyEncoding.BASE32)
BASE58 = bytes(PublicKeyEncoding.BASE58)

ML_KEM_KEY_MATERIAL = (bytes(MLKEMKeyMaterialType.PUBLIC_KEY)
                       + b'\x01' * CryptoVarLength.ML_KEM_PUBLIC_KEY)
X448_PRIVATE_KEY     = b'\x02' * KeyLength.X448_PRIVATE_KEY
ML_KEM_PRIVATE_KEY   = b'\x03' * CryptoVarLength.ML_KEM_PRIVATE_KEY
ML_KEM_SHARED_SECRET = b'\x04' * KeyLength.SYMMETRIC_KEY
X448_PUBLIC_KEY_TEXT = b58encode(b'\x05' * CryptoVarLength.X448_PUBLIC_KEY, public_key=True)


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


def received_key(*, is_new_key_exchange: bool = True) -> PendingKey:
    """Create deterministic received hybrid public-key material."""
    return PendingKey.from_hybrid_public_key(REMOTE,
                                             X448_PUBLIC_KEY_TEXT,
                                             ML_KEM_KEY_MATERIAL,
                                             PROFILE,
                                             is_new_key_exchange)


def partial_key(public_key_input : str   = 'abc',
                encoding         : bytes = BASE32,
                ) -> PendingKey:
    """Create deterministic unfinished manual public-key input."""
    return PendingKey.from_partial_public_key(REMOTE,
                                              public_key_input,
                                              encoding,
                                              PROFILE)


def local_key(*,
              public_key_input               : str   = 'def',
              encoding                       : bytes = BASE32,
              ml_kem_shared_secret           : bytes = ML_KEM_SHARED_SECRET,
              use_user_pubkey_and_contact_ct : bool  = False,
              is_new_key_exchange            : bool  = False,
              ) -> PendingKey:
    """Create deterministic resumable local hybrid-exchange state."""
    return PendingKey.from_local_hybrid_state(
        address= REMOTE,
        public_key_text                = public_key_input,
        encoding                       = encoding,
        x448_private_key               = X448_PRIVATE_KEY,
        ml_kem_private_key             = ML_KEM_PRIVATE_KEY,
        local_ml_kem_key_material      = ML_KEM_KEY_MATERIAL,
        use_user_pubkey_and_contact_ct = use_user_pubkey_and_contact_ct,
        profile_pub_key                = PROFILE,
        ml_kem_shared_secret           = ml_kem_shared_secret,
        is_new_key_exchange            = is_new_key_exchange)


class TestPendingKeyConstruction(unittest.TestCase):
    """Test the three valid pending hybrid-exchange states."""

    def test_received_material_exposes_one_complete_hybrid_public_key(self) -> None:
        """Keep parsed X448 and ML-KEM material together in the received state."""
        pending = received_key(is_new_key_exchange=False)

        self.assertIs(   pending.record_state,              PendingKeyState.RECEIVED_PUBLIC_KEY)
        self.assertEqual(pending.address, REMOTE)
        self.assertEqual(pending.profile_pub_key,           PROFILE)
        self.assertEqual(pending.x448_public_key,           X448_PUBLIC_KEY_TEXT)
        self.assertEqual(pending.ml_kem_key_material,       ML_KEM_KEY_MATERIAL)
        self.assertEqual(pending.public_key_input,          '')
        self.assertEqual(pending.x448_private_key,          b'')
        self.assertEqual(pending.ml_kem_private_key,        b'')
        self.assertEqual(pending.local_ml_kem_key_material, b'')
        self.assertEqual(pending.ml_kem_shared_secret,      b'')
        self.assertTrue (pending.use_user_pubkey_and_contact_ct)
        self.assertFalse(pending.is_new_key_exchange)
        self.assertFalse(pending.is_local_hybrid_state)

    def test_manual_input_remains_unparsed_for_each_supported_encoding(self) -> None:
        """Do not assign an X448 identity to incomplete hybrid-key text."""
        cases = ((BASE32, 'abc234'),
                 (BASE58, X448_PUBLIC_KEY_TEXT))

        for encoding, public_key_input in cases:
            with self.subTest(encoding=encoding):
                pending = partial_key(public_key_input, encoding)

                self.assertIs(   pending.record_state,        PendingKeyState.PUBLIC_KEY_INPUT)
                self.assertEqual(pending.public_key_input,    public_key_input)
                self.assertEqual(pending.encoding,            encoding)
                self.assertEqual(pending.x448_public_key,     '')
                self.assertEqual(pending.ml_kem_key_material, b'')
                self.assertFalse(pending.is_local_hybrid_state)

    def test_local_state_retains_every_value_needed_to_resume(self) -> None:
        """Preserve private material, role selection, input, and rotation intent."""
        pending = local_key()

        self.assertIs(   pending.record_state,              PendingKeyState.LOCAL_EXCHANGE)
        self.assertEqual(pending.public_key_input,          'def')
        self.assertEqual(pending.encoding,                  BASE32)
        self.assertEqual(pending.x448_public_key,           '')
        self.assertEqual(pending.x448_private_key,          X448_PRIVATE_KEY)
        self.assertEqual(pending.ml_kem_private_key,        ML_KEM_PRIVATE_KEY)
        self.assertEqual(pending.local_ml_kem_key_material, ML_KEM_KEY_MATERIAL)
        self.assertEqual(pending.ml_kem_shared_secret,      ML_KEM_SHARED_SECRET)
        self.assertFalse(pending.use_user_pubkey_and_contact_ct)
        self.assertFalse(pending.is_new_key_exchange)
        self.assertTrue (pending.is_local_hybrid_state)

    def test_updating_input_preserves_local_exchange_state(self) -> None:
        """Change only the unparsed input and its encoding during manual entry."""
        original = local_key()
        updated  = original.with_partial_public_key(X448_PUBLIC_KEY_TEXT, BASE58)

        self.assertEqual(updated.public_key_input,               X448_PUBLIC_KEY_TEXT)
        self.assertEqual(updated.encoding,                       BASE58)
        self.assertEqual(updated.x448_private_key,               original.x448_private_key)
        self.assertEqual(updated.ml_kem_private_key,             original.ml_kem_private_key)
        self.assertEqual(updated.local_ml_kem_key_material,      original.local_ml_kem_key_material)
        self.assertEqual(updated.ml_kem_shared_secret,           original.ml_kem_shared_secret)
        self.assertEqual(updated.use_user_pubkey_and_contact_ct, original.use_user_pubkey_and_contact_ct)
        self.assertEqual(updated.is_new_key_exchange,            original.is_new_key_exchange)

    def test_nonlocal_state_cannot_retain_updated_input(self) -> None:
        """Restrict resumable input updates to records carrying local private state."""
        with self.assertRaisesRegex(ValidationError, 'Only local hybrid state'):
            partial_key().with_partial_public_key('abcd', BASE32)

    def test_value_identity_pickle_and_conversation_identity_are_stable(self) -> None:
        """Preserve record and conversation identities across process serialization."""
        pending   = local_key()
        restored  = pickle.loads(pickle.dumps(pending))
        different = local_key(is_new_key_exchange=True)
        contact   = OnionPublicKeyContact.from_onion_address(REMOTE)

        self.assertEqual(   restored, pending)
        self.assertEqual(   hash(restored), hash(pending))
        self.assertNotEqual(pending, different)
        self.assertNotEqual(pending, object())
        self.assertEqual(   pending.conversation_id, WindowUID.for_profile_contact(PROFILE, contact))

        with self.assertRaises(AttributeError):
            unchecked(pending).address = REMOTE


class TestPendingKeySerialization(unittest.TestCase):
    """Test the stored byte layout and strict record decoding."""

    def test_each_state_has_an_exact_record_layout_and_round_trips(self) -> None:
        """Bind each state marker to its documented fixed-width payload."""
        received = received_key(is_new_key_exchange=False)
        partial  = partial_key()
        local    = local_key()

        common_received = (PROFILE.onion_address.encode('ascii') + REMOTE.encode('ascii') + bytes([PendingKeyState.RECEIVED_PUBLIC_KEY.value]) + b'\x00')
        common_partial  = (PROFILE.onion_address.encode('ascii') + REMOTE.encode('ascii') + bytes([PendingKeyState.PUBLIC_KEY_INPUT.value])    + b'\x01')
        common_local    = (PROFILE.onion_address.encode('ascii') + REMOTE.encode('ascii') + bytes([PendingKeyState.LOCAL_EXCHANGE.value])      + b'\x00')

        expected_received = (common_received
                             + X448_PUBLIC_KEY_TEXT.encode('ascii').ljust(CryptoVarLength.ENCODED_B58_PUB_KEY)
                             + ML_KEM_KEY_MATERIAL)
        expected_partial = (common_partial
                            + BASE32
                            + b'abc'.ljust(CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY))
        expected_local = (common_local
                          + BASE32
                          + b'def'.ljust(CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
                          + b'\x00'
                          + X448_PRIVATE_KEY
                          + ML_KEM_PRIVATE_KEY
                          + ML_KEM_KEY_MATERIAL
                          + ML_KEM_SHARED_SECRET)

        cases = ((received, expected_received),
                 (partial,  expected_partial),
                 (local,    expected_local))

        for pending, expected in cases:
            with self.subTest(state=pending.record_state):
                serialized = pending.serialize()

                self.assertEqual(serialized, expected)
                self.assertEqual(PendingKey.serialized_length(serialized), len(serialized))
                self.assertEqual(PendingKey.deserialize(serialized), pending)

    def test_absent_shared_secret_uses_zero_padding(self) -> None:
        """Round-trip an absent optional secret through its fixed-width field."""
        pending    = local_key(ml_kem_shared_secret=b'')
        serialized = pending.serialize()
        restored   = PendingKey.deserialize(serialized)

        self.assertEqual(serialized[-KeyLength.SYMMETRIC_KEY:], bytes(KeyLength.SYMMETRIC_KEY))
        self.assertEqual(restored.ml_kem_shared_secret, b'')

    def test_deserialize_rejects_truncated_and_trailing_records(self) -> None:
        """Require the complete length selected by the authenticated state marker."""
        serialized = received_key().serialize()

        with self.assertRaises(ValidationError):
            PendingKey.deserialize(serialized[:FieldLength.ONION_ADDRESS])
        with self.assertRaises(ValidationError):
            PendingKey.deserialize(serialized[:-1])
        with self.assertRaises(ValidationError):
            PendingKey.deserialize(serialized + b'\x00')

    def test_deserialize_rejects_corrupted_profile_and_address_fields(self) -> None:
        """Reject stored identities with invalid characters or non-ASCII text."""
        serialized     = received_key().serialize()
        address_offset = FieldLength.ONION_ADDRESS
        cases = ((bytes([0xff]) + serialized[1:], 'profile address'),
                 (serialized[:address_offset]
                  + bytes([0xff])
                  + serialized[address_offset + 1:], 'contact address'),
                 (serialized[:address_offset]
                  + REMOTE.upper().encode('ascii')
                  + serialized[address_offset + FieldLength.ONION_ADDRESS:], 'contact address'))

        for malformed, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                with self.assertRaisesRegex(ValidationError, expected_error):
                    PendingKey.deserialize(malformed)

    def test_deserialize_rejects_corrupted_key_text_and_encoding(self) -> None:
        """Validate decoded public-key text and encoding before constructing state."""
        received       = received_key().serialize()
        partial        = partial_key().serialize()
        payload_offset = (2 * FieldLength.ONION_ADDRESS
                          + FieldLength.ENCODED_BYTE
                          + FieldLength.ENCODED_BOOLEAN)

        malformed_received = (received[:payload_offset]
                              + bytes([0xff])
                              + received[payload_offset + 1:])
        malformed_partial_text = (partial[:payload_offset + FieldLength.ENCODED_BYTE]
                                  + bytes([0xff])
                                  + partial[payload_offset + FieldLength.ENCODED_BYTE + 1:])
        malformed_partial_encoding = (partial[:payload_offset]
                                      + b'\xff'
                                      + partial[payload_offset + FieldLength.ENCODED_BYTE:])

        cases = ((malformed_received,         'public key encoding'),
                 (malformed_partial_text,     'public key encoding'),
                 (malformed_partial_encoding, 'input encoding'))

        for malformed, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                with self.assertRaisesRegex(ValidationError, expected_error):
                    PendingKey.deserialize(malformed)

    def test_obsolete_and_unknown_state_markers_are_rejected(self) -> None:
        """Reject standalone X448 records and states outside the current model."""
        for state_marker in (b'\x00', b'\xff'):
            with self.subTest(state_marker=state_marker):
                serialized = (PROFILE.onion_address.encode('ascii')
                              + REMOTE.encode('ascii')
                              + state_marker
                              + b'\x01'
                              + b'1' * CryptoVarLength.ENCODED_B58_PUB_KEY)

                with self.assertRaisesRegex(ValidationError, 'record state'):
                    PendingKey.serialized_length(serialized)


class TestPendingKeyValidation(unittest.TestCase):
    """Check field types and which values are allowed at each exchange stage."""

    def test_constructor_requires_exact_domain_field_types(self) -> None:
        """Reject primitive substitutes for enum, identity, and Boolean fields."""
        base_arguments: dict[str, Any] = {
            'address'                        : REMOTE,
            'record_state'                   : PendingKeyState.PUBLIC_KEY_INPUT,
            'x448_public_key'                : '',
            'public_key_input'               : 'abc',
            'profile_pub_key'                : PROFILE,
            'use_user_pubkey_and_contact_ct' : True,
            'is_new_key_exchange'            : True,
        }
        cases = (('record_state',                   PendingKeyState.PUBLIC_KEY_INPUT.value),
                 ('profile_pub_key',                PROFILE.onion_address),
                 ('use_user_pubkey_and_contact_ct', 1),
                 ('is_new_key_exchange',            1))

        for field, invalid_value in cases:
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValidationError, field):
                    PendingKey(**(base_arguments | {field: invalid_value}))

    def test_address_requires_lowercase_onion_text(self) -> None:
        """Reject non-text, incorrect length, and invalid account characters."""
        cases = ((unchecked(REMOTE.encode()), 'address must be text'),
                 (REMOTE[:-1],                 'address length'),
                 (REMOTE.upper(),              'address character'))

        for address, expected_error in cases:
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValidationError, expected_error):
                    PendingKey.from_partial_public_key(address, 'abc', BASE32, PROFILE)

    def test_manual_input_cannot_contain_parsed_hybrid_fields(self) -> None:
        """Keep an input prefix as text until the complete hybrid key is parsed."""
        cases = ({'x448_public_key': X448_PUBLIC_KEY_TEXT},
                 {'ml_kem_key_material': ML_KEM_KEY_MATERIAL})

        for overrides in cases:
            with self.subTest(field=next(iter(overrides))):
                arguments: dict[str, Any] = {
                    'address'          : REMOTE,
                    'record_state'     : PendingKeyState.PUBLIC_KEY_INPUT,
                    'x448_public_key'  : '',
                    'public_key_input' : 'abc',
                    'profile_pub_key'  : PROFILE,
                    'encoding'         : BASE32,
                }
                arguments.update(overrides)

                with self.assertRaises(ValidationError):
                    PendingKey(**arguments)

    def test_received_material_cannot_contain_manual_or_private_state(self) -> None:
        """Accept only the two parsed public components in received state."""
        base_arguments: dict[str, Any] = {
            'address'             : REMOTE,
            'record_state'        : PendingKeyState.RECEIVED_PUBLIC_KEY,
            'x448_public_key'     : X448_PUBLIC_KEY_TEXT,
            'profile_pub_key'     : PROFILE,
            'ml_kem_key_material' : ML_KEM_KEY_MATERIAL,
        }
        cases = (('public_key_input',          'abc'),
                 ('x448_private_key',          X448_PRIVATE_KEY),
                 ('ml_kem_private_key',        ML_KEM_PRIVATE_KEY),
                 ('local_ml_kem_key_material', ML_KEM_KEY_MATERIAL),
                 ('ml_kem_shared_secret',      ML_KEM_SHARED_SECRET))

        for field, invalid_value in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    PendingKey(**(base_arguments | {field: invalid_value}))

    def test_received_ml_kem_material_must_be_typed_and_nonzero(self) -> None:
        """Reject malformed ML-KEM payload length, marker, and key material."""
        cases = (b'',
                 b'\xff' + ML_KEM_KEY_MATERIAL[1:],
                 bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + bytes(CryptoVarLength.ML_KEM_PUBLIC_KEY))

        for invalid_material in cases:
            with self.subTest(length=len(invalid_material), marker=invalid_material[:1]):
                with self.assertRaises(ValidationError):
                    PendingKey.from_hybrid_public_key(REMOTE,
                                                      X448_PUBLIC_KEY_TEXT,
                                                      invalid_material,
                                                      PROFILE)

    def test_x448_component_requires_valid_checksummed_public_key_text(self) -> None:
        """Reject invalid types, lengths, characters, spacing, checksum, and zero keys."""
        zero_key = b58encode(bytes(CryptoVarLength.X448_PUBLIC_KEY), public_key=True)
        cases = ((unchecked(b'111'), 'public key must be text'),
                 ('1' * (CryptoVarLength.ENCODED_B58_PUB_KEY + 1), 'public-key length'),
                 ('0',       'public-key character'),
                 (' 111',    'edge whitespace'),
                 ('111 ',    'edge whitespace'),
                 ('111',     'public-key encoding'),
                 (zero_key,  'failed validation'))

        for x448_public_key, expected_error in cases:
            with self.subTest(x448_public_key=x448_public_key):
                with self.assertRaisesRegex(ValidationError, expected_error):
                    PendingKey.from_hybrid_public_key(REMOTE,
                                                      x448_public_key,
                                                      ML_KEM_KEY_MATERIAL,
                                                      PROFILE)

    def test_manual_input_validates_encoding_length_characters_and_spacing(self) -> None:
        """Apply the selected alphabet and fixed storage capacity to unfinished text."""
        cases = ((unchecked(b'abc'), BASE32, 'public key must be text'),
                 ('abc', b'',     'exactly'),
                 ('abc', b'\xff', 'input encoding'),
                 ('a' * (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY + 1), BASE32, 'input length'),
                 ('!',    BASE32, 'input character'),
                 ('0',    BASE58, 'input character'),
                 (' abc', BASE32, 'edge whitespace'),
                 ('abc ', BASE32, 'edge whitespace'))

        for public_key_input, encoding, expected_error in cases:
            with self.subTest(encoding=encoding, public_key_input=public_key_input):
                with self.assertRaisesRegex(ValidationError, expected_error):
                    PendingKey.from_partial_public_key(REMOTE,
                                                       public_key_input,
                                                       encoding,
                                                       PROFILE)

    def test_local_state_validates_all_private_material(self) -> None:
        """Reject invalid X448, ML-KEM private, local public, and shared-secret values."""
        base_arguments: dict[str, Any] = {
            'address'                        : REMOTE,
            'public_key_text'                : 'abc',
            'encoding'                       : BASE32,
            'x448_private_key'               : X448_PRIVATE_KEY,
            'ml_kem_private_key'             : ML_KEM_PRIVATE_KEY,
            'local_ml_kem_key_material'      : ML_KEM_KEY_MATERIAL,
            'use_user_pubkey_and_contact_ct' : True,
            'profile_pub_key'                : PROFILE,
            'ml_kem_shared_secret'           : ML_KEM_SHARED_SECRET,
        }
        cases = (('x448_private_key',          bytes(KeyLength.X448_PRIVATE_KEY)),
                 ('ml_kem_private_key',        bytes(CryptoVarLength.ML_KEM_PRIVATE_KEY)),
                 ('local_ml_kem_key_material', b''),
                 ('ml_kem_shared_secret',      bytes(KeyLength.SYMMETRIC_KEY)))

        for field, invalid_value in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    PendingKey.from_local_hybrid_state(**(base_arguments | {field: invalid_value}))

        with self.assertRaisesRegex(ValidationError, 'must be empty'):
            PendingKey(address= REMOTE,
                       record_state              = PendingKeyState.LOCAL_EXCHANGE,
                       x448_public_key           = '',
                       public_key_input          = 'abc',
                       profile_pub_key           = PROFILE,
                       ml_kem_key_material       = ML_KEM_KEY_MATERIAL,
                       encoding                  = BASE32,
                       x448_private_key          = X448_PRIVATE_KEY,
                       ml_kem_private_key        = ML_KEM_PRIVATE_KEY,
                       local_ml_kem_key_material = ML_KEM_KEY_MATERIAL,
                       ml_kem_shared_secret      = ML_KEM_SHARED_SECRET)

    def test_internal_alphabet_selectors_fail_closed_for_unknown_encoding(self) -> None:
        """Keep the private selectors safe if called outside constructor validation."""
        validators = (PendingKey._partial_public_key_allowed_chars,
                      PendingKey._partial_public_key_max_length)

        for validator in validators:
            with self.subTest(validator=validator.__name__):
                with self.assertRaisesRegex(ValidationError, 'input encoding'):
                    validator(b'\xff')


if __name__ == '__main__':
    unittest.main()
