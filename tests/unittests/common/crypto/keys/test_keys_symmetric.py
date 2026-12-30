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

from typing import Any
from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.keys.keys_symmetric import (
    BufferKey,
    HeaderKeyContact,
    HeaderKeyLocal,
    HeaderKeyUser,
    LocalKeyProtectionKey,
    LongFileKey,
    LongMessageKey,
    MasterKeyRekeying,
    MessageKey,
    MessageKeyContact,
    MessageKeyLocal,
    MessageKeyUser,
    MLKEMSharedKey,
    MulticastFileKey,
    PSKEncryptionKey,
    SymmetricKey,
    X448SharedKey,
)
from src.common.crypto.pt_ct import (
    CommandHeaderCT,
    CommandHeaderPT,
    FileInnerCT,
    FileInnerPT,
    LocalKeySetCT,
    LocalKeySetPT,
    MessageHeaderContactCT,
    MessageHeaderContactPT,
    MessageHeaderUserCT,
    MessageHeaderUserPT,
    MsgInnerCT,
    MsgInnerPT,
    MulticastFileCT,
    MulticastFilePT,
    PSKCT,
    PSKPT,
)
from src.common.exceptions import ValidationError
from src.common.statics import KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_BYTE = b'a'
ZERO_BYTE  = b'\x00'

VALID_KEY        =  KeyLength.SYMMETRIC_KEY      * VALID_BYTE
ZERO_KEY         =  KeyLength.SYMMETRIC_KEY      * ZERO_BYTE
TOO_SHORT_KEY    = (KeyLength.SYMMETRIC_KEY - 1) * VALID_BYTE
TOO_LONG_KEY     = (KeyLength.SYMMETRIC_KEY + 1) * VALID_BYTE
INVALID_TYPE_KEY =  KeyLength.SYMMETRIC_KEY      * 'a'

PLAINTEXT       = b'TFC symmetric-key plaintext'
CIPHERTEXT      = b'TFC symmetric-key ciphertext'
ASSOCIATED_DATA = b'TFC associated data'
DATABASE        = 'test-database'

UNTYPED_KEY_TYPES = (SymmetricKey,
                     MessageKeyLocal,
                     MessageKey,
                     MessageKeyUser,
                     MessageKeyContact,
                     MasterKeyRekeying,
                     BufferKey)

TYPED_KEY_CASES = ((HeaderKeyLocal, CommandHeaderPT, CommandHeaderCT),
                   (HeaderKeyUser,          MessageHeaderUserPT,    MessageHeaderUserCT),
                   (HeaderKeyContact,       MessageHeaderContactPT, MessageHeaderContactCT),
                   (LongFileKey,            FileInnerPT,            FileInnerCT),
                   (LongMessageKey,         MsgInnerPT,             MsgInnerCT),
                   (MulticastFileKey,       MulticastFilePT,        MulticastFileCT),
                   (LocalKeyProtectionKey,  LocalKeySetPT,          LocalKeySetCT),
                   (PSKEncryptionKey,       PSKPT,                  PSKCT))


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


class TestSymmetricKey(unittest.TestCase):
    """Test untyped symmetric-key construction, validation, and AEAD delegation."""

    @mock.patch('src.common.crypto.keys.keys_symmetric.csprng', return_value=VALID_KEY)
    def test_missing_key_material_generates_a_valid_key(self, mock_csprng: MagicMock) -> None:
        """Generate key material only when an untyped key constructor receives none."""
        key = SymmetricKey()

        self.assertEqual(key.raw_bytes, VALID_KEY)
        self.assertFalse(key.is_zero_key)
        mock_csprng.assert_called_once_with(KeyLength.SYMMETRIC_KEY)

    def test_untyped_key_classes_wrap_explicit_key_material(self) -> None:
        """Preserve explicit bytes across every untyped encryption-key role."""
        for key_type in UNTYPED_KEY_TYPES:
            with self.subTest(key_type=key_type.__name__):
                key = key_type(VALID_KEY)

                self.assertIsInstance(key, SymmetricKey)
                self.assertEqual(key.raw_bytes, VALID_KEY)

    def test_psk_identifier_matches_known_digest_across_message_key_roles(self) -> None:
        """Keep PSK identifiers stable across roles and distinct for different message keys."""
        expected = bytes.fromhex('1de0598b08d6487bfa8110ab77dd1dc9ca688d7a923b624986af394b370e85f6')

        for key_type in (MessageKey, MessageKeyUser, MessageKeyContact):
            with self.subTest(key_type=key_type.__name__):
                key = key_type(VALID_KEY)

                self.assertEqual(key.psk_identifier(), expected)
                self.assertEqual(key.psk_identifier(), expected)
                self.assertEqual(key.raw_bytes, VALID_KEY)
                self.assertNotEqual(key.psk_identifier(), key_type(b'b' * KeyLength.SYMMETRIC_KEY).psk_identifier())

    def test_invalid_key_material_is_rejected(self) -> None:
        """Reject non-bytes, incorrectly sized, and all-zero key material."""
        with self.assertRaises(ValidationError):
            SymmetricKey(unchecked(INVALID_TYPE_KEY))

        for invalid_key in (TOO_SHORT_KEY, TOO_LONG_KEY, ZERO_KEY):
            with self.subTest(invalid_key=invalid_key):
                with self.assertRaises(ValidationError):
                    SymmetricKey(invalid_key)

    def test_missing_internal_key_state_raises_critical_error(self) -> None:
        """Fail closed if an initialized untyped wrapper loses its key state."""
        with self.assertRaises(SystemExit):
            SymmetricKey.validate_key_bytes(unchecked(None))

        key = SymmetricKey(VALID_KEY)
        key.__dict__['_SymmetricKey__key_bytes'] = None

        with self.assertRaises(SystemExit):
            _ = key.raw_bytes

    @mock.patch('src.common.crypto.keys.keys_symmetric.auth_and_decrypt', return_value=PLAINTEXT)
    @mock.patch('src.common.crypto.keys.keys_symmetric.encrypt_and_sign', return_value=CIPHERTEXT)
    def test_untyped_aead_operations_delegate_every_value(self,
                                                          mock_encrypt : MagicMock,
                                                          mock_decrypt : MagicMock,
                                                          ) -> None:
        """Forward plaintext, ciphertext, associated data, and database context unchanged."""
        key = SymmetricKey(VALID_KEY)

        ciphertext = key.encrypt_and_sign(PLAINTEXT, ASSOCIATED_DATA)
        plaintext  = key.auth_and_decrypt(ciphertext, DATABASE, ASSOCIATED_DATA)

        self.assertEqual(ciphertext, CIPHERTEXT)
        self.assertEqual(plaintext,  PLAINTEXT)
        mock_encrypt.assert_called_once_with(plaintext=PLAINTEXT, key=VALID_KEY, ad=ASSOCIATED_DATA)
        mock_decrypt.assert_called_once_with(nonce_ct_tag = CIPHERTEXT,
                                             key          = VALID_KEY,
                                             database     = DATABASE,
                                             ad           = ASSOCIATED_DATA)

    @mock.patch('src.common.crypto.keys.keys_symmetric.encrypt_and_sign')
    def test_zero_message_placeholder_cannot_encrypt(self, mock_encrypt: MagicMock) -> None:
        """Create the pending PSK message placeholder but reject its cryptographic use."""
        zero_key = MessageKeyContact.generate_zero_key()

        self.assertTrue(zero_key.is_zero_key)
        self.assertEqual(zero_key.raw_bytes, ZERO_KEY)
        with self.assertRaises(ValidationError):
            zero_key.encrypt_and_sign(PLAINTEXT)
        mock_encrypt.assert_not_called()


class TestTypedSymmetricKey(unittest.TestCase):
    """Test typed symmetric-key construction, mappings, and AEAD delegation."""

    @mock.patch('src.common.crypto.keys.keys_symmetric.csprng', return_value=VALID_KEY)
    def test_missing_key_material_generates_a_valid_typed_key(self, mock_csprng: MagicMock) -> None:
        """Generate key material only when a typed key constructor receives none."""
        key = HeaderKeyLocal()

        self.assertEqual(key.raw_bytes, VALID_KEY)
        self.assertFalse(key.is_zero_key)
        mock_csprng.assert_called_once_with(KeyLength.SYMMETRIC_KEY)

    def test_invalid_typed_key_material_is_rejected(self) -> None:
        """Apply the common key-material validation to typed wrappers."""
        with self.assertRaises(ValidationError):
            HeaderKeyLocal(unchecked(INVALID_TYPE_KEY))

        for invalid_key in (TOO_SHORT_KEY, TOO_LONG_KEY, ZERO_KEY):
            with self.subTest(invalid_key=invalid_key):
                with self.assertRaises(ValidationError):
                    HeaderKeyLocal(invalid_key)

    def test_missing_internal_typed_key_state_raises_critical_error(self) -> None:
        """Fail closed if an initialized typed wrapper loses its key state."""
        with self.assertRaises(SystemExit):
            HeaderKeyLocal.validate_key_bytes(unchecked(None))

        key = HeaderKeyLocal(VALID_KEY)
        key.__dict__['_TypedSymmetricKey__key_bytes'] = None

        with self.assertRaises(SystemExit):
            _ = key.raw_bytes

    @mock.patch('src.common.crypto.keys.keys_symmetric.auth_and_decrypt', return_value=PLAINTEXT)
    @mock.patch('src.common.crypto.keys.keys_symmetric.encrypt_and_sign', return_value=CIPHERTEXT)
    @mock.patch('src.common.crypto.keys.keys_symmetric.crypto_aead_xchacha20poly1305_ietf_encrypt', return_value=CIPHERTEXT)
    def test_typed_aead_operations_preserve_each_plaintext_ciphertext_mapping(self,
                                                                              mock_psk_encrypt : MagicMock,
                                                                              mock_encrypt     : MagicMock,
                                                                              mock_decrypt     : MagicMock,
                                                                              ) -> None:
        """Return the exact plaintext and ciphertext types assigned to every typed key role."""
        for key_type, plaintext_type, ciphertext_type in TYPED_KEY_CASES:
            with self.subTest(key_type=key_type.__name__):
                key              = key_type(VALID_KEY)
                plaintext_bytes  = VALID_KEY if key_type is PSKEncryptionKey else PLAINTEXT
                plaintext        = plaintext_type(plaintext_bytes)
                input_ciphertext = ciphertext_type(CIPHERTEXT)

                output_ciphertext = key.encrypt_and_sign(plaintext)
                output_plaintext  = key.auth_and_decrypt(input_ciphertext, DATABASE)

                self.assertIs(type(output_ciphertext), ciphertext_type)
                self.assertIs(type(output_plaintext),  plaintext_type)
                self.assertEqual(output_ciphertext.ct_bytes, CIPHERTEXT)
                self.assertEqual(output_plaintext.pt_bytes,  PLAINTEXT)
                if key_type is PSKEncryptionKey:
                    nonce = b'\x01' + bytes(23)
                    mock_psk_encrypt.assert_called_once_with(plaintext_bytes, b'', nonce, VALID_KEY)
                    mock_encrypt.assert_not_called()
                    mock_decrypt.assert_called_once_with(nonce_ct_tag=nonce + CIPHERTEXT, key=VALID_KEY, database=DATABASE)
                else:
                    mock_encrypt.assert_called_once_with(plaintext=PLAINTEXT, key=VALID_KEY)
                    mock_decrypt.assert_called_once_with(nonce_ct_tag=CIPHERTEXT, key=VALID_KEY, database=DATABASE)
                mock_encrypt.reset_mock()
                mock_decrypt.reset_mock()

    @mock.patch('src.common.crypto.keys.keys_symmetric.auth_and_decrypt')
    def test_zero_header_placeholder_cannot_decrypt(self, mock_decrypt: MagicMock) -> None:
        """Create the pending PSK header placeholder but reject its cryptographic use."""
        zero_key   = HeaderKeyContact.generate_zero_key()
        ciphertext = MessageHeaderContactCT(CIPHERTEXT)

        self.assertTrue(zero_key.is_zero_key)
        self.assertEqual(zero_key.raw_bytes, ZERO_KEY)
        with self.assertRaises(ValidationError):
            zero_key.auth_and_decrypt(ciphertext)
        mock_decrypt.assert_not_called()


class TestDerivedSharedKeys(unittest.TestCase):
    """Test explicit construction boundaries for hybrid shared-root keys."""

    def test_shared_root_keys_require_explicit_valid_bytes(self) -> None:
        """Wrap explicit X448 and ML-KEM roots without exposing random or zero construction."""
        for key_type in (X448SharedKey, MLKEMSharedKey):
            with self.subTest(key_type=key_type.__name__):
                key         = key_type(VALID_KEY)
                constructor = unchecked(key_type)

                self.assertEqual(key.raw_bytes, VALID_KEY)
                with self.assertRaises(TypeError):
                    constructor()
                with self.assertRaises(TypeError):
                    constructor(VALID_KEY, allow_zero_key=True)
                with self.assertRaises(ValidationError):
                    key_type(ZERO_KEY)


class TestLocalKeyProtectionKey(unittest.TestCase):
    """Test decimal LKPK encoding, checksum validation and key-material rejection."""

    def test_decimal_encoding_matches_known_vectors_and_preserves_leading_zeros(self) -> None:
        """Encode the four-byte checksum with the key as exactly 87 decimal digits."""
        cases = ((VALID_KEY, '189177858555879624663027757138202437214683320107226386634215708857397926314570166411331'),
                 (bytes(31) + b'\x01', '0' * 77 + '5874929646'))

        for key_bytes, encoded in cases:
            with self.subTest(key_bytes=key_bytes):
                key = LocalKeyProtectionKey(key_bytes)

                self.assertEqual(key.to_base10(), encoded)
                self.assertEqual(LocalKeyProtectionKey.from_base10(encoded).raw_bytes, key_bytes)

    def test_decimal_decoding_rejects_wrong_length_nonascii_and_nondigits(self) -> None:
        """Require the complete ASCII decimal representation as entered."""
        for encoded in ('', '1' * 86, '1' * 88, 'a' * 87, ' ' + '1' * 86, '\uff11' * 87, '\u0661' * 87):
            with self.subTest(encoded=encoded):
                with self.assertRaisesRegex(ValueError, '^Enter all 87 decimal digits\\.$'):
                    LocalKeyProtectionKey.from_base10(encoded)

    def test_decimal_decoding_rejects_overflow(self) -> None:
        """Reject decimal input too large for the key and checksum, preserving the cause."""
        with self.assertRaisesRegex(ValueError, '^Invalid local key protection key\\.$') as raised:
            LocalKeyProtectionKey.from_base10('9' * 87)
        self.assertIsInstance(raised.exception.__cause__, OverflowError)

    def test_decimal_decoding_rejects_damaged_checksum(self) -> None:
        """Reject altered decimal input even when its length and alphabet are valid."""
        encoded = LocalKeyProtectionKey(VALID_KEY).to_base10()
        damaged = encoded[:-1] + ('1' if encoded[-1] != '1' else '2')

        with self.assertRaisesRegex(ValueError, '^Invalid local key protection key checksum\\.$'):
            LocalKeyProtectionKey.from_base10(damaged)

    def test_decimal_decoding_rejects_zero_key_with_valid_checksum(self) -> None:
        """Keep zero key material forbidden after successful checksum verification."""
        encoded = LocalKeyProtectionKey(ZERO_KEY, allow_zero_key=True).to_base10()

        with self.assertRaises(ValidationError):
            LocalKeyProtectionKey.from_base10(encoded)
