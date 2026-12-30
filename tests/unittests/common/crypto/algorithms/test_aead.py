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

import nacl.exceptions

from src.common.crypto.algorithms.aead import auth_and_decrypt, encrypt_and_sign
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

ZERO_BYTE      = b'\x00'
VALID_BYTE     = b'a'

ZERO_KEY       = KeyLength.SYMMETRIC_KEY * ZERO_BYTE
VALID_KEY      = KeyLength.SYMMETRIC_KEY * VALID_BYTE
SHORT_KEY      = VALID_KEY[:-1]
LONG_KEY       = VALID_KEY + VALID_BYTE

ZERO_NONCE     = KeyLength.XCHACHA20_NONCE * ZERO_BYTE
VALID_NONCE    = KeyLength.XCHACHA20_NONCE * VALID_BYTE
SHORT_NONCE    = VALID_NONCE[:-1]

TAG_WITHOUT_CT = CryptoVarLength.POLY1305_TAG * VALID_BYTE
PLAINTEXT_LEN  = 130  # From below
ZERO_CT_TAG    = (PLAINTEXT_LEN + CryptoVarLength.POLY1305_TAG) * ZERO_BYTE


class TestXChaCha20Poly1305(unittest.TestCase):
    """\
    Under a set of inputs (plaintext, associated data, key, and nonce),
    XChaCha20-Poly1305 will output a ciphertext and a tag that are
    indistinguishable from the output of a truly random function. Thus,
    the correctness of the implementation can mostly be tested on
    high level using test vectors.

    More advanced tests of the implementation are in the domain of the
      o The Networking and Cryptography Library (NaCl) unit tests[1],
      o libsodium, NaCl's high level wrapper library[2], and
      o PyNaCL, The Python library providing bindings for libsodium.[3]

      [1] https://hyperelliptic.org/nacl/nacl-20110221.tar.bz2 (see subdir `tests/`)
      [2] https://libsodium.gitbook.io/doc/internals#testing
      [3] https://github.com/pyca/pynacl/blob/main/tests/test_secretstream.py

    ---

    There are two slightly different test vectors available. Both known
    answer tests (KATs) use the same plaintext, associated data, and key.
    However, both KATs use a different nonce, which will result in
    different ciphertext and tag.

    IETF test vectors:
      https://tools.ietf.org/html/draft-irtf-cfrg-xchacha-03#appendix-A.3

    Libsodium test vectors:
      Message: https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.c#L22
      Ad:      https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.c#L28
      Key:     https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.c#L14
      Nonce:   https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.c#L25
      CT+tag:  https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.exp#L1

    To make the verification of the test vectors (listed below) easy,
    they are formatted in the most identical way as is possible.
    """

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                Test Vectors                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    ietf_plaintext = bytes.fromhex(
        '4c616469657320616e642047656e746c656d656e206f662074686520636c6173'
        '73206f66202739393a204966204920636f756c64206f6666657220796f75206f'
        '6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73'
        '637265656e20776f756c642062652069742e')

    ietf_ad = bytes.fromhex(
        '50515253c0c1c2c3c4c5c6c7')

    ietf_key = bytes.fromhex(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f')

    ietf_nonce = bytes.fromhex(
        '404142434445464748494a4b4c4d4e4f5051525354555657')

    ietf_ciphertext = bytes.fromhex(
        'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb'
        '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452'
        '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9'
        '21f9664c97637da9768812f615c68b13b52e')

    ietf_tag = bytes.fromhex(
        'c0875924c1c7987947deafd8780acf49')

    nonce_ct_tag_ietf = ietf_nonce + ietf_ciphertext + ietf_tag

    # ---

    libsodium_plaintext = \
        b"Ladies and Gentlemen of the class of '99: If I could offer you " \
        b"only one tip for the future, sunscreen would be it."

    libsodium_ad = bytes([
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7])

    libsodium_key = bytes([
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f])

    libsodium_nonce = bytes([
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53])

    libsodium_ct_tag = bytes([
         0xf8,0xeb,0xea,0x48,0x75,0x04,0x40,0x66
        ,0xfc,0x16,0x2a,0x06,0x04,0xe1,0x71,0xfe
        ,0xec,0xfb,0x3d,0x20,0x42,0x52,0x48,0x56
        ,0x3b,0xcf,0xd5,0xa1,0x55,0xdc,0xc4,0x7b
        ,0xbd,0xa7,0x0b,0x86,0xe5,0xab,0x9b,0x55
        ,0x00,0x2b,0xd1,0x27,0x4c,0x02,0xdb,0x35
        ,0x32,0x1a,0xcd,0x7a,0xf8,0xb2,0xe2,0xd2
        ,0x50,0x15,0xe1,0x36,0xb7,0x67,0x94,0x58
        ,0xe9,0xf4,0x32,0x43,0xbf,0x71,0x9d,0x63
        ,0x9b,0xad,0xb5,0xfe,0xac,0x03,0xf8,0x0a
        ,0x19,0xa9,0x6e,0xf1,0x0c,0xb1,0xd1,0x53
        ,0x33,0xa8,0x37,0xb9,0x09,0x46,0xba,0x38
        ,0x54,0xee,0x74,0xda,0x3f,0x25,0x85,0xef
        ,0xc7,0xe1,0xe1,0x70,0xe1,0x7e,0x15,0xe5
        ,0x63,0xe7,0x76,0x01,0xf4,0xf8,0x5c,0xaf
        ,0xa8,0xe5,0x87,0x76,0x14,0xe1,0x43,0xe6
        ,0x84,0x20])

    nonce_ct_tag_libsodium = libsodium_nonce + libsodium_ct_tag


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Setup/Teardown                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def setUp(self) -> None:
        """Pre-test actions.

        Here we just cross-reference (non)-identical
        values and assign them to test's attributes.
        """
        self.assertEqual(self.ietf_plaintext, self.libsodium_plaintext)
        self.assertEqual(self.ietf_ad,        self.libsodium_ad)
        self.assertEqual(self.ietf_key,       self.libsodium_key)

        self.assertNotEqual(self.ietf_nonce,        self.libsodium_nonce)
        self.assertNotEqual(self.nonce_ct_tag_ietf, self.nonce_ct_tag_libsodium)

        self.plaintext = self.ietf_plaintext
        self.ad        = self.ietf_ad
        self.key       = self.ietf_key


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Known Answer Tests                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @mock.patch('src.common.crypto.algorithms.aead.csprng',
                side_effect=[ietf_nonce, libsodium_nonce])
    def test_encrypt_and_sign_with_the_official_test_vectors(self, mock_csprng: MagicMock) -> None:
        """Match encryption output against the IETF and libsodium vectors."""
        self.assertEqual(encrypt_and_sign(self.plaintext, self.key, self.ad), self.nonce_ct_tag_ietf)
        self.assertEqual(encrypt_and_sign(self.plaintext, self.key, self.ad), self.nonce_ct_tag_libsodium)
        mock_csprng.assert_called_with(KeyLength.XCHACHA20_NONCE)

    def test_auth_and_decrypt_with_the_official_test_vectors(self) -> None:
        """Recover plaintext from the IETF and libsodium vectors."""
        self.assertEqual(auth_and_decrypt(self.nonce_ct_tag_ietf,      self.key, ad=self.ad), self.plaintext)
        self.assertEqual(auth_and_decrypt(self.nonce_ct_tag_libsodium, self.key, ad=self.ad), self.plaintext)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                    Keys                                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_invalid_size_key_raises_critical_error(self) -> None:
        """Reject symmetric keys shorter or longer than the required size."""
        for invalid_key in [SHORT_KEY, LONG_KEY]:
            with self.assertRaises(SystemExit):
                encrypt_and_sign(self.libsodium_plaintext, invalid_key)
            with self.assertRaises(SystemExit):
                auth_and_decrypt(self.nonce_ct_tag_ietf, invalid_key)

    def test_zero_key_raises_critical_error(self) -> None:
        """Reject an all-zero symmetric key for encryption and decryption."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(self.libsodium_plaintext, ZERO_KEY)
        with self.assertRaises(SystemExit):
            auth_and_decrypt(self.nonce_ct_tag_ietf, ZERO_KEY)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                   Nonces                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    # ┌──────────────────┐
    # │ Encrypt and Sign │
    # └──────────────────┘
    @mock.patch('src.common.crypto.algorithms.aead.csprng',
                return_value=SHORT_NONCE)
    def test_invalid_nonce_length_when_encrypting_raises_critical_error(self, mock_csprng: MagicMock) -> None:
        """Reject a generated nonce shorter than the required size."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(self.plaintext, self.key)
        mock_csprng.assert_called_with(KeyLength.XCHACHA20_NONCE)

    @mock.patch('src.common.crypto.algorithms.csprng.os.getrandom',
                return_value=ZERO_NONCE)
    def test_zero_nonce_when_encrypting_raises_critical_error(self, mock_getrandom: MagicMock) -> None:
        """Reject an all-zero kernel nonce through the CSPRNG's validation."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(self.plaintext, self.key)
        mock_getrandom.assert_called_once_with(KeyLength.XCHACHA20_NONCE)

    # ┌──────────────────┐
    # │ Auth and Decrypt │
    # └──────────────────┘
    def test_invalid_nonce_length_rejects_contact_and_database_data(self) -> None:
        """Reject a short nonce recoverably for contacts and fatally for active databases."""
        with self.assertRaises(ValidationError):
            auth_and_decrypt(self.nonce_ct_tag_ietf[:10], key=self.key)
        with self.assertRaises(SystemExit):
            auth_and_decrypt(self.nonce_ct_tag_ietf[:10], key=self.key, database='path/database_filename')


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                 Plaintext                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_pt_raises_critical_error(self) -> None:
        """Reject encrypting an empty plaintext."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(b'', self.key)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  CT + Tag                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    # ┌──────────────────┐
    # │ Encrypt and Sign │
    # └──────────────────┘
    @mock.patch('nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt',
                side_effect=nacl.exceptions.CryptoError('Encryption failed.'))
    def test_pynacl_encryption_failure_raises_critical_error(self, mock_encrypt: MagicMock) -> None:
        """Translate a PyNaCl encryption failure to a critical error."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(self.plaintext, self.key)

        mock_encrypt.assert_called_once()

    @mock.patch('nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt',
                return_value=TAG_WITHOUT_CT)
    def test_invalid_ct_tag_length_from_pynacl_encryption_raises_critical_error(self, mock_encrypt: MagicMock) -> None:
        """Reject invalid PyNaCl output length."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(self.plaintext, self.key)

    @mock.patch('nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt',
                return_value=ZERO_CT_TAG)
    def test_all_zeroes_ct_tag_from_pynacl_encryption_raises_critical_error(self, mock_encrypt: MagicMock) -> None:
        """Reject an all-zero ciphertext and tag returned by PyNaCl."""
        with self.assertRaises(SystemExit):
            encrypt_and_sign(self.plaintext, self.key)

    # ┌──────────────────┐
    # │ Auth and Decrypt │
    # └──────────────────┘
    def test_invalid_tag_in_data_from_database_raises_critical_error(self) -> None:
        """Treat failed database authentication as a critical error."""
        with self.assertRaises(SystemExit):
            auth_and_decrypt(self.nonce_ct_tag_ietf,
                             key=VALID_KEY,
                             database='path/database_filename')

    def test_invalid_tag_in_data_from_contact_raises_nacl_crypto_error(self) -> None:
        """Raise the PyNaCl authentication error for contact data."""
        with self.assertRaises(nacl.exceptions.CryptoError):
            auth_and_decrypt(self.nonce_ct_tag_ietf,
                             key=VALID_KEY)
