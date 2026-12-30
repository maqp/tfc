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

from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from src.backend.receiver.messages.file_key_message import (
    MAX_PENDING_FILE_KEYS_PER_CONTACT,
    MAX_PENDING_FILE_KEYS_TOTAL,
    process_file_key_message,
)
from src.common.crypto.keys.keys_symmetric import MulticastFileKey
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CryptoVarLength, KeyLength, Origin
from src.common.types_compound import FileKeyDict
from src.common.types_custom import BytesAssembledMessage
from tests.factories import create_contact


class TestFileKeyMessage(unittest.TestCase):
    """Test authenticated file-key delivery parsing and storage."""

    def setUp(self) -> None:
        """Create a real profile-owned contact and an empty key cache."""
        self.contact = create_contact()

        self.file_keys : FileKeyDict = {}

    def test_user_origin_is_rejected_before_decoding(self) -> None:
        """Reject a locally originated file key without changing the cache."""
        with self.assertRaises(SoftError) as raised:
            process_file_key_message(
                BytesAssembledMessage(b'not base85'), self.contact,
                Origin.USER, self.file_keys)

        self.assertEqual(raised.exception.message, 'File key message from the user.')
        self.assertFalse(raised.exception.output)
        self.assertEqual(self.file_keys, {})

    def test_invalid_base85_is_rejected_without_storing_a_key(self) -> None:
        """Reject malformed transport encoding before cache mutation."""
        assembled = BytesAssembledMessage(b' ' + b'A' * 79)
        with self.assertRaises(SoftError) as raised:
            process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

        self.assertEqual(raised.exception.message, 'Error: Received an invalid file key message.')
        self.assertEqual(self.file_keys, {})

    def test_invalid_decoded_lengths_are_rejected(self) -> None:
        """Require one complete digest followed by exactly one symmetric key."""
        digest_len = CryptoVarLength.BLAKE2_DIGEST
        key_len    = KeyLength.SYMMETRIC_KEY

        for decoded in (b'H' * (digest_len - 1),
                        b'H' * digest_len + b'K' * (key_len - 1),
                        b'H' * digest_len + b'K' * (key_len + 1)):
            with self.subTest(decoded_length=len(decoded)):
                with self.assertRaises(SoftError) as raised:
                    process_file_key_message(BytesAssembledMessage(base64.b85encode(decoded)),
                                             self.contact, Origin.CONTACT, self.file_keys)

                self.assertEqual(raised.exception.message, 'Error: Received an invalid file key message.')
                self.assertEqual(self.file_keys, {})

    def test_incomplete_decoded_fields_are_rejected_after_length_validation(self) -> None:
        """Require complete decoded fields even when the encoded length passed."""
        digest    = b'H' * CryptoVarLength.BLAKE2_DIGEST
        key       = b'K' * KeyLength.SYMMETRIC_KEY
        assembled = BytesAssembledMessage(base64.b85encode(digest + key))

        for decoded in (digest[:-1], digest + key[:-1]):
            with (self.subTest(decoded_length=len(decoded)),
                  patch('src.backend.receiver.messages.file_key_message.base64.b85decode', return_value=decoded),
                  self.assertRaisesRegex(SoftError, 'Received an invalid file key message')):
                process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

        self.assertEqual(self.file_keys, {})

    def test_zero_key_is_rejected_without_replacing_or_evicting_cached_keys(self) -> None:
        """Reject invalid key material before modifying a full contact cache."""
        uid = WindowUID.for_contact(self.contact)
        key = MulticastFileKey(b'K' * KeyLength.SYMMETRIC_KEY)

        self.file_keys = {(uid, index.to_bytes(CryptoVarLength.BLAKE2_DIGEST)): key
                          for index in range(MAX_PENDING_FILE_KEYS_PER_CONTACT)}
        original = self.file_keys.copy()

        for ct_hash in (bytes(CryptoVarLength.BLAKE2_DIGEST), b'H' * CryptoVarLength.BLAKE2_DIGEST):
            with self.subTest(ct_hash=ct_hash):
                assembled = BytesAssembledMessage(base64.b85encode(ct_hash + bytes(KeyLength.SYMMETRIC_KEY)))
                with self.assertRaisesRegex(SoftError, 'Received an invalid file key message') as raised:
                    process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.assertEqual(self.file_keys, original)

    def test_valid_key_is_stored_under_profile_scoped_contact_and_hash(self) -> None:
        """Store a typed key under the sender's composite conversation identity."""
        ct_hash        = b'H' * CryptoVarLength.BLAKE2_DIGEST
        file_key_bytes = b'K' * KeyLength.SYMMETRIC_KEY
        assembled      = BytesAssembledMessage(base64.b85encode(ct_hash + file_key_bytes))

        nick      = process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)
        cache_key = (WindowUID.for_contact(self.contact), ct_hash)

        self.assertIs(nick, self.contact.nick)
        self.assertEqual(set(self.file_keys), {cache_key})
        self.assertIsInstance(self.file_keys[cache_key], MulticastFileKey)
        self.assertEqual(self.file_keys[cache_key].raw_bytes, file_key_bytes)

    def test_importing_file_key_does_not_print_its_identity_when_tracing_is_enabled(self) -> None:
        """Keep key import silent even when legacy file tracing is enabled."""
        ct_hash   = b'H' * CryptoVarLength.BLAKE2_DIGEST
        key_bytes = b'K' * KeyLength.SYMMETRIC_KEY
        assembled = BytesAssembledMessage(base64.b85encode(ct_hash + key_bytes))

        output = StringIO()

        with patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}), redirect_stdout(output):
            process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

        uid = WindowUID.for_contact(self.contact)
        self.assertEqual(self.file_keys[(uid, ct_hash)].raw_bytes, key_bytes)
        self.assertEqual(output.getvalue(), '')

    def test_contact_limit_evicts_its_oldest_key_and_preserves_other_profiles(self) -> None:
        """Keep the new key and evict only the sender's oldest pending key."""
        uid       = WindowUID.for_contact(self.contact)
        other_uid = WindowUID.for_contact(create_contact(profile_name='Personal'))
        key       = MulticastFileKey(b'K' * KeyLength.SYMMETRIC_KEY)

        other_cache_key = (other_uid, b'O' * CryptoVarLength.BLAKE2_DIGEST)
        self.file_keys[other_cache_key] = key
        for index in range(MAX_PENDING_FILE_KEYS_PER_CONTACT):
            self.file_keys[(uid, index.to_bytes(CryptoVarLength.BLAKE2_DIGEST))] = key

        oldest_cache_key = (uid, bytes(CryptoVarLength.BLAKE2_DIGEST))
        expected_keys    = set(self.file_keys) - {oldest_cache_key}

        ct_hash   = b'H' * CryptoVarLength.BLAKE2_DIGEST
        key_bytes = b'N' * KeyLength.SYMMETRIC_KEY
        assembled = BytesAssembledMessage(base64.b85encode(ct_hash + key_bytes))

        with self.assertRaises(SoftError) as raised:
            process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

        self.assertEqual(raised.exception.message,
                         'Received file decryption key from Alice. '
                         'Warning: Discarded the oldest pending file key because the file-key cache is full.')
        self.assertEqual(set(self.file_keys), expected_keys | {(uid, ct_hash)})
        self.assertEqual(self.file_keys[(uid, ct_hash)].raw_bytes, key_bytes)
        self.assertIs(self.file_keys[other_cache_key], key)

    def test_total_limit_evicts_the_oldest_pending_key(self) -> None:
        """Bound the shared cache even when the sender has room for more keys."""
        key = MulticastFileKey(b'K' * KeyLength.SYMMETRIC_KEY)
        for index in range(MAX_PENDING_FILE_KEYS_TOTAL):
            contact_number = index // MAX_PENDING_FILE_KEYS_PER_CONTACT
            other_contact  = create_contact(nick=f'Contact{contact_number}')
            other_uid      = WindowUID.for_contact(other_contact)
            self.file_keys[(other_uid, index.to_bytes(CryptoVarLength.BLAKE2_DIGEST))] = key

        oldest_cache_key = next(iter(self.file_keys))
        expected_keys    = set(self.file_keys) - {oldest_cache_key}

        uid       = WindowUID.for_contact(self.contact)
        ct_hash   = b'H' * CryptoVarLength.BLAKE2_DIGEST
        key_bytes = b'N' * KeyLength.SYMMETRIC_KEY
        assembled = BytesAssembledMessage(base64.b85encode(ct_hash + key_bytes))

        with self.assertRaises(SoftError) as raised:
            process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

        self.assertEqual(raised.exception.message,
                         'Received file decryption key from Alice. '
                         'Warning: Discarded the oldest pending file key because the file-key cache is full.')
        self.assertEqual(set(self.file_keys), expected_keys | {(uid, ct_hash)})
        self.assertEqual(len(self.file_keys), MAX_PENDING_FILE_KEYS_TOTAL)
        self.assertEqual(self.file_keys[(uid, ct_hash)].raw_bytes, key_bytes)

    def test_duplicate_key_at_contact_limit_does_not_evict_pending_keys(self) -> None:
        """Replace the matching cached key without consuming another slot."""
        uid = WindowUID.for_contact(self.contact)
        key = MulticastFileKey(b'K' * KeyLength.SYMMETRIC_KEY)

        self.file_keys = {(uid, index.to_bytes(CryptoVarLength.BLAKE2_DIGEST)): key
                          for index in range(MAX_PENDING_FILE_KEYS_PER_CONTACT)}
        expected_keys = set(self.file_keys)
        ct_hash      = bytes(CryptoVarLength.BLAKE2_DIGEST)
        key_bytes    = b'N' * KeyLength.SYMMETRIC_KEY
        assembled    = BytesAssembledMessage(base64.b85encode(ct_hash + key_bytes))

        nick = process_file_key_message(assembled, self.contact, Origin.CONTACT, self.file_keys)

        self.assertIs(nick, self.contact.nick)
        self.assertEqual(set(self.file_keys), expected_keys)
        self.assertEqual(self.file_keys[(uid, ct_hash)].raw_bytes, key_bytes)


if __name__ == '__main__':
    unittest.main()
