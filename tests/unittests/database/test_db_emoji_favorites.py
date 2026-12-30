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

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import patch

from nacl.exceptions import CryptoError

from src.common.crypto.keys.keys_symmetric import SymmetricKey
from src.common.emoji_data import emoji_dict
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KeyLength, ProgramID
from src.common.types_custom import BoolRekeyDB
from src.common.utils.encoding import int_to_bytes
from src.common.utils.strings import split_byte_string
from src.database.database import TFCDatabase
from src.database.db_emoji_favorites import EMOJI_CAPACITY, EMOJI_ENCODING, EMOJI_FIELD_LENGTH, EmojiFavorites
from src.database.db_masterkey import MasterKey


class TestEmojiFavorites(unittest.TestCase):
    """Keep favorites count and emoji lengths hidden by fixed encrypted file size."""

    def setUp(self) -> None:
        """Isolate real encrypted snapshots and avoid interactive key derivation."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        working_dir = patch('src.database.database.get_working_dir', return_value=directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)

        self.master_key = MasterKey.__new__(MasterKey)
        self.master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)

    def test_database_size_is_constant_for_empty_partial_full_and_shrinking_favorites(self) -> None:
        """Require catalog-sized encrypted files regardless of favorite count or length."""
        emojis: list[str] = []
        for category in emoji_dict.values():
            for variants in category.values():
                emojis.extend(variants)

        # Derive capacity and field width independently from the bundled catalog.
        emoji_count     = len(emojis)
        bytes_per_emoji = max(len(emoji.encode('utf-32-be')) for emoji in emojis)
        self.assertEqual(len(set(emojis)), emoji_count)

        plaintext_size = FieldLength.ENCODED_INTEGER + emoji_count * bytes_per_emoji
        encrypted_size = plaintext_size + KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG

        store = EmojiFavorites(self.master_key, ProgramID.TX)
        path  = Path(store.path_to_db)
        self.assertEqual(path.stat().st_size, encrypted_size)

        longest = max(emojis, key=len)

        selections: tuple[list[str], ...] = ([], ['😀'], ['👍🏽'], [longest],
                                             emojis[:emoji_count // 2], emojis[:-1], emojis, ['😀'], [])
        for step, favorites in enumerate(selections):
            with self.subTest(step=step, count=len(favorites)):
                store.set_favorites(favorites)

                ciphertext = path.read_bytes()
                plaintext  = self.master_key.auth_and_decrypt(ciphertext)
                self.assertEqual(path.stat().st_size, encrypted_size)
                self.assertEqual(len(ciphertext), encrypted_size)
                self.assertEqual(len(plaintext), plaintext_size)
                self.assertEqual(plaintext[:FieldLength.ENCODED_INTEGER], int_to_bytes(len(favorites)))

                data_end = FieldLength.ENCODED_INTEGER + len(favorites) * bytes_per_emoji
                records  = split_byte_string(plaintext[FieldLength.ENCODED_INTEGER:data_end], item_len=bytes_per_emoji)
                decoded  = [record.decode('utf-32-be').rstrip('\x00') for record in records]
                self.assertEqual(decoded, favorites)
                self.assertEqual(plaintext[data_end:], bytes((emoji_count - len(favorites)) * bytes_per_emoji))

    def test_reload_preserves_exact_sequences_order_and_independent_list_copies(self) -> None:
        """Restore variant and flag identities without sharing mutable caller lists."""
        store = EmojiFavorites(self.master_key, ProgramID.TX)
        self.assertEqual(store.get_favorites(), [])
        self.assertEqual(EmojiFavorites(self.master_key, ProgramID.TX).get_favorites(), [])
        favorites = ['👍🏽', '🏴\U000e0067\U000e0062\U000e0077\U000e006c\U000e0073\U000e007f', '🏳️‍🌈', '😀']
        expected  = favorites.copy()
        store.set_favorites(favorites)
        favorites.reverse()
        restored = EmojiFavorites(self.master_key, ProgramID.TX)
        self.assertEqual(restored.get_favorites(), expected)
        self.assertEqual(store.get_favorites(), expected)
        returned = restored.get_favorites()
        returned.clear()
        self.assertEqual(restored.get_favorites(), expected)
        self.assertEqual(restored.serialize(), store.serialize())

    def test_invalid_favorites_leave_memory_and_ciphertext_unchanged(self) -> None:
        """Reject invalid containers, counts, types, duplicates, and unsupported sequences before writing."""
        store = EmojiFavorites(self.master_key, ProgramID.TX)
        store.set_favorites(['👍🏽', '😀'])
        path       = Path(store.path_to_db)
        ciphertext = path.read_bytes()

        invalid: tuple[tuple[object, str], ...] = (
            (('😀',), 'provided as a list'),
            (['😀'] * (EMOJI_CAPACITY + 1), 'exceeded the database capacity'),
            ([None], 'not a supported emoji sequence'),
            (['A'], 'not a supported emoji sequence'),
            (['😀', '😀'], 'duplicate sequence'),
        )
        for favorites, reason in invalid:
            with self.subTest(reason=reason, value_type=type(favorites)):
                with self.assertRaisesRegex(ValidationError, reason):
                    store.set_favorites(cast(list[str], favorites))
                self.assertEqual(store.get_favorites(), ['👍🏽', '😀'])
                self.assertEqual(path.read_bytes(), ciphertext)

    def test_failed_persistence_retains_the_previous_saved_state(self) -> None:
        """Keep memory consistent with disk when an otherwise valid favorite change cannot be stored."""
        store = EmojiFavorites(self.master_key, ProgramID.TX)
        store.set_favorites(['😀'])
        path       = Path(store.path_to_db)
        ciphertext = path.read_bytes()
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('write failed')):
            with self.assertRaisesRegex(OSError, 'write failed'):
                store.set_favorites(['👍🏽'])
        self.assertEqual(store.get_favorites(), ['😀'])
        self.assertEqual(path.read_bytes(), ciphertext)
        self.assertEqual(EmojiFavorites(self.master_key, ProgramID.TX).get_favorites(), ['😀'])

    def test_loading_rejects_malformed_authenticated_plaintext(self) -> None:
        """Fail closed on invalid lengths, headers, padding, encodings, and emoji identities."""
        store = EmojiFavorites(self.master_key, ProgramID.TX)
        empty = store.serialize()
        field = '😀'.encode(EMOJI_ENCODING).ljust(EMOJI_FIELD_LENGTH, b'\x00')

        # UTF-32 cannot represent a scalar beyond the Unicode code point range.
        invalid_scalar = (0x110000).to_bytes(len('\x00'.encode(EMOJI_ENCODING)))
        invalid_record = invalid_scalar.ljust(EMOJI_FIELD_LENGTH, b'\x00')
        ordinary_text  = 'A'.encode(EMOJI_ENCODING).ljust(EMOJI_FIELD_LENGTH, b'\x00')
        one_padding    = bytes((EMOJI_CAPACITY - 1) * EMOJI_FIELD_LENGTH)
        two_padding    = bytes((EMOJI_CAPACITY - 2) * EMOJI_FIELD_LENGTH)

        cases = (
            (empty[:-1], 'Invalid emoji favorites database length'),
            # Reject oversized ciphertext before decrypting its plaintext.
            (empty + b'\x00', 'Invalid data in database .*/tx_emoji_favorites'),
            (int_to_bytes(EMOJI_CAPACITY + 1) + empty[FieldLength.ENCODED_INTEGER:],
             'Invalid emoji favorites database count'),
            (empty[:-1] + b'\x01', 'nonzero unused padding'),
            (int_to_bytes(1) + invalid_record + one_padding, 'Invalid emoji favorites database record'),
            (int_to_bytes(1) + ordinary_text + one_padding, 'Invalid emoji favorites database record'),
            (int_to_bytes(1) + bytes(EMOJI_FIELD_LENGTH) + one_padding, 'Invalid emoji favorites database record'),
            (int_to_bytes(2) + field * 2 + two_padding, 'Invalid emoji favorites database record'),
        )
        path = Path(store.path_to_db)
        with patch('src.common.exceptions.graceful_exit'):
            for plaintext, reason in cases:
                with self.subTest(reason=reason, count_header=plaintext[:FieldLength.ENCODED_INTEGER]):
                    ciphertext = self.master_key.encrypt_and_sign(plaintext)
                    path.write_bytes(ciphertext)
                    with self.assertRaisesRegex(CriticalError, reason):
                        EmojiFavorites(self.master_key, ProgramID.TX)
                    self.assertEqual(path.read_bytes(), ciphertext)
        self.assertEqual(store.get_favorites(), [])

    def test_rekey_keeps_order_and_size_and_activates_only_on_migration(self) -> None:
        """Preserve the encrypted snapshot until migration and restore it using only the replacement key."""
        store     = EmojiFavorites(self.master_key, ProgramID.TX)
        favorites = ['👍🏽', '😀', '🏳️‍🌈']
        store.set_favorites(favorites)
        path       = Path(store.path_to_db)
        ciphertext = path.read_bytes()

        replacement_bytes = b'r' * KeyLength.SYMMETRIC_KEY
        replacement_key   = SymmetricKey(replacement_bytes)
        replacement       = MasterKey.__new__(MasterKey)
        replacement.replace_active_key(replacement_bytes)
        # Supply the cached replacement key without interactive password derivation.
        with patch.object(replacement, '_get_key', return_value=replacement_key) as select_key:
            store.rekey_to_temp_db(replacement)
        select_key.assert_called_with(rekey=BoolRekeyDB(True))

        rekey_path = Path(f'{store.path_to_db}_rekey')
        rekey_data = rekey_path.read_bytes()
        self.assertEqual(path.read_bytes(), ciphertext)
        self.assertEqual(len(rekey_data), len(ciphertext))
        self.assertEqual(replacement.auth_and_decrypt(rekey_data), store.serialize())
        with self.assertRaises(CryptoError):
            self.master_key.auth_and_decrypt(rekey_data)

        store.migrate_to_rekeyed_db()
        self.assertFalse(rekey_path.exists())
        self.assertEqual(path.read_bytes(), rekey_data)
        self.assertEqual(EmojiFavorites(replacement, ProgramID.TX).get_favorites(), favorites)
