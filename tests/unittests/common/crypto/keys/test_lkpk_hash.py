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

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.statics import CryptoVarLength, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

LKPK_BYTES       = KeyLength.SYMMETRIC_KEY       * b'a'
LKPK_HASH_BYTES  = CryptoVarLength.BLAKE2_DIGEST * b'b'
OTHER_HASH_BYTES = CryptoVarLength.BLAKE2_DIGEST * b'c'


class TestLKPKHash(unittest.TestCase):
    """Test LKPK-hash construction, derivation, comparison, and hashing."""

    def test_constructor_exposes_the_exact_opaque_hash_bytes(self) -> None:
        """Retain supplied hash material without transforming or copying it."""
        lkpk_hash = LKPKHash(LKPK_HASH_BYTES)

        self.assertIs(   lkpk_hash.lkpk_bytes, LKPK_HASH_BYTES)
        self.assertEqual(lkpk_hash.lkpk_bytes, LKPK_HASH_BYTES)

        with self.assertRaises(AttributeError):
            setattr(lkpk_hash, 'lkpk_bytes', OTHER_HASH_BYTES)

    @mock.patch('src.common.crypto.keys.lkpk_hash.blake2b', return_value=LKPK_HASH_BYTES)
    def test_from_local_key_protection_key_discards_the_key_and_wraps_its_blake2b_digest(self, mock_blake2b: MagicMock) -> None:
        """Hash only the raw LKPK bytes and retain only the resulting digest."""
        local_key_protection_key = LocalKeyProtectionKey(LKPK_BYTES)

        lkpk_hash = LKPKHash.from_local_key_protection_key(local_key_protection_key)

        self.assertIs(type(lkpk_hash), LKPKHash)
        self.assertEqual(lkpk_hash.lkpk_bytes, LKPK_HASH_BYTES)
        mock_blake2b.assert_called_once_with(LKPK_BYTES)

    def test_equality_compares_only_lkpk_hash_instances_and_their_bytes(self) -> None:
        """Treat equal digest wrappers alike while rejecting other values and types."""
        lkpk_hash      = LKPKHash(LKPK_HASH_BYTES)
        equal_hash     = LKPKHash(LKPK_HASH_BYTES)
        different_hash = LKPKHash(OTHER_HASH_BYTES)

        self.assertTrue(lkpk_hash == equal_hash)
        self.assertFalse(lkpk_hash == different_hash)

        for other in (LKPK_HASH_BYTES, None, object()):
            with self.subTest(other=other):
                self.assertFalse(lkpk_hash == other)

    def test_inequality_is_the_exact_inverse_of_equality(self) -> None:
        """Keep explicit inequality consistent for equal, unequal, and foreign objects."""
        lkpk_hash      = LKPKHash(LKPK_HASH_BYTES)
        equal_hash     = LKPKHash(LKPK_HASH_BYTES)
        different_hash = LKPKHash(OTHER_HASH_BYTES)

        self.assertFalse(lkpk_hash != equal_hash)
        self.assertTrue( lkpk_hash != different_hash)
        self.assertTrue( lkpk_hash != LKPK_HASH_BYTES)

    def test_hash_matches_wrapped_bytes_and_supports_hash_collections(self) -> None:
        """Check that equal wrappers hash alike and match in dictionaries and sets."""
        lkpk_hash      = LKPKHash(LKPK_HASH_BYTES)
        equal_hash     = LKPKHash(LKPK_HASH_BYTES)
        different_hash = LKPKHash(OTHER_HASH_BYTES)

        self.assertEqual(hash(lkpk_hash), hash(LKPK_HASH_BYTES))
        self.assertEqual(hash(lkpk_hash), hash(equal_hash))
        self.assertEqual(len({lkpk_hash, equal_hash, different_hash}), 2)

        mapping = {lkpk_hash: 'local key'}
        self.assertEqual(mapping[equal_hash], 'local key')
