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

import hashlib
import unittest
import urllib.request

from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CryptoVarLength, DomainSeparator
from tests.utils import cd_unit_test, cleanup


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_BYTE = b'a'
TEST_KEY   = b'key'

EMPTY_MESSAGE                 = b''
TEST_MESSAGE                  = b'test_string'
DEFAULT_UNKEYED_DIGEST_HEX    = '0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8'
KEYED_PERSONALIZED_DIGEST_HEX = '49596cfc25e9c7a9fcae0d1689cf24b628f71d5fe15f60dd14a3d2b3c2006a4a'

TOO_LONG_KEYS  = ((CryptoVarLength.BLAKE2_KEY_MAX + 1)  * VALID_BYTE,
                  1000                                  * VALID_BYTE)
TOO_LONG_SALTS = ((CryptoVarLength.BLAKE2_SALT_MAX + 1) * VALID_BYTE,
                  1000                                  * VALID_BYTE)

TOO_LONG_PERSONALIZATION_STRINGS = ((CryptoVarLength.BLAKE2_PERSON_MAX + 1) * VALID_BYTE,
                                    1000                                    * VALID_BYTE)

INVALID_DIGEST_SIZES = (-1,
                        CryptoVarLength.BLAKE2_DIGEST_MIN - 1,
                        CryptoVarLength.BLAKE2_DIGEST_MAX + 1,
                        1000)

INVALID_TYPE_DIGEST =  CryptoVarLength.BLAKE2_DIGEST      * 'a'
TOO_SHORT_DIGEST    = (CryptoVarLength.BLAKE2_DIGEST - 1) * VALID_BYTE
TOO_LONG_DIGEST     = (CryptoVarLength.BLAKE2_DIGEST + 1) * VALID_BYTE


class TestBLAKE2b(unittest.TestCase):
    """\
    Because hash values of secure hash functions are unpredictable (i.e.
    indistinguishable from the output of a truly random function), it's
    hard to know whether the algorithm is implemented correctly.

    Known answer test (KAT), a.k.a. test vector, contains the known
    correct output value of the function under some known set of input
    values. With each successful KAT it becomes more and more certain
    that the implementation of the function is correct. On the other
    hand, any failing KAT indicates a problem within the implementation.

    TFC does its best to verify the BLAKE2b implementation is correct by
    using the full suite of BLAKE2b KATs available in the official
    BLAKE2 GitHub repository:
      https://github.com/BLAKE2/BLAKE2/blob/master/testvectors/blake2b-kat.txt
    """

    def setUp(self) -> None:
        """Pre-test actions."""
        self.unit_test_dir = cd_unit_test()

        kat_file_url  = 'https://raw.githubusercontent.com/BLAKE2/BLAKE2/master/testvectors/blake2b-kat.txt'
        kat_file_name = 'blake2b-kat.txt'

        # Download the test vector file.
        with urllib.request.urlopen(kat_file_url, timeout=30) as response:
            file_bytes = response.read()

        with open(kat_file_name, 'wb') as f:
            f.write(file_bytes)

        file_data = file_bytes.decode()

        # Verify the SHA256 hash of the test vector file.
        self.assertEqual('82fcb3cabe8ff6e1452849e3b2a26a3631f1e2b51beb62ffb537892d2b3e364f',
                         hashlib.sha256(file_bytes).hexdigest())

        # Parse the test vectors to a list of tuples: [(message1, key1, digest1), (message2, key2, digest2), ...]
        self.test_vectors = []

        trimmed_data = file_data[2:-1]             # Remove empty lines from the start and the end of the read data.
        test_vectors = trimmed_data.split('\n\n')  # Each tuple of test vector values is separated by an empty line.

        for test_vector in test_vectors:

            # Each value is hex-encoded, and has a tab-separated name
            # (in, key, hash) prepended to it that must be separated.
            message, key, digest = [bytes.fromhex(line.split('\t')[1]) for line in test_vector.split('\n')]

            self.test_vectors.append((message, key, digest))

        # Transpose the list of tuples to lists of messages, keys, and digests.
        # noinspection bad-argument-type
        messages, keys, digests = list(map(list, zip(*self.test_vectors)))

        # Verify that messages and digests are unique, and
        # that identical keys are used in every test vector.
        self.assertEqual(len(set(messages)), 256)
        self.assertEqual(len(    keys),      256)
        self.assertEqual(len(set(keys)),       1)
        self.assertEqual(len(set(digests)),  256)

    def tearDown(self) -> None:
        """Post-test actions."""
        cleanup(self.unit_test_dir)

    def test_blake2b_using_the_official_known_answer_tests(self) -> None:
        """Match keyed BLAKE2b output against all official test vectors."""
        for message, key, digest in self.test_vectors:
            purported_digest = blake2b(message, key, digest_size=CryptoVarLength.BLAKE2_DIGEST_MAX)
            self.assertEqual(purported_digest, digest)


class TestBLAKE2bWrapper(unittest.TestCase):
    """Test BLAKE2b wrapper output modes and invalid parameter handling."""

    def test_default_unkeyed_digest_matches_known_answer(self) -> None:
        """Match the default unkeyed 256-bit digest against a known answer."""
        self.assertEqual(DEFAULT_UNKEYED_DIGEST_HEX,
                         blake2b(EMPTY_MESSAGE).hex())

    def test_keyed_personalized_digest_matches_known_answer(self) -> None:
        """Match the keyed and domain-separated digest against a known answer."""
        self.assertEqual(KEYED_PERSONALIZED_DIGEST_HEX,
                         blake2b(TEST_MESSAGE, key=TEST_KEY, person=DomainSeparator.MESSAGE_KEY).hex())

    def test_invalid_size_key_raises_critical_error(self) -> None:
        """Reject keys longer than the BLAKE2b limit."""
        for invalid_key in TOO_LONG_KEYS:
            with self.assertRaises(SystemExit):
                blake2b(TEST_MESSAGE, key=invalid_key)

    def test_invalid_size_salt_raises_critical_error(self) -> None:
        """Reject salts longer than the BLAKE2b limit."""
        for invalid_salt in TOO_LONG_SALTS:
            with self.assertRaises(SystemExit):
                blake2b(TEST_MESSAGE, salt=invalid_salt)

    def test_invalid_size_personalization_string_raises_critical_error(self) -> None:
        """Reject personalization strings longer than the BLAKE2b limit."""
        for invalid_person in TOO_LONG_PERSONALIZATION_STRINGS:
            with self.assertRaises(SystemExit):
                blake2b(TEST_MESSAGE, person=invalid_person)

    def test_invalid_digest_size_raises_validation_error(self) -> None:
        """Reject digest sizes outside the BLAKE2b limits."""
        for invalid_digest_size in INVALID_DIGEST_SIZES:
            with self.subTest(digest_size=invalid_digest_size), self.assertRaisesRegex(ValidationError, 'digest_size'):
                blake2b(TEST_MESSAGE, digest_size=invalid_digest_size)

    @mock.patch('hashlib.blake2b', side_effect=ValueError('Hash library failure'))
    def test_hash_library_failure_raises_critical_error(self, mock_blake2b: MagicMock) -> None:
        """Terminate with the library's reason when hashing fails after validation."""
        with self.assertRaises(SystemExit) as context:
            blake2b(TEST_MESSAGE)

        self.assertEqual(context.exception.code, 1)
        self.assertIsInstance(context.exception.__cause__, CriticalError)
        self.assertEqual(str(context.exception.__cause__), 'Hash library failure')
        mock_blake2b.assert_called_once_with(TEST_MESSAGE,
                                            digest_size = CryptoVarLength.BLAKE2_DIGEST,
                                            key         = b'',
                                            salt        = b'',
                                            person      = b'')

    @mock.patch('hashlib.blake2b',
                return_value=MagicMock(digest=MagicMock(side_effect=[INVALID_TYPE_DIGEST])))
    def test_invalid_blake2b_digest_type_raises_critical_error(self, mock_blake2b: MagicMock) -> None:
        """Reject a non-bytes digest returned by hashlib."""
        with self.assertRaises(SystemExit):
            blake2b(TEST_MESSAGE)
        mock_blake2b.assert_called()

    @mock.patch('hashlib.blake2b', return_value=MagicMock(digest=(
            MagicMock(side_effect=[TOO_SHORT_DIGEST, TOO_LONG_DIGEST]))))
    def test_invalid_size_blake2b_digest_raises_critical_error(self, mock_blake2b: MagicMock) -> None:
        """Reject digests of unexpected length returned by hashlib."""
        with self.assertRaises(SystemExit):
            blake2b(TEST_MESSAGE)
        with self.assertRaises(SystemExit):
            blake2b(TEST_MESSAGE)

        mock_blake2b.assert_called()
