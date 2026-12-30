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

import os
import unittest

from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.algorithms.padding import byte_padding, rm_padding_bytes
from src.common.statics import CryptoVarLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_BYTE = b'a'

PADDING_LENGTH     = CryptoVarLength.PADDING
TEST_MESSAGE       = b'test_string'
FULL_BLOCK_MESSAGE = PADDING_LENGTH * VALID_BYTE

INVALID_TYPE_PADDED     = PADDING_LENGTH       * 'a'
INVALID_SIZE_PADDED     = (PADDING_LENGTH + 1) * VALID_BYTE
UNEXPECTED_SIZE_PADDED  = PADDING_LENGTH       * VALID_BYTE
INVALID_PADDING         = (PADDING_LENGTH - 1) * VALID_BYTE + b'\x02'
TRUNCATED_PADDING_BLOCK = (PADDING_LENGTH - 1) * VALID_BYTE

EMPTY_MESSAGE_PADDED      = PADDING_LENGTH * b'\xff'
ONE_BYTE_MESSAGE_PADDED   = VALID_BYTE + (PADDING_LENGTH - 1) * b'\xfe'
FULL_BLOCK_MESSAGE_PADDED = FULL_BLOCK_MESSAGE + EMPTY_MESSAGE_PADDED

INVALID_TYPE_UNPADDED = ''
INVALID_SIZE_UNPADDED = FULL_BLOCK_MESSAGE


class TestBytePadding(unittest.TestCase):
    """The requirements of the PKCS #7 padding are as follows:

        1. The size of the padded message must be a multiple of the
           padding size (255 bytes in the case of TFC).
        2. If the length of the message to be padded is the same as
           padding size, a dummy block must be added.
        3. Removing the padding must not change the original message in
           any way.

    The unit tests of the pyca/cryptography library are available at
        https://github.com/pyca/cryptography/blob/master/tests/hazmat/primitives/test_padding.py
    """

    def test_length_of_the_padded_message_is_divisible_by_padding_size(self) -> None:
        """Pad messages to successive multiples of the configured block size."""
        padded_bytestring_lengths = set()

        for message_length in range(4 * PADDING_LENGTH):
            message = os.urandom(message_length)
            padded  = byte_padding(message)

            self.assertIsInstance(padded, bytes)
            self.assertEqual(len(padded) % PADDING_LENGTH, 0)

            padded_bytestring_lengths.add(len(padded))

        # Check that all messages were padded to multiples of
        # PADDING_LENGTH in the range of the loop above.
        self.assertEqual(padded_bytestring_lengths, {1 * PADDING_LENGTH, 2 * PADDING_LENGTH,
                                                     3 * PADDING_LENGTH, 4 * PADDING_LENGTH})

    def test_padding_matches_pkcs7_known_answers(self) -> None:
        """Match PKCS #7 padding at the empty, one-byte, and full-block boundaries."""
        test_vectors = [(b'',                  EMPTY_MESSAGE_PADDED),
                        (VALID_BYTE,           ONE_BYTE_MESSAGE_PADDED),
                        (FULL_BLOCK_MESSAGE,   FULL_BLOCK_MESSAGE_PADDED)]

        for message, expected_padded in test_vectors:
            self.assertEqual(byte_padding(message),             expected_padded)
            self.assertEqual(rm_padding_bytes(expected_padded), message)

    @mock.patch('src.common.crypto.algorithms.padding.padding.PKCS7')
    def test_invalid_padding_type_raises_critical_error(self, mock_pkcs7: MagicMock) -> None:
        """Reject a non-bytes padded message returned by cryptography."""
        padder = mock_pkcs7.return_value.padder.return_value
        padder.update.return_value   = ''
        padder.finalize.return_value = INVALID_TYPE_PADDED

        with self.assertRaises(SystemExit):
            byte_padding(TEST_MESSAGE)
        mock_pkcs7.assert_called()

    @mock.patch('src.common.crypto.algorithms.padding.padding.PKCS7')
    def test_invalid_padding_size_raises_critical_error(self, mock_pkcs7: MagicMock) -> None:
        """Reject padded output whose size is invalid or wrong for the input."""
        padder = mock_pkcs7.return_value.padder.return_value
        padder.update.return_value  = b''
        padder.finalize.side_effect = [INVALID_SIZE_PADDED,
                                       UNEXPECTED_SIZE_PADDED]

        with self.assertRaises(SystemExit):
            byte_padding(TEST_MESSAGE)
        with self.assertRaises(SystemExit):
            byte_padding(FULL_BLOCK_MESSAGE)

        mock_pkcs7.assert_called()

    def test_message_length_one_less_than_padding_size_does_not_add_a_dummy_block(self) -> None:
        """Keep a message one byte below the boundary within one padded block."""
        message = os.urandom(PADDING_LENGTH - 1)
        padded  = byte_padding(message)
        self.assertEqual(len(padded), PADDING_LENGTH)

    def test_message_length_equal_to_padding_size_adds_a_dummy_block(self) -> None:
        """Append a complete padding block to a full plaintext block."""
        message = os.urandom(PADDING_LENGTH)
        padded  = byte_padding(message)
        self.assertEqual(len(padded), 2 * PADDING_LENGTH)

    def test_removal_of_padding_does_not_alter_the_original_message(self) -> None:
        """Recover every original message across several padding boundaries."""
        for message_length in range(4 * PADDING_LENGTH):
            message = os.urandom(message_length)
            padded  = byte_padding(message)
            self.assertEqual(rm_padding_bytes(padded), message)

    @mock.patch('src.common.crypto.algorithms.padding.padding.PKCS7')
    def test_invalid_unpadded_output_raises_critical_error(self, mock_pkcs7: MagicMock) -> None:
        """Reject unpadded output with an invalid type or impossible length."""
        unpadder = mock_pkcs7.return_value.unpadder.return_value
        unpadder.update.side_effect   = [INVALID_TYPE_UNPADDED,
                                         INVALID_SIZE_UNPADDED]
        unpadder.finalize.side_effect = ['', b'']

        with self.assertRaises(SystemExit):
            rm_padding_bytes(EMPTY_MESSAGE_PADDED)
        with self.assertRaises(SystemExit):
            rm_padding_bytes(EMPTY_MESSAGE_PADDED)

        mock_pkcs7.assert_called()

    def test_malformed_padding_raises_value_error(self) -> None:
        """Reject empty, truncated, and internally inconsistent padding."""
        for malformed_padding in [b'', TRUNCATED_PADDING_BLOCK, INVALID_PADDING]:
            with self.assertRaises(ValueError):
                rm_padding_bytes(malformed_padding)
