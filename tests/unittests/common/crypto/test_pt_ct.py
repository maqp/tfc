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

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_symmetric import LongFileKey, LongMessageKey
from src.common.crypto.pt_ct import Ciphertext, FileInnerCT, MsgInnerCT, MulticastFileCT, Plaintext
from src.common.statics import AsmPacket, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

PLAINTEXT   = b'plaintext'
CIPHERTEXT  = b'ciphertext'
CONTROL_KEY = b'k' * KeyLength.SYMMETRIC_KEY


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                 Plaintext                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestPlaintext(unittest.TestCase):
    """Test immutable plaintext composition and assembly framing."""

    def test_bytes_length_and_concatenation_are_preserved(self) -> None:
        """Expose exact bytes and concatenate plaintext wrappers in order."""
        left     = Plaintext(PLAINTEXT)
        combined = left + Plaintext(b'-tail')

        self.assertEqual(len(left),         len(PLAINTEXT))
        self.assertEqual(left.pt_bytes,     PLAINTEXT)
        self.assertIs(   type(combined),    Plaintext)
        self.assertEqual(combined.pt_bytes, PLAINTEXT + b'-tail')

    @mock.patch('src.common.crypto.pt_ct.byte_padding', return_value=b'padded plaintext')
    def test_padding_returns_a_new_plaintext(self, mock_padding: MagicMock) -> None:
        """Delegate byte padding and keep the original wrapper unchanged."""
        original = Plaintext(PLAINTEXT)

        padded = original.apply_adding()

        self.assertIs(   type(padded),      Plaintext)
        self.assertEqual(padded.pt_bytes,   b'padded plaintext')
        self.assertEqual(original.pt_bytes, PLAINTEXT)
        mock_padding.assert_called_once_with(PLAINTEXT)

    def test_assembly_header_is_prepended_to_plaintext(self) -> None:
        """Prefix a one-byte assembly packet header."""
        framed = Plaintext(PLAINTEXT).prepend_asm_header(AsmPacket.M_S_HEADER)

        self.assertEqual(framed.pt_bytes, bytes(AsmPacket.M_S_HEADER) + PLAINTEXT)

    def test_non_assembly_header_raises_critical_error(self) -> None:
        """Fail closed before framing plaintext with an unintended header type."""
        with self.assertRaises(SystemExit):
            Plaintext(PLAINTEXT).prepend_asm_header(unchecked(b'a'))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                Ciphertext                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestCiphertext(unittest.TestCase):
    """Test immutable ciphertext composition, padding, and hashing."""

    def test_bytes_and_concatenation_are_preserved(self) -> None:
        """Expose exact bytes and concatenate ciphertext wrappers in order."""
        left     = Ciphertext(CIPHERTEXT)
        combined = left + Ciphertext(b'-tail')

        self.assertEqual(left.ct_bytes,     CIPHERTEXT)
        self.assertIs(   type(combined),    Ciphertext)
        self.assertEqual(combined.ct_bytes, CIPHERTEXT + b'-tail')

    @mock.patch('src.common.crypto.pt_ct.byte_padding', return_value=b'padded ciphertext')
    def test_padding_returns_a_new_ciphertext(self, mock_padding: MagicMock) -> None:
        """Delegate byte padding and keep the original wrapper unchanged."""
        original = Ciphertext(CIPHERTEXT)

        padded = original.apply_adding()

        self.assertIs(   type(padded),      Ciphertext)
        self.assertEqual(padded.ct_bytes,   b'padded ciphertext')
        self.assertEqual(original.ct_bytes, CIPHERTEXT)
        mock_padding.assert_called_once_with(CIPHERTEXT)

    def test_multicast_ciphertext_hash_covers_exact_ciphertext(self) -> None:
        """Return the BLAKE2b digest used for file-key lookup."""
        ciphertext = MulticastFileCT(CIPHERTEXT)

        self.assertEqual(ciphertext.ct_hash, blake2b(CIPHERTEXT))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Sender-Based Control                            │
# └───────────────────────────────────────────────────────────────────────────┘

class TestSenderBasedControl(unittest.TestCase):
    """Test appending typed sender-based control keys to inner ciphertexts."""

    def test_message_and_file_control_keys_are_appended(self) -> None:
        """Append each valid long-packet key and preserve the matching ciphertext type."""
        message = MsgInnerCT(CIPHERTEXT).add_sender_based_control_key(LongMessageKey(CONTROL_KEY))
        file    = FileInnerCT(CIPHERTEXT).add_sender_based_control_key(LongFileKey(CONTROL_KEY))

        self.assertIs(   type(message),    MsgInnerCT)
        self.assertEqual(message.ct_bytes, CIPHERTEXT + CONTROL_KEY)
        self.assertIs(   type(file),       FileInnerCT)
        self.assertEqual(file.ct_bytes,    CIPHERTEXT + CONTROL_KEY)

    def test_control_key_types_cannot_be_crossed(self) -> None:
        """Reject file keys on messages and message keys on files."""
        with self.assertRaises(SystemExit):
            MsgInnerCT(CIPHERTEXT).add_sender_based_control_key(unchecked(LongFileKey(CONTROL_KEY)))
        with self.assertRaises(SystemExit):
            FileInnerCT(CIPHERTEXT).add_sender_based_control_key(unchecked(LongMessageKey(CONTROL_KEY)))


if __name__ == '__main__':
    unittest.main()
