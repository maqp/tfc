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

from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.exceptions import ValidationError
from src.common.statics import FieldLength
from tests.utils import nick_to_onion_address


CONFIRM_CODE = b'\xab'
OTHER_CODE   = b'\xcd'


class TestConfirmationCode(unittest.TestCase):
    """Test confirmation-code construction, generation, and parsing."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Representation                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initialized_code_exposes_hex_and_raw_representations(self) -> None:
        """Preserve confirmation bytes and render them as lower-case hexadecimal."""
        confirmation_code = ConfirmationCode(CONFIRM_CODE)

        self.assertEqual(str(confirmation_code), 'ab')
        self.assertEqual(confirmation_code.hr_code, 'ab')
        self.assertIs(confirmation_code.raw_bytes, CONFIRM_CODE)

        with self.assertRaises(AttributeError):
            setattr(confirmation_code, 'raw_bytes', OTHER_CODE)

    def test_empty_code_has_no_raw_bytes(self) -> None:
        """Represent an omitted code as empty text and reject byte export."""
        confirmation_code = ConfirmationCode(None)

        self.assertEqual(str(confirmation_code), '')
        self.assertEqual(confirmation_code.hr_code, '')
        with self.assertRaisesRegex(ValueError, 'ConfirmationCode is not initialized.'):
            _ = confirmation_code.raw_bytes

    def test_equality_and_inequality_compare_only_confirmation_codes(self) -> None:
        """Compare wrapped bytes while rejecting foreign object types."""
        confirmation_code = ConfirmationCode(CONFIRM_CODE)

        self.assertTrue(confirmation_code  == ConfirmationCode(CONFIRM_CODE))
        self.assertFalse(confirmation_code == ConfirmationCode(OTHER_CODE))
        self.assertFalse(confirmation_code == CONFIRM_CODE)
        self.assertFalse(confirmation_code != ConfirmationCode(CONFIRM_CODE))
        self.assertTrue(confirmation_code  != ConfirmationCode(OTHER_CODE))
        self.assertTrue(confirmation_code  != CONFIRM_CODE)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Code Creation                                │
    # └───────────────────────────────────────────────────────────────────────────┐

    @mock.patch('src.common.entities.confirm_code.os.getrandom', return_value=CONFIRM_CODE)
    def test_generate_wraps_system_randomness_of_the_protocol_length(self, mock_getrandom: MagicMock) -> None:
        """Request exactly one confirmation-code byte from the operating system."""
        confirmation_code = ConfirmationCode.generate()

        self.assertEqual(confirmation_code.raw_bytes, CONFIRM_CODE)
        mock_getrandom.assert_called_once_with(FieldLength.CONFIRM_CODE)

    @mock.patch('src.common.entities.confirm_code.blake2b', return_value=CONFIRM_CODE)
    def test_from_onion_address_hashes_a_valid_encoded_address(self, mock_blake2b: MagicMock) -> None:
        """Derive the code from the validated onion address bytes."""
        onion_address     = nick_to_onion_address('Alice')
        confirmation_code = ConfirmationCode.from_onion_address(onion_address)

        self.assertEqual(confirmation_code.raw_bytes, CONFIRM_CODE)
        mock_blake2b.assert_called_once_with(onion_address.encode(), digest_size=FieldLength.CONFIRM_CODE)

    @mock.patch('src.common.entities.confirm_code.blake2b')
    def test_from_onion_address_rejects_invalid_addresses_before_hashing(self, mock_blake2b: MagicMock) -> None:
        """Validate externally supplied addresses before deriving a confirmation code."""
        with self.assertRaises(ValidationError):
            ConfirmationCode.from_onion_address('invalid')
        mock_blake2b.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Hex Parsing                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_from_hex_accepts_whitespace_and_empty_input(self) -> None:
        """Remove whitespace from the code and preserve a blank entry."""
        self.assertEqual(ConfirmationCode.from_hex(' ab\n').raw_bytes, CONFIRM_CODE)
        self.assertEqual(str(ConfirmationCode.from_hex(' \t')), '')

    def test_from_hex_rejects_malformed_or_wrong_length_codes(self) -> None:
        """Reject non-hexadecimal strings and decoded values outside protocol length."""
        with self.assertRaises(ValueError):
            ConfirmationCode.from_hex('zz')
        with self.assertRaisesRegex(ValueError, 'Invalid confirmation code length.'):
            ConfirmationCode.from_hex('abcd')


class TestConfirmationCodeMigration(unittest.TestCase):
    """Test the user-visible, wire, and reserved forms of a migration code."""

    def test_codes_keep_three_hex_digits_and_reserve_only_the_storage_form(self) -> None:
        """Keep leading zeros and all 12 code bits through formatting and reservation."""
        cases = (('000', '000', b'\x00\x00', b'\x10\x00'),
                 ('0AB', '0ab', b'\x00\xab', b'\x10\xab'),
                 ('fff', 'fff', b'\x0f\xff', b'\x1f\xff'))
        for text, display, raw, reserved in cases:
            with self.subTest(text=text):
                code = ConfirmationCodeMigration.from_hex(text)
                self.assertEqual(str(code), display)
                self.assertEqual(code.hr_code, display)
                self.assertEqual(code.raw_bytes, raw)
                self.assertEqual(code.reserved_bytes(), reserved)
                self.assertEqual(code.raw_bytes, raw)

    def test_hex_parser_requires_three_hexadecimal_digits(self) -> None:
        """Reject short, blank, oversized, and non-hexadecimal entries."""
        for text in ('', 'ab', 'abcd'):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, 'Invalid migration confirmation code length'):
                ConfirmationCodeMigration.from_hex(text)
        with self.assertRaises(ValueError):
            ConfirmationCodeMigration.from_hex('abg')

    def test_wire_code_rejects_reserved_and_empty_slot_encodings(self) -> None:
        """Accept only active two-byte codes with a zero high nibble."""
        for raw in (b'\x10\xab', ConfirmationCodeMigration.ABSENT):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValidationError, 'nonzero reserved bits'):
                ConfirmationCodeMigration(raw)
        with self.assertRaisesRegex(ValidationError, 'exactly 2 bytes'):
            ConfirmationCodeMigration(b'\xab')
