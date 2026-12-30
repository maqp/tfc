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
import hashlib
import unittest

from typing import Any, Optional as O
from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DummyID, FieldLength, MLKEMKeyMaterialType, OnionLiterals, SpecialHandle, WindowType
from src.common.utils import validators


VALID_ACCOUNT = OnionServicePrivateKey(b'\x81' * 32).onion_addr


def unchecked(value: object) -> Any:
    """Expose intentional invalid-boundary values to the runtime validator."""
    return value


def lists(nicks: O[list[str]] = None, groups: O[list[str]] = None) -> tuple[MagicMock, MagicMock]:
    """Build contact and group lookup boundaries with explicit stored names."""
    contacts   = MagicMock()
    group_list = MagicMock()
    contacts.get_list_of_nicks.return_value         = [MagicMock(value=value) for value in nicks  or []]
    group_list.get_list_of_group_names.return_value = [MagicMock(value=value) for value in groups or []]
    return contacts, group_list


class TestGenericValidators(unittest.TestCase):
    """Test reusable byte, type, and integer boundaries."""

    def test_type_validator_reports_the_label_expected_and_received_types(self) -> None:
        """Preserve a precise diagnostic at validation trust boundaries."""
        validators.validate_type('count', 1, int)
        with self.assertRaisesRegex(ValidationError, "type of 'count' was <class 'str'>"):
            validators.validate_type('count', '1', int)

    def test_bytes_validator_accepts_valid_constraints_and_rejects_each_violation(self) -> None:
        """Check length, emptiness, zero material, and alignment independently."""
        validators.validate_bytes(b'abc', label='payload', min_length=2, max_length=4, is_length=3,
                                  len_is_mul_of=3, not_all_zeros=True)
        cases = ((unchecked('text'), {},                      "type of 'value'"),
                 (b'a',              {'min_length': 2},       'at least 2'),
                 (b'abc',            {'max_length': 2},       'at most 2'),
                 (b'a',              {'is_length': 2},        'exactly 2'),
                 (b'',               {},                      'it was empty'),
                 (b'\x00',           {'not_all_zeros': True}, 'all zeroes'),
                 (b'abc',            {'len_is_mul_of': 2},    'remainder was 1'))
        for value, kwargs, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                validators.validate_bytes(value, **kwargs)
        validators.validate_bytes(b'', empty_allowed=True)
        with self.assertRaisesRegex(ValidationError, "type of 'label'"):
            validators.validate_bytes(b'a', label=unchecked(1))

    def test_strict_bytes_validation_escalates_the_same_failure_to_critical_error(self) -> None:
        """Use the deliberate strict mode only when invalid material cannot be recovered from."""
        with mock.patch('src.common.utils.validators.CriticalError') as critical:
            critical.side_effect = RuntimeError('critical')
            with self.assertRaisesRegex(RuntimeError, 'critical'):
                validators.validate_bytes(b'', strict=True)
        critical.assert_called_once_with("Expected bytestring to contain bytes but it was empty.")

    def test_ml_kem_material_requires_a_known_marker_and_nonzero_public_component(self) -> None:
        """Reject malformed hybrid-key material before it becomes cryptographic input."""
        valid = MLKEMKeyMaterialType.PUBLIC_KEY + b'k' * CryptoVarLength.ML_KEM_PUBLIC_KEY
        validators.validate_ml_kem_key_material(valid)
        for material, message in ((b'', 'exactly'),
                                  (b'\xff' + b'k' * CryptoVarLength.ML_KEM_PUBLIC_KEY, 'Invalid ML-KEM'),
                                  (MLKEMKeyMaterialType.PUBLIC_KEY + bytes(CryptoVarLength.ML_KEM_PUBLIC_KEY), 'all zeroes')):
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                validators.validate_ml_kem_key_material(material)

    def test_integer_validator_checks_type_sign_and_explicit_bounds(self) -> None:
        """Retain configured limits and the optional negative-value exception."""
        validators.validate_int(2, 'count', min_value=1, max_value=3)
        validators.validate_int(-1, negative_allowed=True)
        cases = ((unchecked('1'), {},               "type of 'value'"),
                 (-1,             {},               'positive'),
                 (1,              {'min_value': 2}, 'at least 2'),
                 (3,              {'max_value': 2}, 'at most 2'))
        for value, kwargs, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                validators.validate_int(value, **kwargs)
        with self.assertRaisesRegex(ValidationError, "type of 'key'"):
            validators.validate_int(1, unchecked(1))


class TestAddressAndRecipientValidators(unittest.TestCase):
    """Test Onion Addresses and collision-resistant recipient labels."""

    def test_nick_and_group_name_accept_the_maximum_padded_field_length(self) -> None:
        """Allow the final usable Unicode character before the padding limit."""
        contacts, groups = lists()
        name = 'ä' * (CryptoVarLength.PADDING - 1)

        validators.validate_nick(name, contacts, groups, MagicMock())
        validators.validate_group_name(name, contacts, groups)

    def test_onion_address_formatting_checks_length_and_ascii(self) -> None:
        """Strip spaces and line endings from bounded ASCII input."""
        formatted = f'{VALID_ACCOUNT[:7]} \r\n{VALID_ACCOUNT[7:]}'.ljust(validators.MAX_ONION_ADDRESS_INPUT_LENGTH)

        self.assertEqual(validators.remove_onion_address_whitespace(formatted), VALID_ACCOUNT)
        self.assertEqual(validators.remove_onion_address_whitespace('a\tb'), 'a\tb')
        with self.assertRaisesRegex(ValidationError, 'Invalid address length'):
            validators.remove_onion_address_whitespace(formatted + ' ')
        with self.assertRaisesRegex(ValidationError, 'Invalid characters in address'):
            validators.remove_onion_address_whitespace(VALID_ACCOUNT + '\u00a0')

    def test_onion_address_accepts_valid_identity_and_rejects_bad_or_reserved_input(self) -> None:
        """Validate the account encoding, checksum, local identity, and reserved placeholders."""
        validators.validate_onion_addr(VALID_ACCOUNT)

        cases = (('short', ValidationError, 'length'),
                 (VALID_ACCOUNT.upper(),       ValidationError, 'lower case'),
                 ('!' + VALID_ACCOUNT[1:],     ValidationError, 'Invalid characters'),
                 ('a' * len(VALID_ACCOUNT),    CheckInputError, 'Checksum error'),
                 (DummyID.DUMMY_CONTACT, ValidationError, 'reserved'),
                 (VALID_ACCOUNT,               ValidationError, 'own address'))

        for address, error, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(error, message):
                validators.validate_onion_addr(address, VALID_ACCOUNT if message == 'own address' else None)

        with mock.patch.object(validators.base64, 'b32decode', side_effect=validators.binascii.Error):
            with self.assertRaisesRegex(CheckInputError, 'Invalid address format'):
                validators.validate_onion_addr(VALID_ACCOUNT)

    def test_onion_address_rejects_a_valid_checksum_for_an_unsupported_version(self) -> None:
        """Reject unsupported Onion Service versions even when their checksum is valid."""
        public_key = base64.b32decode(VALID_ACCOUNT.upper())[:CryptoVarLength.ONION_SERVICE_PUBLIC_KEY]
        version    = b'\x02'
        checksum   = hashlib.sha3_256(bytes(OnionLiterals.ONION_ADDRESS_CHECKSUM_ID)
                                     + public_key + version).digest()[:FieldLength.ONION_ADDRESS_CHECKSUM]

        address = base64.b32encode(public_key + checksum + version).decode().lower()

        with self.assertRaisesRegex(ValidationError, 'Address must use Onion Service version 3'):
            validators.validate_onion_addr(address)

    def test_group_name_rejects_reserved_colliding_and_address_shaped_names(self) -> None:
        """Keep group labels distinct from protocol handles, contacts, and accounts."""
        contacts, groups = lists()
        validators.validate_group_name('Friends', contacts, groups)

        cases = (('',                               'empty'),
                 ('bad\nname',                      'printable'),
                 ('a' * CryptoVarLength.PADDING,    'less than'),
                 (DummyID.DUMMY_GROUP,        'reserved'),
                 (WindowType.SYSTEM_MESSAGES, 'reserved'),
                 (VALID_ACCOUNT,                    'format of an address'))

        for name, message in cases:
            with self.subTest(name=name), self.assertRaisesRegex(ValidationError, message):
                validators.validate_group_name(name, contacts, groups)

        contacts, groups = lists(['Alice'], ['Friends'])

        with self.assertRaisesRegex(ValidationError, 'nick of contact'):
            validators.validate_group_name('Alice', contacts, groups)
        with self.assertRaisesRegex(ValidationError, 'already exists'):
            validators.validate_group_name('Friends', contacts, groups)

    def test_nick_rejects_reserved_colliding_and_address_shaped_names(self) -> None:
        """Protect unique recipient selection labels at each visible collision boundary."""
        contacts, groups = lists()
        public_key       = MagicMock()
        validators.validate_nick('Alice', contacts, groups, public_key)

        cases = (('a' * CryptoVarLength.PADDING,      'shorter'),
                 ('bad\nname', 'printable'),          ('', 'empty'),
                 (SpecialHandle.USER.lower(),   'reserved nick'),
                 (SpecialHandle.SYSTEM_MESSAGE, 'reserved nick'),
                 (VALID_ACCOUNT,                      'format of an address'),
                 (DummyID.DUMMY_CONTACT,        'format of an address'))

        for nick, message in cases:
            with self.subTest(nick=nick), self.assertRaisesRegex(ValidationError, message):
                validators.validate_nick(nick, contacts, groups, public_key)

        contacts, groups = lists(['Bob'], ['Friends'])

        with self.assertRaisesRegex(ValidationError, 'already in use'):
            validators.validate_nick('Bob', contacts, groups, public_key)
        with self.assertRaisesRegex(ValidationError, 'group name'):
            validators.validate_nick('Friends', contacts, groups, public_key, MagicMock())
