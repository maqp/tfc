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

from dataclasses import dataclass
from typing import ClassVar, Optional as O

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import ValidationError
from src.common.statics import EncodingLiteral, FieldLength
from src.common.utils.validators import validate_bytes, validate_onion_addr


class ConfirmationCode:
    """Confirmation code.

    This class provides type-safety,immutability, and encoding
    """

    def __init__(self, conf_code_bytes: O[bytes]) -> None:
        """Create new OnionServicePrivateKey object from bytes."""
        self.__conf_code_bytes = conf_code_bytes

    def __str__(self) -> str:
        """Printable representation of OnionServicePrivateKey."""
        if self.__conf_code_bytes is None:
            return ''
        return self.__conf_code_bytes.hex()

    def __eq__(self, other: object) -> bool:
        """Return True if other ConfirmationCode is equal to this object."""
        if not isinstance(other, ConfirmationCode):
            return False
        return self.__conf_code_bytes == other.__conf_code_bytes

    def __ne__(self, other: object) -> bool:
        """Return True if other ConfirmationCode is not equal to this object."""
        return not (self == other)

    @property
    def hr_code(self) -> str:
        """Return the human readable representation of this ConfirmationCode."""
        return str(self)

    @property
    def raw_bytes(self) -> bytes:
        """Export the confirmation code as bytes."""
        if self.__conf_code_bytes is None:
            raise ValueError('ConfirmationCode is not initialized.')
        return self.__conf_code_bytes

    @staticmethod
    def generate() -> 'ConfirmationCode':
        """Generate a new ConfirmationCode object."""
        return ConfirmationCode(os.getrandom(FieldLength.CONFIRM_CODE))

    @staticmethod
    def from_onion_address(onion_address: str) -> 'ConfirmationCode':
        """Generate a new ConfirmationCode object from a public key."""
        validate_onion_addr(onion_address)
        return ConfirmationCode(blake2b(onion_address.encode(), digest_size=FieldLength.CONFIRM_CODE))

    @staticmethod
    def from_hex(hex_code: str) -> 'ConfirmationCode':
        """Create a new OnionServicePrivateKey object from hex string."""
        code_text = ''.join(hex_code.split())

        if code_text == '':
            return ConfirmationCode(conf_code_bytes=None)

        conf_code_bytes = bytes.fromhex(code_text)

        if len(conf_code_bytes) != FieldLength.CONFIRM_CODE:
            raise ValueError('Invalid confirmation code length.')

        return ConfirmationCode(conf_code_bytes)


@dataclass(frozen=True, slots=True)
class ConfirmationCodeMigration:
    """\
    Carry a 12-bit migration code with a zero high nibble on the wire.

    The contact record uses high nibble 0 for an active code and high nibble 1
    for a Relay code held in reserve after Relay confirmation. The entire
    value 0xffff marks an empty slot, so 0x0000 remains a valid active code.
    Strip the reservation bit when restoring the code itself.
    """

    HEX_LENGTH              = EncodingLiteral.MIGRATION_CODE_BITS // 4
    ABSENT: ClassVar[bytes] = b'\xff\xff'
    RESERVED_BIT            = 0x10

    raw_bytes: bytes

    def __post_init__(self) -> None:
        """Reject invalid lengths and nonzero reserved bits."""
        validate_bytes(self.raw_bytes, is_length=FieldLength.MIGRATION_CONFIRM_CODE)
        if self.raw_bytes[0] & 0xf0:
            raise ValidationError('Migration confirmation code had nonzero reserved bits.')

    def __str__(self) -> str:
        """Return the three hexadecimal digits shown to the user."""
        return self.hr_code

    @property
    def hr_code(self) -> str:
        """Return the three hexadecimal digits shown to the user."""
        return self.raw_bytes.hex()[1:]

    def reserved_bytes(self) -> bytes:
        """Encode this Relay code as reserved in the contact record."""
        return bytes((self.raw_bytes[0] | self.RESERVED_BIT, self.raw_bytes[1]))

    @classmethod
    def from_hex(cls, hex_code: str) -> 'ConfirmationCodeMigration':
        """Parse a three-digit hexadecimal code entered by the user."""
        if len(hex_code) != cls.HEX_LENGTH:
            raise ValueError('Invalid migration confirmation code length.')
        return cls(bytes.fromhex(f'0{hex_code}'))
