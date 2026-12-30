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

from datetime import datetime
from typing import Optional as O, Self

from src.common.exceptions import ValidationError
from src.common.statics import B58Alphabet, CryptoVarLength, DatagramHeader, PublicKeyEncoding, RelayCommand
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayPublicKeyEdit(DatagramRelayCommand):
    """Overwrite absolute input positions using two 128-bit public-key prefixes.

    Empty positions are spaces. A full-input snapshot establishes the complete
    identities and encoding before edits are applied. The packet boundary gives
    the replacement length; no version or text-length field is needed.
    """

    PREFIX_LENGTH = 16
    OFFSET_LENGTH = 2
    FIXED_LENGTH  = 2 * PREFIX_LENGTH + 1 + OFFSET_LENGTH

    def __init__(self,
                 profile_prefix : bytes,
                 contact_prefix : bytes,
                 encoding       : PublicKeyEncoding | bytes,
                 offset         : int,
                 text           : bytes,
                 timestamp      : O[datetime] = None,
                 ) -> None:
        """Validate one bounded replacement and its identity prefixes."""
        validate_bytes(profile_prefix, label='profile_prefix', is_length=self.PREFIX_LENGTH)
        validate_bytes(contact_prefix, label='contact_prefix', is_length=self.PREFIX_LENGTH)
        try:
            key_encoding = PublicKeyEncoding(encoding)
        except (TypeError, ValueError) as error:
            raise ValidationError('Public-key edit had an invalid encoding.') from error

        validate_bytes(text,
                       label      = 'public_key_edit_text',
                       min_length = 1,
                       max_length = CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
        alphabet = (b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ234567 '
                    if key_encoding is PublicKeyEncoding.BASE32
                    else (B58Alphabet.B58_ALPHABET + ' ').encode('ascii'))
        if any(character not in alphabet for character in text):
            raise ValidationError('Public-key edit contained invalid characters.')

        max_length = (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY
                      if key_encoding is PublicKeyEncoding.BASE32
                      else CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)
        if type(offset) is not int or not 0 <= offset < max_length or offset + len(text) > max_length:
            raise ValidationError('Public-key edit had an invalid replacement range.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Public-key edit had an invalid timestamp.')

        self.profile_prefix = profile_prefix
        self.contact_prefix = contact_prefix
        self.encoding       = key_encoding
        self.offset         = offset
        self.text           = text
        self._timestamp     = timestamp

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the compact identities, encoding, offset, and replacement."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.PUBLIC_KEY_EDIT
                + self.profile_prefix
                + self.contact_prefix
                + self.encoding
                + self.offset.to_bytes(self.OFFSET_LENGTH)
                + self.text)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse and validate one compact replacement payload."""
        validate_bytes(datagram_bytes,
                       label      = 'public_key_edit',
                       min_length = cls.FIXED_LENGTH + 1,
                       max_length = cls.FIXED_LENGTH + CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
        return cls(datagram_bytes[:16],
                   datagram_bytes[16:32],
                   datagram_bytes[32:33],
                   int.from_bytes(datagram_bytes[33:35]),
                   datagram_bytes[35:],
                   timestamp)
