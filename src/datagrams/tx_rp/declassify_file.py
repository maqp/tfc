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
from src.common.statics import DatagramHeader, DatagramTypeHR, RelayLimits
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramLocal


class DatagramDeclassifyFile(DatagramLocal):
    """Carry a deliberately unencrypted file from Source to the local Relay."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.DECLASSIFY_FILE
    MAX_NAME_BYTES   = 255

    def __init__(self,
                 file_name : str,
                 file_data : bytes,
                 timestamp : O[datetime] = None,
                 ) -> None:
        """Validate a portable basename and bounded plaintext file payload."""
        if not isinstance(file_name, str) or not file_name or file_name in ('.', '..'):
            raise ValidationError('Declassified file had an invalid name.')
        if any(character in file_name for character in ('/', '\\', '\x00')):
            raise ValidationError('Declassified file name must be a basename.')
        try:
            name_bytes = file_name.encode()
        except UnicodeEncodeError as error:
            raise ValidationError('Declassified file name was not valid UTF-8.') from error
        if len(name_bytes) > self.MAX_NAME_BYTES:
            raise ValidationError('Declassified file name was too long.')
        validate_bytes(file_data, label='declassified file', empty_allowed=True, max_length=RelayLimits.MAX_FILE_SIZE)

        self.file_name  = file_name
        self.file_data  = file_data
        self._timestamp = timestamp

    def to_txp_rep_bytes(self) -> bytes:
        """Frame the basename and raw contents without encryption."""
        return bytes(DatagramHeader.DECLASSIFY_FILE) + self.file_name.encode() + b'\x00' + self.file_data

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Decode the bounded wire payload and reject unsafe file names."""
        validate_bytes(datagram_bytes,
                       label      = 'declassified file datagram',
                       min_length = 2,
                       max_length = cls.MAX_NAME_BYTES + 1 + RelayLimits.MAX_FILE_SIZE)
        name_bytes, separator, file_data = datagram_bytes.partition(b'\x00')
        if not separator:
            raise ValidationError('Declassified file name separator was missing.')
        try:
            file_name = name_bytes.decode()
        except UnicodeDecodeError as error:
            raise ValidationError('Declassified file name was not valid UTF-8.') from error
        return cls(file_name, file_data, timestamp)
