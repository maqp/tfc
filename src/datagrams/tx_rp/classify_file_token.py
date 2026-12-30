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

from src.common.statics import DatagramHeader, DatagramTypeHR
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramLocal


class DatagramClassifyFileToken(DatagramLocal):
    """DatagramClassifyFileToken authorizes single file import from Networker to Destination Computer."""
    DATAGRAM_TYPE_HR = DatagramTypeHR.CLASSIFY_FILE

    def __init__(self,
                 classify_file_token : bytes,
                 timestamp           : O[datetime] = None,
                 ) -> None:
        """Validate the 256-bit prompt token."""
        validate_bytes(classify_file_token, label='classify file token', is_length=32)

        self.classify_file_token = classify_file_token
        self._timestamp          = timestamp

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the prompt token for the local Relay."""
        return bytes(DatagramHeader.CLASSIFY_FILE_TOKEN) + self.classify_file_token

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse an exactly 32-byte prompt token."""
        return cls(datagram_bytes, timestamp)
