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

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.statics import DatagramHeader, DatagramTypeHR, KeyLength
from src.common.utils.validators import validate_bytes, validate_type
from src.datagrams.datagram import DatagramLocal


class DatagramRelayBufferKey(DatagramLocal):
    """Deliver Relay's persistent storage key without numbering, logging, or caching."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.RELAY_BUFFER_KEY

    def __init__(self,
                 buffer_key : BufferKey,
                 timestamp  : O[datetime] = None,
                 ) -> None:
        """Create the unlogged bootstrap datagram."""
        validate_type('buffer_key', buffer_key, BufferKey)
        if timestamp is not None:
            validate_type('timestamp', timestamp, datetime)

        self.__buffer_key = buffer_key
        self._timestamp   = timestamp

    @property
    def buffer_key(self) -> BufferKey:
        """Return the key used for all Relay storage."""
        return self.__buffer_key

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the unnumbered bootstrap header and key."""
        return DatagramHeader.RELAY_BUFFER_KEY + self.__buffer_key.raw_bytes

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse the exact bootstrap payload after stripping its header."""
        validate_bytes(datagram_bytes, label='relay_buffer_key', is_length=KeyLength.SYMMETRIC_KEY)
        return cls(BufferKey(datagram_bytes), timestamp)
