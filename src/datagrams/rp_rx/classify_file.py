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
from src.common.utils.encoding import bytes_to_int, int_to_bytes, ts_to_bytes
from src.common.utils.validators import validate_bytes, validate_int
from src.datagrams.datagram import DatagramLocal


CLASSIFY_MAX_FRAGMENT_COUNT = (RelayLimits.MAX_FILE_SIZE + 256 + RelayLimits.FILE_FRAGMENT_SIZE - 1) // RelayLimits.FILE_FRAGMENT_SIZE


def validate_classified_file_name(file_name: str) -> None:
    """Reject traversal, nonportable basenames, and oversized UTF-8 names."""
    if (not file_name or file_name in ('.', '..') or not file_name.isprintable()
            or any(character in file_name for character in ('/', '\\', '\x00'))):
        raise ValidationError('Classified file name must be a printable basename.')
    try:
        name_bytes = file_name.encode()
    except UnicodeEncodeError as error:
        raise ValidationError('Classified file name was not valid UTF-8.') from error
    if len(name_bytes) > 255:
        raise ValidationError('Classified file name was too long.')


class DatagramClassifyFileCancel(DatagramLocal):
    """Cancel only the import authorized by the supplied prompt token."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.CLASSIFY_FILE

    def __init__(self,
                 classify_file_token : bytes,
                 timestamp           : datetime,
                 ) -> None:
        """Validate the token for the canceled prompt."""
        validate_bytes(classify_file_token, label='classify file token', is_length=32)

        self.classify_file_token = classify_file_token
        self._timestamp          = timestamp

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the cancellation for Receiver."""
        return bytes(DatagramHeader.CLASSIFY_FILE_CANCEL) + ts_to_bytes(self.ts) + self.classify_file_token

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse an exactly 32-byte cancellation token."""
        return cls(datagram_bytes, timestamp)


class DatagramClassifyCommit(DatagramLocal):
    """Pin the selected file's BLAKE2b-256 digest to one authorized token."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.CLASSIFY_FILE

    def __init__(self,
                 classify_file_token : bytes,
                 file_hash           : bytes,
                 timestamp           : datetime,
                 ) -> None:
        """Validate the prompt token and selected file digest."""
        validate_bytes(classify_file_token, label='classify file token', is_length=32)
        validate_bytes(file_hash, label='classified file hash', is_length=32)

        self.classify_file_token = classify_file_token
        self.file_hash           = file_hash
        self._timestamp          = timestamp

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the commitment before the file fragments."""
        return (bytes(DatagramHeader.CLASSIFY_COMMIT) + ts_to_bytes(self.ts)
                + self.classify_file_token + self.file_hash)

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse the fixed-size token and digest commitment."""
        validate_bytes(datagram_bytes, label='classify commit', is_length=64)
        return cls(datagram_bytes[:32], datagram_bytes[32:], timestamp)


class DatagramClassifyFileFragment(DatagramLocal):
    """Carry a numbered, bounded file slice with a checksum on the last slice."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.CLASSIFY_FILE

    def __init__(self,
                 classify_file_token : bytes,
                 packet_number       : int,
                 packet_total        : int,
                 payload_fragment    : bytes,
                 payload_checksum    : O[bytes],
                 timestamp           : datetime,
                 ) -> None:
        """Validate fragment bounds using the multicast fragment layout."""
        validate_bytes(classify_file_token, label='classify file token', is_length=32)
        if isinstance(packet_number, bool) or isinstance(packet_total, bool):
            raise ValidationError('Classify fragment numbers must be integers.')
        validate_int(packet_number,      label='packet_number', min_value=1, max_value=CLASSIFY_MAX_FRAGMENT_COUNT)
        validate_int(packet_total,       label='packet_total',  min_value=1, max_value=CLASSIFY_MAX_FRAGMENT_COUNT)
        validate_bytes(payload_fragment, label='classify fragment',         max_length=RelayLimits.FILE_FRAGMENT_SIZE)

        if packet_number > packet_total:
            raise ValidationError('Classify fragment number exceeded packet count.')
        if packet_number == packet_total:
            if payload_checksum is None:
                raise ValidationError('Final classify fragment was missing its checksum.')
            validate_bytes(payload_checksum, label='classify checksum', is_length=32)
        elif payload_checksum is not None:
            raise ValidationError('Only the last classify fragment may contain a checksum.')
        elif len(payload_fragment) != RelayLimits.FILE_FRAGMENT_SIZE:
            raise ValidationError('Non-final classify fragment had an invalid size.')

        self.classify_file_token = classify_file_token
        self.packet_number       = packet_number
        self.packet_total        = packet_total
        self.payload_fragment    = payload_fragment
        self.payload_checksum    = payload_checksum
        self._timestamp          = timestamp

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize token, one-based counters, payload, and optional checksum."""
        packet = (bytes(DatagramHeader.CLASSIFY_FILE_FRAGMENT) + ts_to_bytes(self.ts)
                  + self.classify_file_token + int_to_bytes(self.packet_number)
                  + int_to_bytes(self.packet_total) + self.payload_fragment)
        if self.payload_checksum is not None:
            packet += self.payload_checksum
        return packet

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse one bounded import fragment without allocating a complete file."""
        validate_bytes(datagram_bytes,
                       label      = 'classify fragment',
                       min_length = 49,
                       max_length = 48 + RelayLimits.FILE_FRAGMENT_SIZE + 32)
        token   = datagram_bytes[:32]
        number  = bytes_to_int(datagram_bytes[32:40])
        total   = bytes_to_int(datagram_bytes[40:48])
        payload = datagram_bytes[48:]

        checksum = None
        if number == total:
            if len(payload) <= 32:
                raise ValidationError('Final classify fragment was too short.')
            payload, checksum = payload[:-32], payload[-32:]
        return cls(token, number, total, payload, checksum, timestamp)
