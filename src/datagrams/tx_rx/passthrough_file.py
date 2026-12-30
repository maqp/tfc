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

import zlib

from datetime import datetime
from typing import Optional as O, Self

from src.common.crypto.pt_ct import CommandHeaderCT, PassthroughFileCT, PassthroughFilePT
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CompoundFieldLength, CompressionLiterals, CryptoVarLength, DatagramHeader, DatagramTypeHR, KeyLength, RelayLimits
from src.common.utils.encoding import decompress, ts_to_bytes
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramLocal


RAW_FILE        = b'\x00'
COMPRESSED_FILE = b'\x01'


class DatagramFilePassthrough(DatagramLocal):
    """Carry one encrypted file from Source to Destination through Relay."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.PASSTHROUGH_FILE
    MAX_NAME_BYTES   = 255
    CT_OVERHEAD      = KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG
    MAX_PAYLOAD_SIZE = CompoundFieldLength.CT_HEADER + CT_OVERHEAD + MAX_NAME_BYTES + 2 + RelayLimits.MAX_FILE_SIZE

    def __init__(self,
                 ct_header : CommandHeaderCT,
                 file_ct   : PassthroughFileCT,
                 timestamp : O[datetime] = None,
                 ) -> None:
        """Store the encrypted ratchet header and file."""
        validate_bytes(ct_header.ct_bytes, is_length=CompoundFieldLength.CT_HEADER)
        validate_bytes(file_ct.ct_bytes,
                       min_length = self.CT_OVERHEAD + 3,
                       max_length = self.MAX_PAYLOAD_SIZE - CompoundFieldLength.CT_HEADER)

        self.ct_header  = ct_header
        self.file_ct    = file_ct
        self._timestamp = timestamp

    def to_txp_rep_bytes(self) -> bytes:
        """Frame the ciphertext for Source to Relay transport."""
        return DatagramHeader.PASSTHROUGH_FILE + self.ct_header.ct_bytes + self.file_ct.ct_bytes

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse the ratchet header and bounded ciphertext received by Relay."""
        header_ct, file_ct = separate_header(datagram_bytes, CompoundFieldLength.CT_HEADER)
        return cls(CommandHeaderCT(header_ct), PassthroughFileCT(file_ct), timestamp)

    def to_rep_rxp_bytes(self) -> bytes:
        """Frame the same ciphertext with Relay's timestamp."""
        if self._timestamp is None:
            raise SoftError('Timestamp field is not set.')
        return (DatagramHeader.PASSTHROUGH_FILE
                + ts_to_bytes(self._timestamp)
                + self.ct_header.ct_bytes
                + self.file_ct.ct_bytes)

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse the ratchet header and bounded ciphertext received by Destination."""
        return cls.from_txp_rep_bytes(timestamp, datagram_bytes)


def serialize_passthrough_file(file_name: str, file_data: bytes) -> PassthroughFilePT:
    """Frame the file basename and contents for encryption."""
    try:
        name_bytes = file_name.encode()
    except UnicodeEncodeError as error:
        raise ValidationError('Passthrough file name was not valid UTF-8.') from error

    _validate_passthrough_file(file_name, name_bytes, file_data)
    return PassthroughFilePT(name_bytes + b'\x00' + file_data)


def pack_passthrough_file(plaintext: PassthroughFilePT) -> PassthroughFilePT:
    """Keep compression when it reduces the bytes crossing the data diode."""
    data       = plaintext.pt_bytes
    compressed = zlib.compress(data, level=CompressionLiterals.COMPRESSION_LEVEL)
    if len(compressed) < len(data):
        return PassthroughFilePT(COMPRESSED_FILE + compressed)
    return PassthroughFilePT(RAW_FILE + data)


def unpack_passthrough_file(plaintext: PassthroughFilePT, max_size_mb: int) -> PassthroughFilePT:
    """Unpack the authenticated payload within Receiver's decompression limit."""
    encoding, data = separate_header(plaintext.pt_bytes, 1)
    if encoding == COMPRESSED_FILE:
        # Round the protocol limit up for decompress(), then validate the exact file size when parsing.
        protocol_limit_mb = (RelayLimits.MAX_FILE_SIZE + DatagramFilePassthrough.MAX_NAME_BYTES + 1_000_000) // 1_000_000
        data = decompress(data, min(max_size_mb, protocol_limit_mb))
    elif encoding != RAW_FILE:
        raise ValidationError('Passthrough file used an unknown encoding.')

    if len(data) > max_size_mb * 1_000_000:
        raise ValidationError('Passthrough file exceeds the maximum decompressed file size.')
    return PassthroughFilePT(data)


def deserialize_passthrough_file(plaintext: PassthroughFilePT) -> tuple[str, bytes]:
    """Decode the authenticated payload and verify its proposed basename."""
    name_bytes, separator, file_data = plaintext.pt_bytes.partition(b'\x00')
    if not separator:
        raise ValidationError('Passthrough file name separator was missing.')
    try:
        file_name = name_bytes.decode()
    except UnicodeDecodeError as error:
        raise ValidationError('Passthrough file name was not valid UTF-8.') from error

    _validate_passthrough_file(file_name, name_bytes, file_data)
    return file_name, file_data


def _validate_passthrough_file(file_name  : str,
                               name_bytes : bytes,
                               file_data  : bytes,
                               ) -> None:
    """Enforce the same basename and file size limits at each endpoint."""
    if (not file_name or file_name in ('.', '..') or not file_name.isprintable()
            or '/' in file_name or '\\' in file_name):
        raise ValidationError('Passthrough file name must be a printable basename.')
    if len(name_bytes) > DatagramFilePassthrough.MAX_NAME_BYTES:
        raise ValidationError('Passthrough file name was too long.')
    if len(file_data) > RelayLimits.MAX_FILE_SIZE:
        raise ValidationError('Passthrough file was too large.')
