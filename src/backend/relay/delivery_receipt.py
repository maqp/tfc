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

from base64 import b85decode
from hmac import compare_digest

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import SoftError
from src.common.statics import Delay, DomainSeparator


DELIVERY_CHECKSUM_SIZE = 32
DELIVERY_NONCE_SIZE    = 32
DELIVERY_TRAILER_SIZE  = DELIVERY_NONCE_SIZE + DELIVERY_CHECKSUM_SIZE
DELIVERY_OVERHEAD      = DELIVERY_TRAILER_SIZE * 5 // 4  # Base85 uses five characters per four bytes.
FIRST_DELETE_TOKEN     = bytes(DELIVERY_CHECKSUM_SIZE)
DELIVERY_TIMEOUT       = (Delay.RELAY_CLIENT_CONNECT_TIMEOUT.value, 30)


def decode_delete_token(encoded: str) -> bytes:
    """Decode a fixed-length acknowledgement token from lowercase hexadecimal."""
    if len(encoded) != 2 * DELIVERY_CHECKSUM_SIZE:
        raise ValueError('Invalid delivery token length.')
    token = bytes.fromhex(encoded)
    if token.hex() != encoded:
        raise ValueError('Invalid delivery token encoding.')
    return token


def verify_delivery_response(received: bytes) -> tuple[bytes, bytes]:
    """Verify a complete bounded response before exposing any of its records.

    The checksum detects truncation and corruption; the Onion Service and URL
    token provide authentication. It is not a message authentication code.
    """
    if len(received) < DELIVERY_OVERHEAD:
        raise SoftError('Discarded incomplete delivery', output=False)

    try:
        trailer = b85decode(received[-DELIVERY_OVERHEAD:])
    except ValueError as error:
        raise SoftError('Discarded delivery with invalid trailer encoding', output=False) from error

    packet   = memoryview(received)[:-DELIVERY_OVERHEAD]
    nonce    = trailer[:DELIVERY_NONCE_SIZE]
    checksum = trailer[DELIVERY_NONCE_SIZE:]
    expected = blake2b(b''.join((packet, nonce)),
                       person      = DomainSeparator.RELAY_DELIVERY_CHECKSUM,
                       digest_size = DELIVERY_CHECKSUM_SIZE)
    if checksum == FIRST_DELETE_TOKEN or not compare_digest(checksum, expected):
        raise SoftError('Discarded delivery with invalid checksum', output=False)
    return packet.tobytes(), checksum
