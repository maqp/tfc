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
import binascii
import hmac

from src.common.crypto.algorithms.blake2b import blake2b


PRINTABLE_PSK_CHECKSUM_SIZE = 7
PRINTABLE_PSK_GROUP_SIZE    = 5
PRINTABLE_PSK_ALPHABET      = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')


def encode_printable_psk(psk_data: bytes) -> str:
    """Return Base32 printable PSK data with a truncated BLAKE2b checksum."""
    checked_data = psk_data + blake2b(psk_data, digest_size=PRINTABLE_PSK_CHECKSUM_SIZE)
    return base64.b32encode(checked_data).decode().rstrip('=').upper()


def decode_printable_psk(encoded_psk: str) -> bytes:
    """Return printable PSK payload after Base32 and checksum validation."""
    psk_text = clean_printed_psk_text(encoded_psk)
    padding  = '=' * ((8 - len(psk_text) % 8) % 8)

    try:
        checked_data = base64.b32decode(psk_text + padding, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError('Invalid printed PSK encoding.') from exc

    # Base32 decoding ignores unused tail bits; reject alternate spellings of the same bytes.
    if base64.b32encode(checked_data).decode().rstrip('=') != psk_text:
        raise ValueError('Invalid printed PSK encoding.')

    if len(checked_data) <= PRINTABLE_PSK_CHECKSUM_SIZE:
        raise ValueError('Invalid printed PSK.')

    psk_data = checked_data[:-PRINTABLE_PSK_CHECKSUM_SIZE]
    checksum = checked_data[-PRINTABLE_PSK_CHECKSUM_SIZE:]

    expected_checksum = blake2b(psk_data, digest_size=PRINTABLE_PSK_CHECKSUM_SIZE)
    if not hmac.compare_digest(checksum, expected_checksum):
        raise ValueError('Invalid printed PSK checksum.')

    return psk_data


def clean_printed_psk_text(encoded_psk: str) -> str:
    """Return uppercase printed PSK text without grouping whitespace."""
    psk_text = ''.join(char.upper() for char in encoded_psk if not char.isspace() and char != '-')
    if any(char not in PRINTABLE_PSK_ALPHABET for char in psk_text):
        raise ValueError('Printed PSK contains invalid Base32 characters.')

    return psk_text


def printable_psk_encoded_length(data_length: int) -> int:
    """Return unpadded Base32 length for printable PSK data."""
    checked_length = data_length + PRINTABLE_PSK_CHECKSUM_SIZE
    return -(-(checked_length * 8) // 5)


def printable_psk_groups(encoded_psk: str) -> list[tuple[str, str]]:
    """Return two-letter identifiers and 5-character PSK groups."""
    groups: list[tuple[str, str]] = []
    for index in range(0, len(encoded_psk), PRINTABLE_PSK_GROUP_SIZE):
        group_index = index // PRINTABLE_PSK_GROUP_SIZE
        groups.append((_group_identifier(group_index), encoded_psk[index:index + PRINTABLE_PSK_GROUP_SIZE]))

    return groups


def _group_identifier(index: int) -> str:
    """Return AA, AB, ... style identifiers for printable PSK groups."""
    if index < 0 or index >= 26 * 26:
        raise ValueError('Printable PSK group index is out of range.')

    return chr(ord('A') + index // 26) + chr(ord('A') + index % 26)
