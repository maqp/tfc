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

from typing import Sequence


def split_byte_string(bytestring : bytes,  # Bytestring to split
                      item_len   : int     # Length of each substring
                      ) -> list[bytes]:    # List of substrings
    """Split a bytestring into a list of specific length substrings."""
    return [bytestring[i:i + item_len] for i in range(0, len(bytestring), item_len)]


def split_string(string   : str,  # String to split
                 item_len : int   # Length of each substring
                 ) -> list[str]:  # List of substrings
    """Split a string into a list of specific length substrings."""
    return [string[i:i + item_len] for i in range(0, len(string), item_len)]


def separate_header(bytestring    : bytes,     # Bytestring to slice
                    header_length : int        # Number of header bytes to separate
                    ) -> tuple[bytes, bytes]:  # Header and payload
    """Separate `header_length` first bytes from a bytestring."""
    return bytestring[:header_length], bytestring[header_length:]


def separate_headers(bytestring         : bytes,          # Bytestring to slice
                     header_length_list : Sequence[int],  # Sequence of header lengths
                     ) -> list[bytes]:                    # Header and payload
    """Separate a list of headers from bytestring.

    Length of each header is determined in the `header_length_list`.
    """
    fields = []
    for header_length in header_length_list:
        field, bytestring = separate_header(bytestring, header_length)
        fields.append(field)
    fields.append(bytestring)

    return fields


def separate_trailer(bytestring     : bytes,    # Bytestring to slice
                     trailer_length : int       # Number of trailer bytes to separate
                     ) -> tuple[bytes, bytes]:  # Payload and trailer
    """Separate `trailer_length` last bytes from a bytestring.

    This saves space and makes trailer separation more readable.
    """
    return bytestring[:-trailer_length], bytestring[-trailer_length:]


def split_to_substrings(bytestring: bytes, length: int) -> list[bytes]:
    """Split byte string into all it's possible `length` long substrings."""
    substrings = []
    for i in range(0, len(bytestring) - length + 1):
        substrings.append(bytestring[i:length + i])

    return substrings
