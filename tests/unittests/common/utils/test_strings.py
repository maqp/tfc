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

import unittest

from src.common.utils.strings import (
    separate_header,
    separate_headers,
    separate_trailer,
    split_byte_string,
    split_string,
    split_to_substrings,
)


class TestPacketSplitting(unittest.TestCase):
    """Test exact packet-field extraction without decoding binary data."""

    def test_fixed_width_splitters_keep_final_short_chunks(self) -> None:
        """Split text and bytes at each requested boundary without discarding data."""
        cases = ((1, ['c', 'y', 'p', 'h', 'e', 'r', 'p', 'u', 'n', 'k']),
                 (2, ['cy', 'ph', 'er', 'pu', 'nk']),
                 (3, ['cyp', 'her', 'pun', 'k']),
                 (5, ['cyphe', 'rpunk']),
                 (10, ['cypherpunk']),
                 (15, ['cypherpunk']))
        for width, expected in cases:
            with self.subTest(width=width):
                self.assertEqual(split_string('cypherpunk', width), expected)
                self.assertEqual(split_byte_string(b'cypherpunk', width), [chunk.encode() for chunk in expected])
        self.assertEqual(split_byte_string(b'', 3), [])
        self.assertEqual(split_string('', 3), [])

    def test_headers_and_trailers_preserve_every_packet_byte(self) -> None:
        """Separate sequential fields and suffixes in their protocol order."""
        self.assertEqual(separate_header(b'abcdef', 2),       (b'ab', b'cdef'))
        self.assertEqual(separate_headers(b'abcdef', [1, 2]), [b'a', b'bc', b'def'])
        self.assertEqual(separate_headers(b'payload', []),    [b'payload'])
        self.assertEqual(separate_trailer(b'abcdef', 2),      (b'abcd', b'ef'))

    def test_oversized_headers_keep_available_bytes_and_leave_empty_fields(self) -> None:
        """Preserve the short field when a declared header extends past the packet."""
        self.assertEqual(separate_headers(b'cypherpunk', [1, 2, 10]), [b'c', b'yp', b'herpunk', b''])
        self.assertEqual(separate_headers(b'ab', [3, 2]), [b'ab', b'', b''])

    def test_sliding_substrings_include_each_complete_window(self) -> None:
        """Produce overlapping candidates and none when the requested window is too long."""
        self.assertEqual(split_to_substrings(b'abcd', 2), [b'ab', b'bc', b'cd'])
        self.assertEqual(split_to_substrings(b'abcd', 4), [b'abcd'])
        self.assertEqual(split_to_substrings(b'ab', 3),   [])
