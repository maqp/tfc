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

from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile


class TestDatagramDeclassifyFile(unittest.TestCase):
    """Test deliberate plaintext framing and portable filename boundaries."""

    def test_wire_round_trip_preserves_name_contents_and_timestamp(self) -> None:
        """Preserve Unicode, whitespace, empty files, and binary contents verbatim."""
        timestamp = datetime(2026, 10, 30, 12)
        for name in ('report.txt', ' résumé 🧅.txt ', 'a' * 255, 'é' * 127 + 'a'):
            for data in (b'', b'plaintext\x00\xff\x00contents'):
                with self.subTest(name=name, data=data):
                    datagram = DatagramDeclassifyFile(name, data)
                    payload  = name.encode() + b'\x00' + data
                    self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.DECLASSIFY_FILE) + payload)
                    self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.DECLASSIFY_FILE)
                    restored = DatagramDeclassifyFile.from_txp_rep_bytes(timestamp, payload)
                    self.assertEqual(restored.file_name, name)
                    self.assertEqual(restored.file_data, data)
                    self.assertIs(restored.ts, timestamp)
                    self.assertEqual(restored.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())

    def test_constructor_rejects_unsafe_names_and_invalid_utf8(self) -> None:
        """Reject non-names, path components, separators, and encoding failures."""
        invalid_names = (None, 1, b'name', '', '.', '..', 'dir/file', 'dir\\file', 'name\x00suffix',
                         '\ud800', 'a' * 256, 'é' * 128)
        for name in invalid_names:
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    DatagramDeclassifyFile(cast(str, name), b'file')

    def test_parser_rejects_bad_framing_encoding_and_unsafe_names(self) -> None:
        """Reject missing framing and decode failures before accepting a file."""
        timestamp = datetime(2026, 10, 30, 12)
        invalid_payloads = (b'', b'a', b'name without separator', b'\xff\x00data', b'\x00data',
                            b'.\x00data', b'..\x00data', b'dir/file\x00data', b'dir\\file\x00data',
                            b'a' * 256 + b'\x00data', ('é' * 128).encode() + b'\x00data')
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    DatagramDeclassifyFile.from_txp_rep_bytes(timestamp, payload)

    def test_payload_limits_apply_to_constructor_and_wire_parser(self) -> None:
        """Accept the exact file and wire limits and reject the next byte."""
        timestamp = datetime(2026, 10, 30, 12)
        with patch('src.datagrams.tx_rp.declassify_file.RelayLimits', SimpleNamespace(MAX_FILE_SIZE=4)):
            datagram = DatagramDeclassifyFile('a' * 255, b'data', timestamp)
            payload  = datagram.to_txp_rep_bytes()[1:]
            self.assertEqual(DatagramDeclassifyFile.from_txp_rep_bytes(timestamp, payload).file_data, b'data')
            invalid_data: tuple[object, ...] = (b'data!', 'text', bytearray(b'data'))
            for data in invalid_data:
                with self.subTest(data=data):
                    with self.assertRaises(ValidationError):
                        DatagramDeclassifyFile('name', cast(bytes, data))
            invalid_payloads: tuple[object, ...] = (payload + b'!', b'name\x00data!', 'name\x00data')
            for invalid in invalid_payloads:
                with self.subTest(payload=invalid):
                    with self.assertRaises(ValidationError):
                        DatagramDeclassifyFile.from_txp_rep_bytes(timestamp, cast(bytes, invalid))


if __name__ == '__main__':
    unittest.main()
