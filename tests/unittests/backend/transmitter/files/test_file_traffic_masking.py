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

import random
import unittest
import zlib

from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.transmitter.files.file_traffic_masking import TrafficMaskedFile
from src.common.crypto.keys.keys_symmetric import LongFileKey
from src.common.crypto.pt_ct import FileInnerCT
from src.common.entities.payload import FilePayload
from src.common.exceptions import SoftError
from src.common.statics import CompoundFieldLength, CryptoVarLength, FieldLength, KeyLength, Separator
from src.common.utils.encoding import bytes_to_int
from src.common.utils.strings import separate_headers
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact
from tests.utils import TFCTestCase


class TestTrafficMaskedFile(TFCTestCase):
    """Test validation, encryption, packetization, and delivery estimates."""

    def setUp(self) -> None:
        """Create isolated storage, deterministic settings, and a real key."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.settings = SimpleNamespace(tm_static_delay=1.0, tm_random_delay=2.0)
        self.key = LongFileKey(b'K' * KeyLength.SYMMETRIC_KEY)

    def create_file(self, name: str, data: bytes) -> Path:
        """Create a test file within the per-test temporary directory."""
        path = Path(self.directory.name) / name
        path.write_bytes(data)
        return path

    def build(self, path: Path, recipients: tuple[object, ...] = (object(),)) -> TrafficMaskedFile:
        """Build a file while replacing only the random-key generation boundary."""
        with patch('src.backend.transmitter.files.file_traffic_masking.LongFileKey', return_value=self.key):
            return TrafficMaskedFile(path, recipients, cast(Settings, cast(object, self.settings)))

    def test_properties_final_layout_encryption_and_payload(self) -> None:
        """Preserve metadata and wrap compressed bytes with a real authenticated cipher."""
        contents = (b'confidential report\n' * 40)
        path = self.create_file('report.txt', contents)
        prepared = self.build(path)

        self.assertEqual(prepared.file_name, 'report.txt')
        self.assertEqual(prepared.file_name_bytes, b'report.txt')
        self.assertEqual(prepared.file_size, len(contents))
        self.assertEqual(bytes_to_int(prepared.file_size_bytes), len(contents))
        self.assertIn('B', prepared.file_size_hr)

        eta, size, remainder = separate_headers(
            bytes(prepared._plaintext_bytes),  # noqa: SLF001 - exact wire layout is the contract
            [FieldLength.FILE_ETA_FIELD, FieldLength.FILE_SIZE_FIELD],
        )
        name, controlled_ct = remainder.split(Separator.US_BYTE, 1)
        self.assertEqual(bytes_to_int(eta), 4)
        self.assertEqual(bytes_to_int(size), len(contents))
        self.assertEqual(name, b'report.txt')
        self.assertEqual(controlled_ct[-KeyLength.SYMMETRIC_KEY:], self.key.raw_bytes)

        inner_ct = FileInnerCT(controlled_ct[:-KeyLength.SYMMETRIC_KEY])
        self.assertEqual(zlib.decompress(self.key.auth_and_decrypt(inner_ct).pt_bytes), contents)
        payload = prepared.to_payload()
        self.assertIsInstance(payload, FilePayload)
        self.assertEqual(len(payload), prepared.count_number_of_packets())

    def test_delivery_time_scales_with_packets_recipients_and_delays(self) -> None:
        """Include recipient fanout, command gaps, and queue polling in the ETA."""
        file_bytes = random.Random(1).randbytes(2_000)
        prepared = self.build(self.create_file('large.bin', file_bytes), (object(), object(), object()))
        packet_count = prepared.count_number_of_packets()
        eta_bytes, eta_hr = prepared.update_delivery_time()
        total_time = 3 * packet_count * 2.0 * 2 + packet_count * 0.1

        self.assertGreater(packet_count, 1)
        self.assertEqual(bytes_to_int(eta_bytes), round(total_time))
        self.assertEqual(eta_hr, str(timedelta(seconds=int(total_time))))

    def test_rejects_missing_empty_and_overlong_files(self) -> None:
        """Reject every invalid filesystem and fixed-header boundary."""
        missing = Path(self.directory.name) / 'missing'
        empty = self.create_file('empty', b'')
        max_name = 'a' * (CryptoVarLength.PADDING - CompoundFieldLength.FILE_HEADER)
        overlong = self.create_file(max_name, b'x')

        for message, path in (('Error: File not found.', missing),
                              ('Error: File is empty.', empty),
                              ('Error: File name is too long.', overlong)):
            with self.subTest(message=message):
                with self.assertRaises(SoftError) as raised:
                    self.build(path)
                self.assertEqual(raised.exception.args[0], message)
                self.assertTrue(raised.exception.clear_before)

    def test_filename_limit_counts_encoded_bytes_and_accepts_the_last_usable_byte(self) -> None:
        """Keep both ASCII and Unicode names within the fixed transmission header."""
        name_limit = CryptoVarLength.PADDING - CompoundFieldLength.FILE_HEADER
        unicode_name = 'é' * ((name_limit - 1) // 2) + 'a' * ((name_limit - 1) % 2)
        for name in ('a' * (name_limit - 1), unicode_name):
            with self.subTest(unicode='é' in name):
                self.assertEqual(len(name.encode()), name_limit - 1)
                prepared = self.build(self.create_file(name, b'x'))
                self.assertEqual(prepared.file_name_bytes, name.encode())
                with self.assertRaisesRegex(SoftError, 'File name is too long'):
                    self.build(self.create_file(name + 'a', b'x'))

    @patch('src.backend.receiver.files.file_traffic_masking.process_assembled_file')
    def test_short_and_long_payloads_reassemble_the_original_file(self, process_file: Mock) -> None:
        """Remove packet metadata and recover the same filename and content at the Receiver boundary."""
        contents_by_size = (b'hello', random.Random(1).randbytes(2_000))
        contact = create_contact()
        timestamp = datetime(2026, 2, 3)
        for contents in contents_by_size:
            with self.subTest(size=len(contents)):
                process_file.reset_mock()
                prepared = self.build(self.create_file('report.txt', contents))
                payload = prepared.to_payload()
                self.assertEqual(len(payload) > 1, len(contents) > 5)
                self.assertEqual(len(payload), prepared.count_number_of_packets())
                payload.assemble_and_store_file(
                    timestamp, contact, cast(WindowList, cast(object, SimpleNamespace(settings=self.settings))))
                process_file.assert_called_once()
                assembled = process_file.call_args.args[1]
                name, controlled_ct = assembled.split(Separator.US_BYTE, 1)
                self.assertEqual(name, b'report.txt')
                self.assertEqual(controlled_ct[-KeyLength.SYMMETRIC_KEY:], self.key.raw_bytes)
                inner_ct = FileInnerCT(controlled_ct[:-KeyLength.SYMMETRIC_KEY])
                self.assertEqual(zlib.decompress(self.key.auth_and_decrypt(inner_ct).pt_bytes), contents)


if __name__ == '__main__':
    unittest.main()
