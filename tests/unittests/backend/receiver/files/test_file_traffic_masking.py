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

import stat
import unittest
import zlib

from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.receiver.files.contact_file_reception import PendingContactFiles
from src.backend.receiver.files.file_traffic_masking import process_assembled_file
from src.common.crypto.keys.keys_symmetric import LongFileKey
from src.common.crypto.pt_ct import FileInnerPT
from src.common.entities.window_uid import WindowUID
from src.common.statics import FileReceptionMode, Origin, Separator
from src.common.types_custom import BytesAssembledFile
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact
from tests.utils import cd_unit_test, cleanup, TFCTestCase


TS = datetime(2026, 9, 20, 13, 1)


class IsolatedDataDir:
    """Redirect received files into the current per-test directory."""

    RECEIVED_FILES = 'received_files'


class WindowDirectory:
    """Record contact-window selection while exposing an optional active window."""

    def __init__(self,
                 contact_window : Mock,
                 active_win     : O[Mock] = None
                 ) -> None:
        self.pending_contact_files = PendingContactFiles()
        self.contact_window            = contact_window
        self.active_win                = active_win
        self.requests: list[WindowUID] = []

    def get_or_create_window(self, window_uid: WindowUID) -> Mock:
        """Record and return the selected contact window."""
        self.requests.append(window_uid)
        return self.contact_window


class TestTrafficMaskedFileReception(TFCTestCase):
    """Test assembled-file validation, authentication, and safe creation."""

    def setUp(self) -> None:
        """Enter an isolated directory and build deterministic real objects."""
        directory = cd_unit_test()
        self.addCleanup(cleanup, directory)

        data_dir = patch('src.backend.receiver.files.contact_file_reception.DataDir', IsolatedDataDir)
        data_dir.start()

        self.addCleanup(data_dir.stop)
        self.contact  = create_contact()
        self.window   = Mock()
        self.windows  = WindowDirectory(self.window)
        self.settings = cast(Settings, cast(object, SimpleNamespace(max_decompress_size_mb=1, traffic_masking=False)))
        self.key      = LongFileKey(b'K' * 32)

    def payload(self, name: bytes, data: bytes, key: O[LongFileKey] = None) -> BytesAssembledFile:
        """Create a real sender-controlled encrypted file payload."""
        selected_key = key or self.key
        file_ct      = selected_key.encrypt_and_sign(FileInnerPT(zlib.compress(data)))
        return BytesAssembledFile(name
                                  + bytes(Separator.US_BYTE)
                                  + file_ct.ct_bytes
                                  + selected_key.raw_bytes)

    def process(self,
                payload  : BytesAssembledFile,
                settings : O[Settings]        = None,
                windows  : O[WindowDirectory] = None,
                *,
                origin   : Origin             = Origin.CONTACT,
                ) -> None:
        """Invoke the receiver with the fixture's contact identity."""
        process_assembled_file(TS, payload,
                               self.contact,
                               self.contact.nick,
                               settings or self.settings,
                               cast(WindowList, cast(object, windows or self.windows)),
                               origin=origin)

    def test_rejects_missing_separator_invalid_encoding_and_invalid_names(self) -> None:
        """Reject unsafe contact-supplied names before parsing ciphertext."""
        cases = ((BytesAssembledFile(b'no separator'), 'Error: Received file had an invalid structure.'),
                 (self.payload(b'\xff',      b'data'), 'Error: Received file name had an invalid encoding.'),
                 (self.payload(b'',          b'data'), 'Error: Received file had an invalid name.'),
                 (self.payload(b'bad/name',  b'data'), 'Error: Received file had an invalid name.'),
                 (self.payload(b'bad\nname', b'data'), 'Error: Received file had an invalid name.'))

        for payload, message in cases:
            with self.subTest(message=message):
                self.assert_se(message, self.process, payload)

        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()

    def test_rejects_short_ciphertext_and_invalid_key_material(self) -> None:
        """Validate both encrypted-field boundaries before authentication."""
        short = BytesAssembledFile(b'report.txt'
                                   + bytes(Separator.US_BYTE)
                                   + b'x' * 32)
        self.assert_se('Error: Decryption of file data failed.', self.process, short)

        valid_ct = self.key.encrypt_and_sign(FileInnerPT(zlib.compress(b'data')))
        zero_key = BytesAssembledFile(b'report.txt'
                                      + bytes(Separator.US_BYTE)
                                      + valid_ct.ct_bytes
                                      + bytes(32))

        self.assert_se('Error: Received file had an invalid key.', self.process, zero_key)
        self.assertFalse(Path('received_files').exists())

    def test_authentication_failure_has_no_storage_or_gui_side_effect(self) -> None:
        """Do not expose unauthenticated file contents to persistent storage."""
        encrypted         = self.payload(b'report.txt', b'secret', LongFileKey(b'J' * 32))
        wrong_key_payload = BytesAssembledFile(encrypted[:-32]
                                               + self.key.raw_bytes)

        self.assert_se('Error: Decryption of file data failed.', self.process, wrong_key_payload)
        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()

    def test_invalid_compression_raises_error_and_skips_file_storage(self) -> None:
        """Reject authenticated bytes that are not one complete compressed stream."""
        file_ct = self.key.encrypt_and_sign(FileInnerPT(b'not compressed'))
        payload = BytesAssembledFile(b'report.txt'
                                     + bytes(Separator.US_BYTE)
                                     + file_ct.ct_bytes
                                     + self.key.raw_bytes)

        self.assert_se('Error: Decompression failed.', self.process, payload)
        self.assertFalse(Path('received_files').exists())

    def test_valid_masked_file_waits_for_manual_approval(self) -> None:
        """Use the same memory-only approval path for traffic-masked files."""
        self.contact.file_reception = FileReceptionMode.ACCEPT_MANUALLY
        self.process(self.payload(b'report.txt', b'pending report'))

        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()
        notice, = self.windows.pending_contact_files.notices()
        self.assertEqual((notice.uid, notice.file_name), (str(WindowUID.for_contact(self.contact)), 'report.txt'))

    def test_outgoing_masked_file_copy_ignores_the_incoming_file_policy(self) -> None:
        """Save the sender's own copy even when the recipient's files are rejected."""
        self.contact.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY
        self.process(self.payload(b'sent.txt', b'outgoing report'), origin=Origin.USER)

        self.assertEqual(self.windows.pending_contact_files.notices(), [])
        self.assertEqual(Path('received_files/Alice/sent.txt.0').read_bytes(), b'outgoing report')
        self.window.add_new_message.assert_called_once()

    def test_valid_payload_stores_exact_bytes_and_reports_contact_window(self) -> None:
        """Store authenticated content with safe permissions and exact metadata."""
        contents = b'assembled confidential report'

        self.process(self.payload(b'report.txt', contents))

        saved_path = Path('received_files/Alice/report.txt.0')
        self.assertEqual(saved_path.read_bytes(), contents)
        self.assertEqual(saved_path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), 0)
        self.assertEqual(self.windows.requests, [WindowUID.for_contact(self.contact)])
        self.window.add_new_message.assert_called_once_with(
            TS,
            self.contact,
            Origin.CONTACT,
            "Stored file from Alice into 'report.txt.0'.",
            event_msg = True,
            file_name = 'report.txt.0',
            file_size = '29.0B',
            file_path = 'received_files/Alice/report.txt.0')

    def test_active_window_receives_unique_file_event_without_overwrite(self) -> None:
        """Route masked feedback to the active window and preserve existing bytes."""
        Path('received_files/Alice').mkdir(parents=True)
        Path('received_files/Alice/report.txt').write_bytes(b'original')

        active   = Mock()
        windows  = WindowDirectory(self.window, active)
        settings = cast(Settings, cast(object, SimpleNamespace(max_decompress_size_mb=1, traffic_masking=True)))

        self.process(self.payload(b'report.txt', b'new'), settings, windows)

        self.assertEqual(Path('received_files/Alice/report.txt').read_bytes(), b'original')
        saved_path = Path('received_files/Alice/report.txt.0')
        self.assertEqual(saved_path.read_bytes(), b'new')
        self.assertEqual(saved_path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), 0)
        self.assertEqual(windows.requests, [])
        self.window.add_new_message.assert_not_called()

        active.add_new_message.assert_called_once_with(
            TS,
            self.contact,
            Origin.CONTACT,
            "Stored file from Alice into 'report.txt.0'.",
            event_msg = True,
            file_name = 'report.txt.0',
            file_size = '3.0B',
            file_path = 'received_files/Alice/report.txt.0')


if __name__ == '__main__':
    unittest.main()
