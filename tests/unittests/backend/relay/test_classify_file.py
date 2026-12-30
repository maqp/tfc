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

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src.backend.relay.classify_file import ClassifyFileUpload, read_classified_file
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import ValidationError
from src.common.statics import RelayLimits
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileFragment


class TestClassifyFileUpload(unittest.TestCase):
    """Verify that file snapshots produce bounded, ordered, committed fragments."""

    def test_fragments_commit_snapshot_and_checksum_only_final_fragment(self) -> None:
        """Reassemble empty, boundary-sized, and multiple-fragment snapshots exactly."""
        name = 'résumé.txt'
        size = RelayLimits.FILE_FRAGMENT_SIZE
        for data_size in (0, size - len(name.encode()) - 1, size * 2):
            with self.subTest(data_size=data_size):
                data   = b'd' * data_size
                upload = ClassifyFileUpload(b't' * 32, name, data)
                commit, *fragments = upload.to_fragments()
                self.assertIsInstance(commit, DatagramClassifyCommit)
                assert isinstance(commit, DatagramClassifyCommit)
                self.assertEqual(commit.classify_file_token, upload.token)
                self.assertEqual(commit.file_hash, blake2b(data))

                payload = name.encode() + b'\x00' + data
                total   = (len(payload) + size - 1) // size
                self.assertEqual(len(fragments), total)
                for number, fragment in enumerate(fragments, start=1):
                    self.assertIsInstance(fragment, DatagramClassifyFileFragment)
                    assert isinstance(fragment, DatagramClassifyFileFragment)
                    self.assertEqual(fragment.classify_file_token, upload.token)
                    self.assertEqual(fragment.ts, commit.ts)
                    self.assertEqual(fragment.packet_number, number)
                    self.assertEqual(fragment.packet_total, total)
                    self.assertEqual(fragment.payload_fragment, payload[(number - 1) * size:number * size])
                    self.assertEqual(fragment.payload_checksum, blake2b(payload) if number == total else None)


class TestReadClassifiedFile(unittest.TestCase):
    """Verify input validation and bounded snapshots of regular files."""

    def test_read_snapshots_empty_and_limit_sized_files(self) -> None:
        """Retain selected bytes even when the original file changes afterward."""
        with (TemporaryDirectory() as directory,
              patch('src.backend.relay.classify_file.RelayLimits', SimpleNamespace(MAX_FILE_SIZE=4))):
            path = Path(directory) / 'résumé.txt'
            for data in (b'', b'data'):
                with self.subTest(data=data):
                    path.write_bytes(data)
                    upload = read_classified_file(b't' * 32, path)
                    path.write_bytes(b'changed')
                    self.assertEqual(upload.token, b't' * 32)
                    self.assertEqual(upload.file_name, path.name)
                    self.assertEqual(upload.file_data, data)

    def test_invalid_token_or_name_is_rejected_before_open(self) -> None:
        """Validate tokens and portable names before accessing the filesystem."""
        for token, name in ((b'short', 'file.txt'), (b't' * 32, '..'), (b't' * 32, 'bad\\name')):
            with (self.subTest(token=token, name=name),
                  patch('src.backend.relay.classify_file.os.open') as open_file,
                  self.assertRaises(ValidationError)):
                read_classified_file(token, Path(name))
            open_file.assert_not_called()

    def test_missing_file_raises_os_error(self) -> None:
        """Report a disappeared selection rather than creating a fake snapshot."""
        with TemporaryDirectory() as directory, self.assertRaises(FileNotFoundError):
            read_classified_file(b't' * 32, Path(directory) / 'missing.txt')

    def test_nonregular_file_is_rejected_without_blocking(self) -> None:
        """Reject a FIFO without waiting for a writer to connect."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'pipe'
            os.mkfifo(path)
            with self.assertRaisesRegex(ValidationError, 'Select a regular file'):
                read_classified_file(b't' * 32, path)

    def test_oversized_file_is_rejected_before_read(self) -> None:
        """Check the stat size before allocating the file contents."""
        with (TemporaryDirectory() as directory,
              patch('src.backend.relay.classify_file.RelayLimits', SimpleNamespace(MAX_FILE_SIZE=3))):
            path = Path(directory) / 'file.txt'
            path.write_bytes(b'data')
            with self.assertRaisesRegex(ValidationError, 'file-size limit'):
                read_classified_file(b't' * 32, path)

    def test_file_growing_after_stat_is_rejected_and_read_is_bounded(self) -> None:
        """Limit reads and close the descriptor when a file exceeds its earlier stat."""
        with (TemporaryDirectory() as directory,
              patch('src.backend.relay.classify_file.RelayLimits', SimpleNamespace(MAX_FILE_SIZE=3))):
            path = Path(directory) / 'file.txt'
            path.write_bytes(b'data')
            with (patch('src.backend.relay.classify_file.os.fstat',
                        return_value=Mock(st_mode=path.stat().st_mode, st_size=3)),
                  patch('src.backend.relay.classify_file.os.fdopen', wraps=os.fdopen) as fdopen,
                  self.assertRaisesRegex(ValidationError, 'file-size limit')):
                read_classified_file(b't' * 32, path)
            descriptor = fdopen.call_args.args[0]
            with self.assertRaises(OSError):
                os.fstat(descriptor)


if __name__ == '__main__':
    unittest.main()
