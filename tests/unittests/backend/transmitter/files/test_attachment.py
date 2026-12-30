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
from unittest.mock import patch

from src.backend.transmitter.files.attachment import is_database_filename, read_attachment, reject_database_file
from src.common.statics import DataDir, DBName, LOGIN_DATABASE_MARKER, ProgramID, TFCDatabaseFileName


class TestAttachment(unittest.TestCase):
    """Protect attachments against database disclosure and unbounded reads."""

    def setUp(self) -> None:
        """Create isolated attachment and database directories."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.path = self.root / 'report.txt'
        self.path.write_bytes(b'report')
        working_dir = patch('src.backend.transmitter.files.attachment.get_working_dir', return_value=str(self.root))
        working_dir.start()
        self.addCleanup(working_dir.stop)

    def test_recognizes_all_database_names_and_backup_suffixes(self) -> None:
        """Recognize protected names without rejecting ordinary similar filenames."""
        names: list[str] = list(TFCDatabaseFileName)
        names.extend(f'{program}_{database}' for program in ProgramID for database in DBName)
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(is_database_filename(name))
                self.assertTrue(is_database_filename(f'{name}_backup'))
                self.assertFalse(is_database_filename(f'prefix_{name}'))
                with self.assertRaisesRegex(RuntimeError, "Can't send TFC database"):
                    reject_database_file(self.root / name)
        self.assertFalse(is_database_filename('report.txt'))

    def test_rejects_symlink_to_database(self) -> None:
        """Check the resolved name as well as the selected name."""
        target = self.root / next(iter(TFCDatabaseFileName))
        target.write_bytes(b'database')
        alias = self.root / 'alias.txt'
        alias.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "Can't send TFC database"):
            read_attachment(alias)

    def test_reads_regular_file_with_or_without_database_directory(self) -> None:
        """Allow ordinary files while scanning unrelated database stores."""
        self.assertEqual(read_attachment(self.path), b'report')
        database_dir = self.root / DataDir.USER_DATA
        database_dir.mkdir(parents=True)
        (database_dir / next(iter(TFCDatabaseFileName))).write_bytes(b'database')
        self.assertEqual(read_attachment(self.path), b'report')

    def test_rejects_hard_links_to_local_or_working_database(self) -> None:
        """Recognize hidden store identities beside the file and in the data directory."""
        database_dir = self.root / DataDir.USER_DATA
        database_dir.mkdir(parents=True)
        for directory in (self.root, database_dir):
            with self.subTest(directory=directory):
                database = directory / next(iter(TFCDatabaseFileName))
                os.link(self.path, database)
                try:
                    with self.assertRaisesRegex(RuntimeError, "Can't send TFC database"):
                        read_attachment(self.path)
                finally:
                    database.unlink()

    def test_tolerates_database_disappearing_during_scan(self) -> None:
        """Ignore a temporary database retired after the directory listing."""
        retired = self.root / next(iter(TFCDatabaseFileName))
        with patch.object(Path, 'iterdir', side_effect=lambda _: iter([retired]), autospec=True):
            self.assertEqual(read_attachment(self.path), b'report')

    def test_rejects_replacement_between_stat_and_open(self) -> None:
        """Bind the opened descriptor to the identity validated before opening."""
        other = self.root / 'other.txt'
        other.write_bytes(b'other')
        with patch('src.backend.transmitter.files.attachment.os.fstat', return_value=other.stat()):
            with self.assertRaisesRegex(RuntimeError, 'Selected file changed'):
                read_attachment(self.path)

    def test_rejects_oversize_file_before_read(self) -> None:
        """Enforce the raw input budget before allocating attachment contents."""
        with patch('src.backend.transmitter.files.attachment.RelayLimits', MAX_FILE_SIZE=5):
            with self.assertRaisesRegex(RuntimeError, 'File is too large'):
                read_attachment(self.path)

    def test_bounds_read_when_file_grows_after_stat(self) -> None:
        """Reject growth beyond the limit even after the descriptor size check."""
        original_fstat = os.fstat

        def grow_file(descriptor: int) -> os.stat_result:
            """Append bytes after taking the checked descriptor snapshot."""
            snapshot = original_fstat(descriptor)
            with self.path.open('ab') as attachment:
                attachment.write(b'extra')
            return snapshot

        with (patch('src.backend.transmitter.files.attachment.RelayLimits', MAX_FILE_SIZE=6),
              patch('src.backend.transmitter.files.attachment.os.fstat', side_effect=grow_file)):
            with self.assertRaisesRegex(RuntimeError, 'File is too large'):
                read_attachment(self.path)

    def test_rejects_login_database_marker_in_renamed_file(self) -> None:
        """Reject login database contents even under an innocuous filename."""
        self.path.write_bytes(b'prefix' + LOGIN_DATABASE_MARKER + b'suffix')
        with self.assertRaisesRegex(RuntimeError, "Can't send TFC database"):
            read_attachment(self.path)


if __name__ == '__main__':
    unittest.main()
