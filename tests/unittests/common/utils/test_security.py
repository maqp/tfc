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

import tempfile
import unittest

from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock

from src.common.statics import DataDir, ProgramID
from src.common.utils import security


class TestSystemMemory(unittest.TestCase):
    """Test reading total and available RAM from Linux."""

    def test_reads_available_memory_in_kib(self) -> None:
        """Use MemAvailable even when total and free memory have different values."""
        meminfo = mock.mock_open(read_data='MemTotal: 1048576 kB\nMemFree: 262144 kB\nMemAvailable: 524288 kB\n')
        with mock.patch.object(Path, 'open', meminfo):
            self.assertEqual(security.get_available_memory(), 524288)

    def test_reads_total_memory_in_kib(self) -> None:
        """Use MemTotal when the available memory has a different value."""
        meminfo = mock.mock_open(read_data='MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n')
        with mock.patch.object(Path, 'open', meminfo):
            self.assertEqual(security.get_total_memory(), 1048576)

    def test_rejects_unavailable_memory_measurement(self) -> None:
        """Report missing, malformed or unreadable memory information."""
        for contents in ('MemTotal: 1048576 kB\n', 'MemAvailable:\n', 'MemAvailable: bad kB\n'):
            with self.subTest(contents=contents), \
                    mock.patch.object(Path, 'open', mock.mock_open(read_data=contents)), \
                    self.assertRaisesRegex(RuntimeError, 'Unable to check available memory'):
                security.get_available_memory()

        with mock.patch.object(Path, 'open', side_effect=OSError), \
                self.assertRaisesRegex(RuntimeError, 'Unable to check available memory'):
            security.get_available_memory()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Data Shredding                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestShredding(unittest.TestCase):
    """Test overwrite fallback and recursive data-directory cleanup."""

    def test_shred_file_skips_missing_paths_and_removes_a_successfully_shredded_file(self) -> None:
        """Treat absent data as already removed and clean up shred implementations that leave files."""
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'data'
            self.assertTrue(security.shred_file(path))

            path.write_bytes(b'secret')
            process = MagicMock()
            process.wait.return_value = 0
            with mock.patch.object(security.subprocess, 'Popen', return_value=process) as popen:
                self.assertTrue(security.shred_file(path))
            popen.assert_called_once_with(['shred', '-n', '3', '-z', '-u', str(path)])
            process.wait.assert_called_once_with()
            self.assertFalse(path.exists())

    def test_shred_file_reports_failed_unlink_and_uses_missing_tool_fallback(self) -> None:
        """Report a surviving file while accepting an already absent fallback target."""
        path = MagicMock(spec=Path)
        path.is_file.return_value = True
        path.exists.return_value  = True
        path.unlink.side_effect   = OSError
        process = MagicMock()
        process.wait.return_value = 0
        with mock.patch.object(security.subprocess, 'Popen', return_value=process):
            self.assertFalse(security._shred_file(path))

        path.is_file.return_value = False
        with mock.patch.object(security.subprocess, 'Popen', side_effect=OSError):
            self.assertTrue(security._shred_file(path))

        path.exists.return_value  = False
        path.is_file.return_value = False
        with mock.patch.object(security.subprocess, 'Popen', return_value=process):
            self.assertTrue(security._shred_file(path))

        path.is_file.return_value = True
        process.wait.return_value = 1
        with mock.patch.object(security.subprocess, 'Popen', return_value=process):
            self.assertFalse(security._shred_file(path))

    def test_shred_tree_only_submits_regular_files(self) -> None:
        """Walk nested data safely without applying shred to directory entries."""
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            file_path = directory / 'file'
            file_path.write_bytes(b'secret')
            (directory / 'nested').mkdir()
            with mock.patch.object(security, '_shred_file') as shred:
                security._shred_tree(directory)
        shred.assert_called_once_with(file_path)
        with mock.patch.object(security, '_shred_file') as missing_shred:
            security._shred_tree(Path('/missing'))
        missing_shred.assert_not_called()

    def test_cwd_within_handles_deleted_cwd_and_directory_boundaries(self) -> None:
        """Avoid failed deletion attempts when cwd cannot be resolved or lies elsewhere."""
        with mock.patch.object(Path, 'cwd', side_effect=FileNotFoundError):
            self.assertFalse(security._cwd_within(Path('/data')))
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            with mock.patch.object(Path, 'cwd', return_value=directory):
                self.assertTrue(security._cwd_within(directory))
                self.assertFalse(security._cwd_within(directory / 'other'))

    def test_shred_tree_raises_file_wipe_error(self) -> None:
        """Stop recursive wiping when a file cannot be securely removed."""
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            file_path = directory / 'file'
            file_path.write_bytes(b'secret')

            with mock.patch.object(security, '_shred_file', return_value=False) as shred, \
                 self.assertRaises(OSError) as context:
                security._shred_tree(directory)

            self.assertEqual(str(context.exception), f'Wipe failed: Could not securely delete {file_path}.')
            self.assertEqual(file_path.read_bytes(), b'secret')
            shred.assert_called_once_with(file_path)

    def test_shred_databases_cleans_receiver_cache_and_file_directories(self) -> None:
        """Remove Receiver caches and exports while preserving the shared working directory."""
        working_dir = Path('/working')
        received    = Path(DataDir.RECEIVED_FILES)
        exported    = Path(DataDir.EXPORTED_LOGS)
        with mock.patch('src.common.utils.security.get_working_dir', return_value=str(working_dir)), \
             mock.patch.object(security, '_shred_tree') as shred_tree, \
             mock.patch.object(security, '_cwd_within', return_value=True), \
             mock.patch.object(security.os, 'chdir') as chdir, \
             mock.patch.object(security.shutil, 'rmtree') as rmtree:
            security.shred_databases(ProgramID.RX)

        directories = [working_dir / name / ProgramID.RX
                       for name in ('outgoing_datagrams', 'incoming_datagrams', 'received_files_cache')]
        directories.extend([received, exported])
        self.assertEqual(shred_tree.call_args_list, [mock.call(path) for path in directories])
        chdir.assert_not_called()
        self.assertEqual(rmtree.call_args_list,
                         [mock.call(path) for path in directories])

    def test_receiver_wipe_only_shreds_receiver_database_files(self) -> None:
        """Preserve co-located Transmitter, Relay, and non-file Receiver entries."""
        with tempfile.TemporaryDirectory() as temp_dir:
            user_data = Path(temp_dir) / DataDir.USER_DATA
            user_data.mkdir()
            names = ('.rx_database', 'rx_database', 'tx_database', 'rp_database')
            for name in names:
                (user_data / name).write_bytes(b'secret')
            (user_data / 'rx_directory').mkdir()

            with mock.patch('src.common.utils.security.get_working_dir', return_value=temp_dir), \
                 mock.patch.object(security, '_shred_file', return_value=True) as shred, \
                 mock.patch.object(security, '_shred_tree'), \
                 mock.patch('src.common.utils.security.shutil.rmtree'):
                security.shred_databases(ProgramID.RX)

            self.assertEqual(shred.call_args_list, [mock.call(user_data / '.rx_database'),
                                                   mock.call(user_data / 'rx_database')])
            self.assertEqual((user_data / 'tx_database').read_bytes(), b'secret')
            self.assertEqual((user_data / 'rp_database').read_bytes(), b'secret')
            self.assertTrue((user_data / 'rx_directory').is_dir())

    def test_receiver_database_wipe_failure_stops_directory_removal(self) -> None:
        """Raise the database wipe error before removing Receiver directories."""
        with tempfile.TemporaryDirectory() as temp_dir:
            user_data = Path(temp_dir) / DataDir.USER_DATA
            user_data.mkdir()
            database = user_data / 'rx_database'
            database.write_bytes(b'secret')

            with mock.patch('src.common.utils.security.get_working_dir', return_value=temp_dir), \
                 mock.patch.object(security, '_shred_file', return_value=False) as shred, \
                 mock.patch.object(security, '_shred_tree') as shred_tree, \
                 mock.patch('src.common.utils.security.shutil.rmtree') as rmtree, \
                 self.assertRaises(OSError) as raised:
                security.shred_databases(ProgramID.RX)

            self.assertEqual(str(raised.exception), f'Wipe failed: Could not securely delete {database}.')
            self.assertEqual(database.read_bytes(), b'secret')
            shred.assert_called_once_with(database)
            shred_tree.assert_not_called()
            rmtree.assert_not_called()

    def test_nonreceiver_wipe_leaves_working_directory_before_removal(self) -> None:
        """Move cwd to the parent and tolerate an already removed data directory."""
        working_dir = Path('/working')
        with mock.patch('src.common.utils.security.get_working_dir', return_value=str(working_dir)), \
             mock.patch.object(security, '_shred_tree') as shred_tree, \
             mock.patch.object(security, '_cwd_within', return_value=True), \
             mock.patch('src.common.utils.security.os.chdir') as chdir, \
             mock.patch('src.common.utils.security.shutil.rmtree', side_effect=FileNotFoundError) as rmtree:
            security.shred_databases(ProgramID.TX)

        shred_tree.assert_called_once_with(working_dir)
        chdir.assert_called_once_with(working_dir.parent)
        rmtree.assert_called_once_with(working_dir)

    def test_shred_databases_does_not_change_an_external_working_directory(self) -> None:
        """Remove Transmitter data without touching an unrelated process cwd."""
        with mock.patch('src.common.utils.security.get_working_dir', return_value='/working'), \
             mock.patch.object(security, '_shred_tree'), \
             mock.patch.object(security, '_cwd_within', return_value=False), \
             mock.patch.object(security.os, 'chdir') as chdir, \
             mock.patch.object(security.shutil, 'rmtree'):
            security.shred_databases(ProgramID.TX)
        chdir.assert_not_called()

    def test_shred_databases_continues_when_a_directory_is_already_removed(self) -> None:
        """Remove remaining Receiver directories when the working directory has disappeared."""
        with mock.patch('src.common.utils.security.get_working_dir', return_value='/working'), \
             mock.patch.object(security, '_shred_tree'), \
             mock.patch.object(security, '_cwd_within', return_value=False), \
             mock.patch.object(security.shutil, 'rmtree', side_effect=[FileNotFoundError, None, None, None, None]) as rmtree:
            security.shred_databases(ProgramID.RX)

        self.assertEqual(rmtree.call_args_list, [mock.call(Path('/working/outgoing_datagrams/rx')),
                                               mock.call(Path('/working/incoming_datagrams/rx')),
                                               mock.call(Path('/working/received_files_cache/rx')),
                                               mock.call(Path(DataDir.RECEIVED_FILES)),
                                               mock.call(Path(DataDir.EXPORTED_LOGS))])
