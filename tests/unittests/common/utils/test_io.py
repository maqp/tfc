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
import stat
import tempfile

from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock

from src.common.exceptions import SoftError
from src.common.statics import WorkingDir
from src.common.types_custom import IntLocalTestProfile
from src.common.utils import io
from tests.utils import TFCTestCase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Working Directory                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestWorkingDirectory(TFCTestCase):
    """Test working-directory resolution and setup."""

    def setUp(self) -> None:
        """Test setup."""
        self.environment = mock.patch.dict(os.environ, {}, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_configured_directory_takes_precedence_over_platform_resolution(self) -> None:
        """Honor an explicit process-local directory without probing the platform."""
        os.environ[io.TFC_WORKING_DIR_ENV] = '/configured'
        with mock.patch.object(io, '_resolve_working_dir') as resolve:
            self.assertEqual(io.get_working_dir(), '/configured')
        resolve.assert_not_called()

    @mock.patch('src.common.process.platform_is_tails')
    def test_default_directory_reflects_platform_choice(self, mock_tails: MagicMock) -> None:
        """Use the normal or Tails location for the primary profile."""
        for is_tails, expected in ((False, WorkingDir.NORMAL), (True, WorkingDir.TAILS)):
            with self.subTest(is_tails=is_tails):
                mock_tails.return_value = is_tails
                self.assertEqual(io.get_working_dir(), expected)
        self.assertEqual(mock_tails.call_args_list, [mock.call(), mock.call()])

    def test_secondary_profiles_use_a_home_relative_directory(self) -> None:
        """Separate local test profiles from the primary working directory."""
        with mock.patch.dict(os.environ, {'HOME': '/home/alice'}, clear=True):
            self.assertEqual(io._resolve_working_dir(IntLocalTestProfile(2)), '/home/alice/.tfc2')

    def test_setup_exports_creates_and_enters_the_resolved_directory(self) -> None:
        """Make setup's process-wide directory side effects explicit."""
        with tempfile.TemporaryDirectory() as temp_dir:
            working_dir = f'{temp_dir}/tfc'
            with mock.patch.object(io, '_resolve_working_dir', return_value=working_dir), \
                 mock.patch.object(io, 'ensure_dir') as ensure, \
                 mock.patch.object(io.os, 'chdir') as chdir:
                io.setup_working_dir()

            self.assertEqual(os.environ[io.TFC_WORKING_DIR_ENV], working_dir)
            ensure.assert_called_once_with(working_dir)
            chdir.assert_called_once_with(working_dir)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Packet Buffer Files                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestDirectoriesAndBufferFiles(TFCTestCase):
    """Test durable packet-buffer storage and ordered retrieval."""

    def test_bounded_read_accepts_files_within_the_byte_budget(self) -> None:
        """Return complete data for empty files and files at or below the limit."""
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'input'
            for data in (b'', b'123', b'1234'):
                with self.subTest(data=data):
                    path.write_bytes(data)
                    self.assertEqual(io.read_bounded_file(path, 4), data)

    def test_bounded_read_rejects_oversized_and_growing_files(self) -> None:
        """Enforce the byte budget before reading and after a file grows."""
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'input'
            path.write_bytes(b'12345')
            for reported_size in (5, 4):
                with self.subTest(reported_size=reported_size), \
                     mock.patch('src.common.utils.io.os.fstat', return_value=mock.Mock(st_size=reported_size)), \
                     self.assertRaisesRegex(ValueError, 'File exceeds its size limit'):
                    io.read_bounded_file(path, 4)
            self.assertEqual(path.read_bytes(), b'12345')

    def test_store_unique_counts_counter_suffix_against_filename_limit(self) -> None:
        """Reject a filename whose counter suffix would exceed the filesystem limit."""
        with tempfile.TemporaryDirectory() as temp_dir:
            with mock.patch('src.common.utils.io.os.pathconf', return_value=6), \
                 self.assertRaises(SoftError) as context:
                io.store_unique(temp_dir, 'packet', b'data')
            self.assertEqual(context.exception.message, 'Error: File name is too long to store.')
            self.assertEqual(os.listdir(temp_dir), [])

    def test_ensure_dir_creates_missing_parent_and_ignores_permission_failure(self) -> None:
        """Create a missing directory once while preserving its harmless failure policy."""
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = f'{temp_dir}/missing/path'
            with mock.patch.object(io.os, 'makedirs', side_effect=PermissionError) as makedirs:
                io.ensure_dir(missing)
        makedirs.assert_called_once_with(missing)

    def test_ensure_dir_creates_a_missing_directory(self) -> None:
        """Materialize a requested directory through the real filesystem boundary."""
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = Path(temp_dir) / 'missing'
            io.ensure_dir(str(missing))
            self.assertTrue(missing.is_dir())

    def test_ensure_dir_leaves_existing_directory_untouched(self) -> None:
        """Avoid redundant filesystem calls when the directory already exists."""
        with tempfile.TemporaryDirectory() as temp_dir, \
             mock.patch.object(io.os, 'makedirs') as makedirs:
            io.ensure_dir(f'{temp_dir}/')
        makedirs.assert_not_called()

    def test_ensure_dir_tolerates_a_race_that_creates_the_directory_first(self) -> None:
        """Ignore a competing process that creates the requested path between checks."""
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = f'{temp_dir}/missing'
            with mock.patch.object(io.os, 'makedirs', side_effect=FileExistsError):
                io.ensure_dir(missing)

    def test_private_directories_restrict_only_the_requested_directory(self) -> None:
        """Create private parents and tighten an existing target without changing its parent."""
        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)
            target = parent / 'new' / 'private'
            parent.chmod(0o755)

            io.ensure_private_dir(str(target))

            self.assertEqual(stat.S_IMODE(target.parent.stat().st_mode), 0o700)
            target.chmod(0o755)
            io.ensure_private_dir(str(target))
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o755)

    def test_private_root_directory_returns_its_descriptor_without_traversal(self) -> None:
        """Skip the empty root component without modifying the real filesystem root."""
        with mock.patch.object(io.os, 'open', return_value=37) as open_dir, \
             mock.patch.object(io.os, 'mkdir') as mkdir, \
             mock.patch.object(io.os, 'fstat', return_value=mock.Mock(st_uid=os.geteuid())), \
             mock.patch.object(io.os, 'fchmod') as chmod:
            self.assertEqual(io._open_private_dir('/'), 37)

        open_dir.assert_called_once_with('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        mkdir.assert_not_called()
        chmod.assert_called_once_with(37, 0o700)

    def test_private_directory_rejects_foreign_ownership_and_closes_descriptor(self) -> None:
        """Leave another user's directory permissions intact and release its descriptor."""
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            directory.chmod(0o755)
            foreign_uid = os.geteuid() + 1

            with mock.patch.object(io.os, 'geteuid', return_value=foreign_uid), \
                 mock.patch.object(io.os, 'close', wraps=os.close) as close, \
                 self.assertRaisesRegex(PermissionError, 'Private directory is not owned by this user'):
                io.ensure_private_dir(temp_dir)

            with self.assertRaises(OSError):
                os.fstat(close.call_args.args[0])
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)

    def test_private_file_opener_restricts_an_existing_file_before_truncation(self) -> None:
        """Remove old contents and return an owner-only writable descriptor."""
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'output'
            path.write_bytes(b'old contents')
            path.chmod(0o644)

            descriptor = io.private_file_opener(str(path), os.O_WRONLY | os.O_TRUNC)
            with os.fdopen(descriptor, 'wb') as output:
                self.assertEqual(stat.S_IMODE(os.fstat(output.fileno()).st_mode), 0o600)
                self.assertEqual(path.read_bytes(), b'')
                output.write(b'new')

            self.assertEqual(path.read_bytes(), b'new')

    def test_private_file_opener_rejects_unsafe_files_without_truncating_them(self) -> None:
        """Reject FIFOs, hard links, and foreign owners while releasing rejected descriptors."""
        for unsafe_type in ('fifo', 'hard_link', 'foreign_owner'):
            with self.subTest(unsafe_type=unsafe_type), tempfile.TemporaryDirectory() as temp_dir:
                path = Path(temp_dir) / 'output'
                if unsafe_type == 'fifo':
                    os.mkfifo(path)
                else:
                    path.write_bytes(b'preserve')
                    if unsafe_type == 'hard_link':
                        os.link(path, Path(temp_dir) / 'link')

                owner_uid = os.geteuid()
                file_uid  = owner_uid + 1 if unsafe_type == 'foreign_owner' else owner_uid
                with mock.patch.object(io.os, 'geteuid', side_effect=[owner_uid, file_uid]), \
                     mock.patch.object(io.os, 'close', wraps=os.close) as close, \
                     self.assertRaisesRegex(PermissionError, 'Unsafe private output file'):
                    io.private_file_opener(str(path), os.O_RDWR | os.O_TRUNC)

                with self.assertRaises(OSError):
                    os.fstat(close.call_args.args[0])
                if unsafe_type != 'fifo':
                    self.assertEqual(path.read_bytes(), b'preserve')

    def test_store_unique_assigns_monotonic_numeric_names_and_syncs_data(self) -> None:
        """Ignore unrelated names while retaining packet order across restarts."""
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            (directory / 'packet.0').write_bytes(b'old')
            (directory / 'packet.bad').write_bytes(b'ignored')
            with mock.patch.object(io.os, 'fsync') as fsync:
                filename = io.store_unique(temp_dir, 'packet', b'new')

            self.assertEqual(filename, 'packet.1')
            self.assertEqual((directory / filename).read_bytes(), b'new')
            fsync.assert_called_once()

    def test_store_unique_publishes_atomic_write_under_the_next_packet_name(self) -> None:
        """Keep the earlier packet and publish the new packet without a temporary file."""
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            (directory / 'packet.0').write_bytes(b'first')

            filename = io.store_unique(temp_dir, 'packet', b'second', atomic=True)

            self.assertEqual(filename, 'packet.1')
            self.assertEqual((directory / 'packet.0').read_bytes(), b'first')
            self.assertEqual((directory / filename).read_bytes(), b'second')
            self.assertFalse((directory / 'packet.1_temp').exists())

    def test_store_unique_atomic_name_can_fill_the_filesystem_limit(self) -> None:
        """Publish maximum-length attachment names without leaving a temporary file."""
        with tempfile.TemporaryDirectory() as temp_dir:
            name = 'a' * (os.pathconf(temp_dir, 'PC_NAME_MAX') - len('.0'))
            stored_name = io.store_unique(temp_dir, name, b'attachment', atomic=True)

            directory = Path(temp_dir)
            self.assertEqual(stored_name, f'{name}.0')
            self.assertEqual(list(directory.iterdir()), [directory / stored_name])
            self.assertEqual((directory / stored_name).read_bytes(), b'attachment')

    def test_store_unique_atomic_write_failure_cleans_up_its_temporary_file(self) -> None:
        """Leave no partial file on disk after an unsuccessful save."""
        with tempfile.TemporaryDirectory() as temp_dir:
            with (mock.patch.object(io.os, 'fsync', side_effect=OSError('disk full')),
                  self.assertRaisesRegex(OSError, 'disk full')):
                io.store_unique(temp_dir, 'attachment', b'data', atomic=True)

            self.assertEqual(list(Path(temp_dir).iterdir()), [])

    def test_read_oldest_buffer_file_returns_and_removes_lowest_numeric_packet(self) -> None:
        """Consume queued packets in numeric order and leave later packets available."""
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            (directory / 'packet.10').write_bytes(b'later')
            (directory / 'packet.2').write_bytes(b'first')
            (directory / 'other.0').write_bytes(b'other')

            packet, filename = io.read_oldest_buffer_file(temp_dir, 'packet')

            self.assertEqual(packet, b'first')
            self.assertEqual(filename, 'packet.2')
            self.assertFalse((directory / filename).exists())
            self.assertTrue((directory / 'packet.10').exists())

    def test_read_oldest_buffer_file_reports_an_empty_queue_without_output(self) -> None:
        """Raise the designated nonprinting recovery error when no packet exists."""
        with tempfile.TemporaryDirectory() as temp_dir:
            try:
                io.read_oldest_buffer_file(temp_dir, 'packet')
            except SoftError as error:
                self.assertEqual(error.message, 'No packet was available.')
                self.assertFalse(error.output)
            else:
                self.fail('SoftError was not raised.')

    def test_read_oldest_buffer_file_discards_oversized_files(self) -> None:
        """Remove oversized records even when they grow after the initial size check."""
        for reported_size in (5, 4):
            with self.subTest(reported_size=reported_size), tempfile.TemporaryDirectory() as temp_dir:
                path = Path(temp_dir) / 'packet.0'
                path.write_bytes(b'12345')

                with mock.patch.object(io.os, 'fstat', return_value=mock.Mock(st_size=reported_size)), \
                     self.assertRaises(SoftError) as context:
                    io.read_oldest_buffer_file(temp_dir, 'packet', max_bytes=4)

                self.assertEqual(context.exception.message, 'Error: Discarded oversized Qubes buffer file.')
                self.assertFalse(path.exists())
