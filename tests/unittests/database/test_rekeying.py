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

import fcntl
import hashlib
import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, Mock, patch

from src.common.exceptions import SoftError
from src.common.statics import DBName, KeyLength, ProgramID
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.database.rekeying import (
    contact_key_update,
    contact_capacity_update,
    profile_database_update,
    DatabaseRekeying,
    is_valid_migration_id,
    migration_id_from_staged_database,
    recover_database_rekeying,
)


class TestDatabaseRekeying(unittest.TestCase):
    """Verify durable migration, rejection of incomplete writes, and crash recovery."""

    def setUp(self) -> None:
        """Create an isolated migration with a deterministic identity."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.rekeying  = DatabaseRekeying(directory.name, ProgramID.TX, 'a' * 32)

    def stage_database(self, name: str) -> Path:
        """Write one completed replacement belonging to the current migration."""
        path = self.directory / f'{ProgramID.TX}_{name}_rekey_{self.rekeying.migration_id}'
        path.write_bytes(b'replacement')
        return path

    @staticmethod
    def verify_file(path: Path) -> bool:
        """Verify the synthetic bytes used by these migration-mechanics tests."""
        return path.read_bytes() == b'replacement'

    def complete_migration(self, migration: DatabaseRekeying) -> None:
        """Supply the fixture verifier when exercising startup recovery."""
        migration.complete(self.verify_file)

    def test_migration_ids_require_exactly_32_lowercase_hex_characters(self) -> None:
        """Reject malformed IDs before they can become migration filenames."""
        for value in ('0' * 32, '0123456789abcdef' * 2):
            with self.subTest(value=value):
                self.assertTrue(is_valid_migration_id(value))

        for value in ('', 'a' * 31, 'a' * 33, 'A' * 32, 'g' * 32, '/' * 32, 'a' * 31 + '\n'):
            with self.subTest(value=value):
                self.assertFalse(is_valid_migration_id(value))
                with self.assertRaisesRegex(ValueError, 'Invalid database migration ID'):
                    DatabaseRekeying(str(self.directory), ProgramID.TX, value)

    def test_constructor_generates_a_program_scoped_migration_identity(self) -> None:
        """Use random migration bytes and keep the marker inside the database directory."""
        with patch('src.database.rekeying.csprng', return_value=b'\x12' * 16) as random_bytes:
            rekeying = DatabaseRekeying(str(self.directory), ProgramID.RX)

        random_bytes.assert_called_once_with(KeyLength.DB_MIGRATION_ID)
        self.assertEqual(rekeying.migration_id, '12' * 16)
        self.assertEqual(rekeying.directory, self.directory)
        self.assertEqual(rekeying.program_id, ProgramID.RX)
        self.assertEqual(rekeying.marker, self.directory / f'{ProgramID.RX}_rekey_complete_{"12" * 16}')
        self.assertFalse(rekeying.marker.exists())

    def test_staged_filename_parser_checks_program_database_name_and_id(self) -> None:
        """Recognize completed and unfinished writes without accepting unrelated files."""
        migration_id = self.rekeying.migration_id
        for suffix in ('', '_temp'):
            with self.subTest(suffix=suffix):
                filename = f'{ProgramID.TX}_{DBName.LOGIN_DATA}_rekey_{migration_id}{suffix}'
                self.assertEqual(migration_id_from_staged_database(filename, ProgramID.TX), migration_id)

        invalid_names = (f'{ProgramID.RX}_keys_rekey_{migration_id}',
                         f'{ProgramID.TX}__rekey_{migration_id}',
                         f'{ProgramID.TX}_bad\nname_rekey_{migration_id}',
                         f'{ProgramID.TX}_keys_rekey_invalid',
                         f'{ProgramID.TX}_keys',
                         'unrelated')
        for filename in invalid_names:
            with self.subTest(filename=filename):
                self.assertIsNone(migration_id_from_staged_database(filename, ProgramID.TX))

    def test_staged_file_discovery_is_sorted_and_scoped_to_one_migration(self) -> None:
        """Exclude other programs, migration IDs, and unfinished atomic writes."""
        keys  = self.stage_database('keys')
        login = self.stage_database(DBName.LOGIN_DATA)

        unfinished = login.with_name(login.name + '_temp')
        unfinished.touch()
        (self.directory / f'{ProgramID.RX}_keys_rekey_{self.rekeying.migration_id}').touch()
        (self.directory / f'{ProgramID.TX}_keys_rekey_{"b" * 32}').touch()

        self.assertEqual(self.rekeying._staged_files(), sorted([keys, login]))
        self.assertEqual(self.rekeying._unfinished_files(), [unfinished])

    def test_commit_persists_an_exclusive_marker_without_promoting_files(self) -> None:
        """Commit only the verified set and keep active data unchanged until completion."""
        login = self.stage_database(DBName.LOGIN_DATA)
        keys  = self.stage_database('keys')

        active = self.directory / f'{ProgramID.TX}_keys'
        active.write_bytes(b'old key data')

        with patch('src.database.rekeying.os.fsync', wraps=os.fsync) as sync:
            self.rekeying.commit(2)

        self.assertEqual(sync.call_count, 3)
        digest   = hashlib.blake2b(b'replacement').hexdigest()
        contents = f'tx_keys\t{digest}\ntx_login_data\t{digest}'.encode()
        marker   = contents + hashlib.blake2b(contents, digest_size=32).digest()

        self.assertEqual(self.rekeying.marker.read_bytes(), marker)
        self.assertEqual(self.rekeying.marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(active.read_bytes(), b'old key data')
        self.assertTrue(login.exists())
        self.assertTrue(keys.exists())
        with self.assertRaises(FileExistsError):
            self.rekeying.commit(2)
        self.assertEqual(self.rekeying.marker.read_bytes(), marker)

    def test_commit_rejects_wrong_counts_missing_login_and_unfinished_writes(self) -> None:
        """Leave the migration uncommitted whenever its replacement set is incomplete."""
        login = self.stage_database(DBName.LOGIN_DATA)
        for count in (0, 2):
            with self.subTest(count=count):
                with self.assertRaisesRegex(RuntimeError, 'replacement database set is incomplete'):
                    self.rekeying.commit(count)
                self.assertFalse(self.rekeying.marker.exists())

        login.unlink()
        keys = self.stage_database('keys')
        with self.assertRaisesRegex(RuntimeError, 'replacement database set is incomplete'):
            self.rekeying.commit(1)
        self.assertFalse(self.rekeying.marker.exists())
        keys.unlink()

        login = self.stage_database(DBName.LOGIN_DATA)
        login.with_name(login.name + '_temp').touch()
        with self.assertRaisesRegex(RuntimeError, 'replacement database set is incomplete'):
            self.rekeying.commit(1)
        self.assertFalse(self.rekeying.marker.exists())

    def test_commit_contact_keys_promotes_only_the_receiver_contact_key_pair(self) -> None:
        """Commit and recover contact/key writes without replacing the login database."""
        rekeying = DatabaseRekeying(str(self.directory), ProgramID.RX, 'b' * 32)
        login    = self.directory / f'{ProgramID.RX}_{DBName.LOGIN_DATA}'
        login.write_bytes(b'unchanged login')
        for name in (DBName.CONTACTS, DBName.KEY_STORE):
            active = self.directory / f'{ProgramID.RX}_{name}'
            staged = self.directory / f'{active.name}_rekey_{rekeying.migration_id}'
            active.write_bytes(b'old database')
            staged.write_bytes(b'replacement')

        rekeying.commit_contact_keys()

        digest   = hashlib.blake2b(b'replacement').hexdigest()
        contents = f'rx_contacts\t{digest}\nrx_key_store\t{digest}'.encode()
        self.assertEqual(rekeying.marker.read_bytes(), contents + hashlib.blake2b(contents, digest_size=32).digest())
        for name in (DBName.CONTACTS, DBName.KEY_STORE):
            self.assertEqual((self.directory / f'{ProgramID.RX}_{name}').read_bytes(), b'old database')

        recover_database_rekeying(str(self.directory), ProgramID.RX, self.complete_migration)

        for name in (DBName.CONTACTS, DBName.KEY_STORE):
            self.assertEqual((self.directory / f'{ProgramID.RX}_{name}').read_bytes(), b'replacement')
        self.assertEqual(login.read_bytes(), b'unchanged login')
        self.assertFalse(rekeying.marker.exists())
        self.assertEqual(rekeying._staged_files(), [])

    def test_commit_contact_keys_rejects_wrong_program_and_inexact_database_pairs(self) -> None:
        """Preserve all files when the pair is missing, has extras, or has unfinished writes."""
        cases = ((ProgramID.TX, (DBName.CONTACTS, DBName.KEY_STORE),                    False),
                 (ProgramID.RX, (),                                                     False),
                 (ProgramID.RX, (DBName.CONTACTS,),                                     False),
                 (ProgramID.RX, (DBName.KEY_STORE,),                                    False),
                 (ProgramID.RX, (DBName.CONTACTS, DBName.KEY_STORE, DBName.LOGIN_DATA), False),
                 (ProgramID.RX, (DBName.CONTACTS, DBName.KEY_STORE),                    True))
        for program_id, names, unfinished in cases:
            with self.subTest(program_id=program_id, names=names, unfinished=unfinished), TemporaryDirectory() as directory:
                rekeying = DatabaseRekeying(directory, program_id, 'b' * 32)
                for name in names:
                    (Path(directory) / f'{program_id}_{name}_rekey_{rekeying.migration_id}').write_bytes(b'staged')
                if unfinished:
                    (Path(directory) / f'{program_id}_{DBName.CONTACTS}_rekey_{rekeying.migration_id}_temp').touch()
                original_files = sorted(Path(directory).iterdir())

                with self.assertRaisesRegex(RuntimeError, 'replacement contact/key database pair is incomplete'):
                    rekeying.commit_contact_keys()

                self.assertFalse(rekeying.marker.exists())
                self.assertEqual(sorted(Path(directory).iterdir()), original_files)
                for path in original_files:
                    self.assertEqual(path.read_bytes(), b'' if path.name.endswith('_temp') else b'staged')

    def test_sync_directory_closes_its_descriptor_on_failure(self) -> None:
        """Release the opened directory even when persisting its entries fails."""
        with patch('src.database.rekeying.os.open', return_value=73) as open_directory, \
                patch('src.database.rekeying.os.fsync', side_effect=OSError('sync failed')), \
                patch('src.database.rekeying.os.close') as close:
            with self.assertRaisesRegex(OSError, 'sync failed'):
                self.rekeying._sync_directory()

        open_directory.assert_called_once_with(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        close.assert_called_once_with(73)

    def test_commit_closes_marker_descriptor_when_marker_sync_fails(self) -> None:
        """Retain staged replacements and close the marker after a failed fsync."""
        login = self.stage_database(DBName.LOGIN_DATA)
        with patch.object(self.rekeying, '_sync_directory'), \
                patch('src.database.rekeying.os.open', return_value=74), \
                patch('src.database.rekeying.os.write', side_effect=lambda _fd, data: len(data)), \
                patch('src.database.rekeying.os.fsync', side_effect=OSError('marker sync failed')), \
                patch('src.database.rekeying.os.close') as close:
            with self.assertRaisesRegex(OSError, 'marker sync failed'):
                self.rekeying.commit(1)

        close.assert_called_once_with(74)
        self.assertEqual(login.read_bytes(), b'replacement')

    def test_complete_promotes_all_files_and_removes_stale_temps_before_marker(self) -> None:
        """Replace active data and prevent an old-key temp file from undoing recovery."""
        login = self.stage_database(DBName.LOGIN_DATA)
        keys  = self.stage_database('keys')

        active = self.directory / f'{ProgramID.TX}_keys'
        stale  = self.directory / f'{ProgramID.TX}_keys_temp'
        active.write_bytes(b'old key data')
        stale.write_bytes(b'old key temp')
        self.rekeying.commit(2)

        descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        replace_file = os.replace

        def replace_while_locked(source: Path, destination: Path) -> None:
            """Block live snapshots throughout promotion of the committed files."""
            with self.assertRaises(BlockingIOError):
                fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
            replace_file(source, destination)

        with patch('src.database.rekeying.os.replace', side_effect=replace_while_locked) as replace:
            self.rekeying.complete(self.verify_file)

        self.assertEqual(replace.call_count, 2)
        self.assertEqual(active.read_bytes(), b'replacement')
        self.assertEqual((self.directory / f'{ProgramID.TX}_{DBName.LOGIN_DATA}').read_bytes(), b'replacement')
        self.assertFalse(stale.exists())
        self.assertFalse(login.exists())
        self.assertFalse(keys.exists())
        self.assertFalse(self.rekeying.marker.exists())

    def test_complete_rejects_invalid_markers_and_unfinished_writes(self) -> None:
        """Preserve every staged file when committed recovery data is malformed."""
        login = self.stage_database(DBName.LOGIN_DATA)
        self.rekeying.marker.write_bytes(b'not empty')
        with self.assertRaisesRegex(RuntimeError, 'Invalid committed database migration'):
            self.rekeying.complete(self.verify_file)
        self.assertTrue(login.exists())

        self.rekeying.marker.write_bytes(b'')
        unfinished = login.with_name(login.name + '_temp')
        unfinished.touch()
        with self.assertRaisesRegex(RuntimeError, 'Invalid committed database migration'):
            self.rekeying.complete(self.verify_file)
        self.assertTrue(login.exists())
        self.assertTrue(unfinished.exists())
        self.assertTrue(self.rekeying.marker.exists())

    def test_failed_promotion_keeps_marker_and_can_resume(self) -> None:
        """Recover after one replacement succeeds and the next fails."""
        self.stage_database(DBName.LOGIN_DATA)
        self.stage_database('keys')
        self.rekeying.commit(2)
        staged  = self.rekeying._staged_files()
        replace = os.replace

        def fail_second_promotion(source: Path, destination: Path) -> None:
            """Promote the first file before simulating failure on the second."""
            if source == staged[1]:
                raise OSError('promotion failed')
            replace(source, destination)

        with patch('src.database.rekeying.os.replace', side_effect=fail_second_promotion):
            with self.assertRaisesRegex(OSError, 'promotion failed'):
                self.rekeying.complete(self.verify_file)

        self.assertTrue(self.rekeying.marker.exists())
        self.assertFalse(staged[0].exists())
        self.assertTrue(staged[1].exists())
        self.rekeying.complete(self.verify_file)
        self.assertFalse(self.rekeying.marker.exists())
        self.assertEqual(self.rekeying._staged_files(), [])
        self.assertEqual((self.directory / f'{ProgramID.TX}_keys').read_bytes(), b'replacement')
        self.assertEqual((self.directory / f'{ProgramID.TX}_{DBName.LOGIN_DATA}').read_bytes(), b'replacement')

    def test_discard_removes_only_uncommitted_replacements(self) -> None:
        """Retain active data and other migrations while deleting staged and temp files."""
        login      = self.stage_database(DBName.LOGIN_DATA)
        unfinished = login.with_name(login.name + '_temp')
        unfinished.touch()
        active  = self.directory / f'{ProgramID.TX}_{DBName.LOGIN_DATA}'
        foreign = self.directory / f'{ProgramID.RX}_keys_rekey_{self.rekeying.migration_id}'
        active.write_bytes(b'active login')
        foreign.touch()

        self.rekeying.discard()

        self.assertFalse(login.exists())
        self.assertFalse(unfinished.exists())
        self.assertEqual(active.read_bytes(), b'active login')
        self.assertTrue(foreign.exists())

        self.stage_database(DBName.LOGIN_DATA)
        self.rekeying.commit(1)
        with self.assertRaisesRegex(RuntimeError, 'committed database migration cannot be discarded'):
            self.rekeying.discard()
        self.assertTrue(self.rekeying.marker.exists())
        self.assertEqual(len(self.rekeying._staged_files()), 1)

    def test_recovery_ignores_missing_directories_and_unrelated_files(self) -> None:
        """Leave other programs and malformed migration filenames untouched."""
        recover_database_rekeying(str(self.directory / 'missing'), ProgramID.TX, self.complete_migration)
        names = ('unrelated', f'{ProgramID.TX}_rekey_complete_invalid',
                 f'{ProgramID.RX}_keys_rekey_{self.rekeying.migration_id}')
        for name in names:
            (self.directory / name).touch()

        recover_database_rekeying(str(self.directory), ProgramID.TX, self.complete_migration)

        self.assertEqual(sorted(path.name for path in self.directory.iterdir()), sorted(names))

    def test_recovery_completes_committed_and_discards_uncommitted_migrations(self) -> None:
        """Promote a committed set while removing another migration's unfinished writes."""
        self.stage_database(DBName.LOGIN_DATA)
        self.stage_database('keys')
        self.rekeying.commit(2)
        abandoned = self.directory / f'{ProgramID.TX}_keys_rekey_{"b" * 32}_temp'
        abandoned.touch()

        recover_database_rekeying(str(self.directory), ProgramID.TX, self.complete_migration)

        self.assertEqual((self.directory / f'{ProgramID.TX}_keys').read_bytes(), b'replacement')
        self.assertEqual((self.directory / f'{ProgramID.TX}_{DBName.LOGIN_DATA}').read_bytes(), b'replacement')
        self.assertFalse(self.rekeying.marker.exists())
        self.assertFalse(abandoned.exists())

    def test_recovery_removes_a_marker_left_after_all_files_were_promoted(self) -> None:
        """Finish recovery when a crash leaves only the commit marker behind."""
        login = self.stage_database(DBName.LOGIN_DATA)
        self.rekeying.commit(1)
        active = self.directory / f'{ProgramID.TX}_{DBName.LOGIN_DATA}'
        os.replace(login, active)

        recover_database_rekeying(str(self.directory), ProgramID.TX, self.complete_migration)

        self.assertEqual(list(self.directory.iterdir()), [active])
        self.assertEqual(active.read_bytes(), b'replacement')

    def test_recovery_rejects_multiple_committed_migrations_without_changes(self) -> None:
        """Require manual recovery before changing either committed replacement set."""
        login = self.stage_database(DBName.LOGIN_DATA)
        self.rekeying.commit(1)
        other_marker = self.directory / f'{ProgramID.TX}_rekey_complete_{"b" * 32}'
        other_marker.touch()

        with self.assertRaisesRegex(RuntimeError, 'Multiple committed database migrations'):
            recover_database_rekeying(str(self.directory), ProgramID.TX, self.complete_migration)

        self.assertTrue(login.exists())
        self.assertTrue(self.rekeying.marker.exists())
        self.assertTrue(other_marker.exists())

    def test_receiver_database_sets_require_exact_completed_files(self) -> None:
        """Commit only complete Receiver sets and preserve rejected staged files."""
        for method, names in (
                ('commit_contact_capacity', (DBName.SETTINGS, DBName.CONTACTS, DBName.KEY_STORE)),
                ('commit_profiles', (DBName.ONION_DB, DBName.CONTACTS, DBName.GROUPS, DBName.KEY_STORE))):
            for program, state in ((ProgramID.TX, 'complete'), (ProgramID.RX, 'missing'),
                                   (ProgramID.RX, 'extra'), (ProgramID.RX, 'unfinished'),
                                   (ProgramID.RX, 'complete')):
                with self.subTest(method=method, program=program, state=state), TemporaryDirectory() as directory:
                    migration = DatabaseRekeying(directory, program, 'c' * 32)
                    for name in names[:-1] if state == 'missing' else names:
                        (Path(directory) / f'{program}_{name}_rekey_{migration.migration_id}').write_bytes(b'replacement')
                    if state in ('extra', 'unfinished'):
                        suffix = '_temp' if state == 'unfinished' else ''
                        (Path(directory) / f'{program}_extra_rekey_{migration.migration_id}{suffix}').touch()
                    original = sorted(Path(directory).iterdir())
                    commit = (migration.commit_profiles if method == 'commit_profiles'
                              else migration.commit_contact_capacity)
                    if program == ProgramID.RX and state == 'complete':
                        commit()
                        migration.complete(self.verify_file)
                        for name in names:
                            self.assertEqual((Path(directory) / f'{program}_{name}').read_bytes(), b'replacement')
                        self.assertFalse(migration.marker.exists())
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                            commit()
                        self.assertEqual(sorted(Path(directory).iterdir()), original)

    def test_marker_rejects_unsafe_filenames_and_short_writes(self) -> None:
        """Reject ambiguous names and retain replacements after a torn marker write."""
        self.stage_database(DBName.LOGIN_DATA)
        for name in ('bad\\name', 'bad\nname', 'bad\tname'):
            path = self.stage_database(name)
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'Invalid replacement'):
                self.rekeying.commit(2)
            self.assertFalse(self.rekeying.marker.exists())
            path.unlink()
        with patch('src.database.rekeying.os.write', return_value=0):
            with self.assertRaisesRegex(OSError, 'Incomplete database migration marker write'):
                self.rekeying.commit(1)
        self.assertEqual(len(self.rekeying._staged_files()), 1)

    def test_checksummed_markers_still_require_valid_records(self) -> None:
        """Reject invalid UTF-8, duplicate names, paths, and malformed file hashes."""
        digest = hashlib.blake2b(b'replacement').hexdigest()
        valid  = f'tx_login_data\t{digest}'
        records = (b'\xff', b'', f'rx_login_data\t{digest}'.encode(), f'tx_\t{digest}'.encode(),
                   f'{valid}\n{valid}'.encode(), f'tx_bad/name\t{digest}'.encode(),
                   f'tx_bad\\name\t{digest}'.encode(), f'tx_bad\tname\t{digest}'.encode(),
                   b'tx_login_data\t123', ('tx_login_data\t' + 'g' * 128).encode())
        self.stage_database(DBName.LOGIN_DATA)
        for contents in records:
            self.rekeying.marker.write_bytes(contents + hashlib.blake2b(contents, digest_size=32).digest())
            with self.subTest(contents=contents), self.assertRaisesRegex(RuntimeError, 'Invalid committed'):
                self.rekeying.complete(self.verify_file)
            self.assertEqual(len(self.rekeying._staged_files()), 1)

    def test_completion_rejects_changed_extra_and_unauthenticated_files(self) -> None:
        """Verify the whole committed set before replacing any active database."""
        login = self.stage_database(DBName.LOGIN_DATA)
        self.rekeying.commit(1)
        login.write_bytes(b'corrupted')
        with self.assertRaisesRegex(RuntimeError, 'failed verification'):
            self.rekeying.complete(self.verify_file)
        login.write_bytes(b'replacement')
        extra = self.stage_database('extra')
        with self.assertRaisesRegex(RuntimeError, 'Unexpected committed replacement'):
            self.rekeying.complete(self.verify_file)
        extra.unlink()
        with self.assertRaisesRegex(RuntimeError, 'failed verification'):
            self.rekeying.complete(lambda _path: False)
        self.assertTrue(login.exists())
        self.assertTrue(self.rekeying.marker.exists())


class TestContactKeyUpdate(unittest.TestCase):
    """Verify shared staging, commit order, and fail-closed exchange cleanup."""

    def setUp(self) -> None:
        """Record both stores and their shared migration in one operation history."""
        self.contacts  = Mock(spec=ContactList)
        self.keys      = Mock(spec=KeyStore)
        self.migration = Mock(spec=DatabaseRekeying)

        self.contacts.begin_key_exchange.return_value = self.migration

        self.operations = Mock()
        self.operations.attach_mock(self.contacts,  'contacts')
        self.operations.attach_mock(self.keys,      'keys')
        self.operations.attach_mock(self.migration, 'migration')

    def test_success_commits_and_completes_both_stores_before_releasing_staging(self) -> None:
        """Share one migration and promote its verified pair before ordinary writes resume."""
        with contact_key_update(self.contacts, self.keys):
            self.operations.write_databases()
            self.migration.commit_contact_keys.assert_not_called()

        self.assertEqual(self.operations.mock_calls,
                         [call.contacts.begin_key_exchange(),
                          call.keys.begin_key_exchange(self.migration),
                          call.write_databases(),
                          call.migration.commit_contact_keys(),
                          call.migration.complete(self.keys.verify_rekeyed_database),
                          call.contacts.end_key_exchange(),
                          call.keys.end_key_exchange()])

    def test_recoverable_loop_errors_require_restart_and_preserve_the_cause(self) -> None:
        """Stop the output loop from continuing with partly mutated contact/key state."""
        for error in (KeyError('missing contact'), KeyboardInterrupt(), SoftError('interrupted', output=False)):
            with self.subTest(error=type(error)):
                self.contacts.reset_mock()
                self.keys.reset_mock()
                self.migration.reset_mock()

                self.operations.write_databases.side_effect = error

                with self.assertRaisesRegex(RuntimeError, 'restart Receiver for database recovery') as raised:
                    with contact_key_update(self.contacts, self.keys):
                        self.operations.write_databases()

                self.assertIs(raised.exception.__cause__, error)
                self.migration.commit_contact_keys.assert_not_called()
                self.migration.complete.assert_not_called()
                self.contacts.end_key_exchange.assert_called_once_with()
                self.keys.end_key_exchange.assert_called_once_with()

    def test_failed_write_raises_storage_error_before_committing(self) -> None:
        """Release staging while leaving recovery files intact after a write failure."""
        error = OSError('disk full')
        with self.assertRaises(OSError) as raised:
            with contact_key_update(self.contacts, self.keys):
                raise error

        self.assertIs(raised.exception, error)
        self.migration.commit_contact_keys.assert_not_called()
        self.migration.complete.assert_not_called()
        self.migration.discard.assert_not_called()
        self.contacts.end_key_exchange.assert_called_once_with()
        self.keys.end_key_exchange.assert_called_once_with()

    def test_staging_and_commit_failures_always_release_both_stores(self) -> None:
        """Retain recovery ownership when beginning, committing, or completing an exchange fails."""
        for operation in (self.contacts.begin_key_exchange, self.keys.begin_key_exchange,
                          self.migration.commit_contact_keys, self.migration.complete):
            with self.subTest(operation=operation):
                self.contacts.reset_mock()
                self.keys.reset_mock()
                self.migration.reset_mock()
                error = OSError('storage unavailable')
                operation.side_effect = error
                try:
                    with self.assertRaises(OSError) as raised:
                        with contact_key_update(self.contacts, self.keys):
                            self.operations.write_databases()
                finally:
                    operation.side_effect = None

                self.assertIs(raised.exception, error)
                self.contacts.end_key_exchange.assert_called_once_with()
                self.keys.end_key_exchange.assert_called_once_with()
                self.migration.discard.assert_not_called()
                if operation is not self.migration.complete:
                    self.migration.complete.assert_not_called()


class TestCapacityAndProfileUpdates(unittest.TestCase):
    """Verify staging order, cleanup, and restart requirements for grouped writes."""

    def test_capacity_update_commits_and_releases_every_store(self) -> None:
        """Complete the shared migration before ending settings and store staging."""
        operations = Mock()
        migration  = operations.contacts.begin_key_exchange.return_value
        with contact_capacity_update(operations.settings, operations.contacts, operations.keys):
            operations.write()
        self.assertEqual(operations.mock_calls, [
            call.contacts.begin_key_exchange(),
            call.keys.begin_key_exchange(migration),
            call.settings.begin_contact_capacity_update(migration),
            call.write(),
            call.contacts.begin_key_exchange().commit_contact_capacity(),
            call.contacts.begin_key_exchange().complete(operations.keys.verify_rekeyed_database),
            call.contacts.end_key_exchange(),
            call.keys.end_key_exchange(),
            call.settings.end_contact_capacity_update()])

    def test_profile_update_requires_all_or_no_dependents(self) -> None:
        """Allow directory-only updates and reject partially attached stores."""
        profiles = Mock()
        with profile_database_update(profiles, None, None, None):
            profiles.write()
        profiles.assert_has_calls([call.write()])
        profiles.begin_profile_update.assert_not_called()
        for contacts, groups, keys in ((Mock(), None, None), (None, Mock(), Mock()), (Mock(), Mock(), None)):
            with self.subTest(contacts=contacts, groups=groups, keys=keys):
                with self.assertRaisesRegex(RuntimeError, 'every dependent database'):
                    with profile_database_update(profiles, contacts, groups, keys):
                        self.fail('Incomplete stores must not enter the update.')

    def test_profile_update_commits_before_releasing_every_store(self) -> None:
        """Stage all profile partitions under the contact migration and complete it."""
        operations = Mock()
        migration  = operations.contacts.begin_key_exchange.return_value
        with profile_database_update(operations.profiles, operations.contacts, operations.groups, operations.keys):
            operations.write()
        self.assertEqual(operations.mock_calls, [
            call.contacts.begin_key_exchange(),
            call.keys.begin_key_exchange(migration),
            call.profiles.begin_profile_update(migration),
            call.groups.begin_profile_update(migration),
            call.write(),
            call.contacts.begin_key_exchange().commit_profiles(),
            call.contacts.begin_key_exchange().complete(operations.keys.verify_rekeyed_database),
            call.contacts.end_key_exchange(),
            call.keys.end_key_exchange(),
            call.profiles.end_profile_update(),
            call.groups.end_profile_update()])

    def test_interrupted_updates_release_stores_and_preserve_the_cause(self) -> None:
        """Require a restart after loop errors and raise the original storage error."""
        for profile_update in (False, True):
            for error in (KeyError('missing'), KeyboardInterrupt(), SoftError('interrupted', output=False),
                          OSError('disk full')):
                with self.subTest(profile_update=profile_update, error=type(error)):
                    operations = Mock()
                    migration  = operations.contacts.begin_key_exchange.return_value
                    context = (profile_database_update(operations.profiles, operations.contacts,
                                                       operations.groups, operations.keys) if profile_update else
                               contact_capacity_update(operations.settings, operations.contacts, operations.keys))

                    operations.write.side_effect = error
                    with self.assertRaises(OSError if isinstance(error, OSError) else RuntimeError) as raised:
                        with context:
                            operations.write()

                    if isinstance(error, OSError):
                        self.assertIs(raised.exception, error)
                    else:
                        self.assertIs(raised.exception.__cause__, error)
                        self.assertIn('restart Receiver', str(raised.exception))
                    operations.contacts.end_key_exchange.assert_called_once_with()
                    operations.keys.end_key_exchange.assert_called_once_with()
                    if profile_update:
                        operations.profiles.end_profile_update.assert_called_once_with()
                        operations.groups.end_profile_update.assert_called_once_with()
                    else:
                        operations.settings.end_contact_capacity_update.assert_called_once_with()
                    migration.commit_profiles.assert_not_called()
                    migration.commit_contact_capacity.assert_not_called()
                    migration.complete.assert_not_called()
