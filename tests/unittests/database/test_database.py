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

import hashlib
import os
import tempfile
import unittest

from pathlib import Path
from typing import cast
from unittest import mock
from unittest.mock import MagicMock

import nacl.exceptions

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.statics import CryptoVarLength, DatabaseLiterals, DBName, ProgramID
from src.common.types_custom import BoolRekeyDB, BoolReplaceDB
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase, TFCDatabase, TFCEncryptedDatabase, TFCUnencryptedDatabase
from src.database.db_masterkey import MasterKey
from src.database.rekeying import DatabaseRekeying
from tests.factories import nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

def buffer_key_mock() -> tuple[BufferKey, MagicMock]:
    """Return a typed BufferKey double and its inspectable mock."""
    key = MagicMock(spec=BufferKey)
    return cast(BufferKey, cast(object, key)), key


def master_key_mock() -> tuple[MasterKey, MagicMock]:
    """Return a typed MasterKey double and its inspectable mock."""
    key = MagicMock(spec=MasterKey)
    return cast(MasterKey, cast(object, key)), key


class TestTFCDatabase(unittest.TestCase):
    """Test common atomic storage behavior independent of protection mechanism."""

    def setUp(self) -> None:
        """Isolate database files under one test-specific working directory."""
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.working_dir = mock.patch('src.database.database.get_working_dir', return_value=self.directory.name)
        self.working_dir.start()
        self.addCleanup(self.working_dir.stop)
        self.database = TFCUnencryptedDatabase('state', ProgramID.TX)

    def test_paths_and_profile_buffer_names_are_profile_scoped(self) -> None:
        """Keep database paths program-prefixed and Relay buffers profile-namespaced."""
        profile = nick_to_profile_pub_key('Alice')

        self.assertIs(   self.database.program_id,        ProgramID.TX)
        self.assertEqual(self.database.raw_database_name, 'state')
        self.assertEqual(self.database.database_name,     'tx_state')
        self.assertEqual(self.database.database_dir,      f'{self.directory.name}/user_data')
        self.assertEqual(self.database.path_to_db,        f'{self.directory.name}/user_data/tx_state')
        self.assertEqual(self.database.path_to_temp_db,   f'{self.directory.name}/user_data/tx_state_temp')
        self.assertEqual(profile_buffer_database_name('buffer', profile),
                         f'buffer_{profile.public_bytes_raw.hex()}')
        other_profile = nick_to_profile_pub_key('Bob')
        self.assertNotEqual(profile_buffer_database_name('buffer', profile),
                            profile_buffer_database_name('buffer', other_profile))

    def test_base_protection_methods_are_abstract(self) -> None:
        """Require each concrete database to provide its own integrity mechanism."""
        database = TFCDatabase('base', ProgramID.TX)
        self.assertIsNone(database.max_bytes)

        with self.assertRaises(NotImplementedError):
            database.protect_database(b'data')
        with self.assertRaises(NotImplementedError):
            database.validate_database(b'data')

    def test_load_rejects_a_file_above_the_explicit_ceiling(self) -> None:
        """Reject oversized active records before validation."""
        self.database.store_database(b'active')
        with mock.patch('src.database.database.CriticalError', side_effect=RuntimeError) as error:
            with self.assertRaises(RuntimeError):
                self.database.load_database(max_bytes=1)
        error.assert_called_once_with(f'Invalid data in database {self.database.path_to_db}')

    def test_write_to_file_persists_exact_bytes_and_syncs_the_file(self) -> None:
        """Write exact content and request synchronization with the storage device."""
        path = f'{self.directory.name}/database'

        with mock.patch('src.database.database.os.fsync') as fsync:
            TFCDatabase.write_to_file(path, b'database data')

        self.assertEqual(Path(path).read_bytes(), b'database data')
        fsync.assert_called_once()
        self.assertIsInstance(fsync.call_args.args[0], int)

    def test_store_can_defer_replacement_and_activate_the_temp_database(self) -> None:
        """Leave a verified write pending when requested and later activate it atomically."""
        self.database.store_database(b'pending', replace=BoolReplaceDB(False))

        self.assertTrue( os.path.isfile(self.database.path_to_temp_db))
        self.assertFalse(os.path.isfile(self.database.path_to_db))

        self.database.replace_database()

        self.assertFalse(os.path.isfile(self.database.path_to_temp_db))
        self.assertEqual(self.database.load_database(), b'pending')

    def test_replace_database_without_a_temp_file_is_a_noop(self) -> None:
        """Do not invoke atomic replacement when no pending database exists."""
        with mock.patch('src.database.database.os.replace') as replace:
            self.database.replace_database()

        replace.assert_not_called()

    def test_ensure_temp_write_succeeds_at_the_retry_boundary(self) -> None:
        """Allow the final verification attempt before the retry limit."""
        results = [False] * (DatabaseLiterals.DB_WRITE_RETRY_LIMIT - 1) + [True]

        with mock.patch.object(TFCDatabase, 'write_to_file') as write, \
             mock.patch.object(TFCDatabase, 'verify_file', side_effect=results) as verify:
            self.database.ensure_temp_write(b'protected')

        self.assertEqual(write.call_count,  DatabaseLiterals.DB_WRITE_RETRY_LIMIT)
        self.assertEqual(verify.call_count, DatabaseLiterals.DB_WRITE_RETRY_LIMIT)
        write.assert_called_with(self.database.path_to_temp_db, b'protected')
        verify.assert_called_with(self.database.path_to_temp_db, max_bytes=len(b'protected'))

    def test_ensure_temp_write_fails_after_the_retry_limit(self) -> None:
        """Stop retrying unverifiable writes at the configured limit."""
        expected = (f"Writing to database '{self.database.path_to_temp_db}' failed after "
                    f'{DatabaseLiterals.DB_WRITE_RETRY_LIMIT} retries.')

        with mock.patch.object(TFCDatabase, 'write_to_file') as write, \
             mock.patch.object(TFCDatabase, 'verify_file', return_value=False) as verify, \
             mock.patch('src.database.database.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.database.ensure_temp_write(b'protected')

        critical_error.assert_called_once_with(expected)
        self.assertEqual(write.call_count,  DatabaseLiterals.DB_WRITE_RETRY_LIMIT)
        self.assertEqual(verify.call_count, DatabaseLiterals.DB_WRITE_RETRY_LIMIT)

    def test_load_promotes_a_valid_interrupted_write(self) -> None:
        """Prefer a fully written and valid temporary database over stale active data."""
        self.database.store_database(b'old')
        TFCDatabase.write_to_file(self.database.path_to_temp_db, self.database.protect_database(b'new'))

        self.assertEqual(self.database.load_database(), b'new')
        self.assertFalse(os.path.exists(self.database.path_to_temp_db))

    def test_load_discards_an_invalid_interrupted_write(self) -> None:
        """Retain valid active data when an interrupted write cannot be verified."""
        self.database.store_database(b'active')
        TFCDatabase.write_to_file(self.database.path_to_temp_db, b'tampered')

        self.assertEqual(self.database.load_database(), b'active')
        self.assertFalse(os.path.exists(self.database.path_to_temp_db))

    def test_load_tolerates_a_concurrently_removed_invalid_temp_file(self) -> None:
        """Retain the valid active database when cleanup loses a deletion race."""
        self.database.store_database(b'active')
        TFCDatabase.write_to_file(self.database.path_to_temp_db, b'tampered')

        with mock.patch('src.database.database.os.remove', side_effect=FileNotFoundError):
            self.assertEqual(self.database.load_database(), b'active')

    def test_verify_file_reports_missing_and_invalid_files(self) -> None:
        """Return false for both an absent file and content that fails validation."""
        self.assertFalse(self.database.verify_file(self.database.path_to_db))
        TFCDatabase.write_to_file(self.database.path_to_db, b'tampered')
        self.assertFalse(self.database.verify_file(self.database.path_to_db))

    def test_load_rejects_active_data_when_validation_returns_none(self) -> None:
        """Fail closed if a concrete validator declines active database contents."""
        self.database.store_database(b'active')
        expected = f'Invalid data in database {self.database.path_to_db}'

        with mock.patch.object(self.database, 'validate_database', return_value=None), \
             mock.patch('src.database.database.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.database.load_database()

        critical_error.assert_called_once_with(expected)


class TestTFCUnencryptedDatabase(unittest.TestCase):
    """Test digest protection for the unencrypted login database."""

    def setUp(self) -> None:
        """Create an isolated unencrypted database."""
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.working_dir = mock.patch('src.database.database.get_working_dir', return_value=self.directory.name)
        self.working_dir.start()
        self.addCleanup(self.working_dir.stop)
        self.database = TFCUnencryptedDatabase('login', ProgramID.RX)

    def test_protect_appends_the_expected_blake2_digest(self) -> None:
        """Append a 256-bit BLAKE2 digest to plaintext."""
        plaintext = b'login data'
        digest    = hashlib.blake2b(plaintext, digest_size=CryptoVarLength.BLAKE2_DIGEST).digest()

        self.assertEqual(self.database.protect_database(plaintext), plaintext + digest)

    def test_login_records_require_a_marker_and_enforce_the_native_ceiling(self) -> None:
        """Round-trip marked login data and reject unmarked or oversized records."""
        database = TFCUnencryptedDatabase(DBName.LOGIN_DATA, ProgramID.RX)
        database.store_database(b'login fields')
        self.assertEqual(database.load_database(), b'login fields')
        ceiling = database.max_bytes
        self.assertIsNotNone(ceiling)
        self.assertEqual(database.load_database(max_bytes=cast(int, ceiling) + 1), b'login fields')
        with self.assertRaises(ValueError):
            database.read_database_file(database.path_to_db, max_bytes=1)
        unmarked = self.database.protect_database(b'login fields')
        self.assertIsNone(database.validate_database(unmarked))

    def test_validate_accepts_valid_data_and_rejects_malformed_data(self) -> None:
        """Return only plaintext with an intact full-length digest."""
        protected = self.database.protect_database(b'login data')

        self.assertEqual(self.database.validate_database(protected), b'login data')
        for malformed in (b'', b'short', protected[:-1], protected[:-1] + b'x'):
            with self.subTest(malformed=malformed):
                self.assertIsNone(self.database.validate_database(malformed))

    def test_validate_maps_invalid_active_data_to_a_critical_error(self) -> None:
        """Report the active database path when its digest is invalid."""
        with mock.patch('src.database.database.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.database.validate_database(b'tampered', self.database.path_to_db)

        critical_error.assert_called_once_with(f'Invalid data in database {self.database.path_to_db}')


class TestTFCBufferKeyDatabase(unittest.TestCase):
    """Test encryption through the Relay BufferKey boundary."""

    def setUp(self) -> None:
        """Create an isolated BufferKey-protected database with an inspectable key."""
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.working_dir = mock.patch('src.database.database.get_working_dir', return_value=self.directory.name)
        self.working_dir.start()
        self.addCleanup(self.working_dir.stop)
        key, self.key = buffer_key_mock()
        self.database = TFCBufferKeyDatabase('buffer', key, ProgramID.RP)

    def test_protect_and_validate_delegate_with_the_database_context(self) -> None:
        """Encrypt plaintext and supply empty or active-path context during decryption."""
        self.key.encrypt_and_sign.return_value = b'ciphertext'
        self.key.auth_and_decrypt.return_value  = b'plaintext'

        self.assertEqual(self.database.protect_database(b'plaintext'), b'ciphertext')
        self.key.encrypt_and_sign.assert_called_once_with(b'plaintext')

        self.assertEqual(self.database.validate_database(b'ciphertext'), b'plaintext')
        self.key.auth_and_decrypt.assert_called_once_with(b'ciphertext', database='')

        self.key.auth_and_decrypt.reset_mock()
        self.assertEqual(self.database.validate_database(b'ciphertext', self.database.path_to_db), b'plaintext')
        self.key.auth_and_decrypt.assert_called_once_with(b'ciphertext', database=self.database.path_to_db)

    def test_validate_maps_authentication_failure_by_context(self) -> None:
        """Make verification failure nonfatal and active-database failure fatal."""
        self.key.auth_and_decrypt.side_effect = nacl.exceptions.CryptoError

        self.assertIsNone(self.database.validate_database(b'tampered'))
        with mock.patch('src.database.database.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.database.validate_database(b'tampered', self.database.path_to_db)

        critical_error.assert_called_once_with(f'Invalid data in database {self.database.path_to_db}')


class TestTFCEncryptedDatabase(unittest.TestCase):
    """Test master-key protection, key replacement, and rekey migration."""

    def setUp(self) -> None:
        """Create an isolated encrypted database with an inspectable master key."""
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.working_dir = mock.patch('src.database.database.get_working_dir', return_value=self.directory.name)
        self.working_dir.start()
        self.addCleanup(self.working_dir.stop)
        key, self.key = master_key_mock()
        self.database = TFCEncryptedDatabase('encrypted', key, ProgramID.TX)

    def test_protect_and_validate_use_the_active_key_and_database_context(self) -> None:
        """Forward data, active-path context, and the normal-key selector exactly."""
        self.key.encrypt_and_sign.return_value = b'ciphertext'
        self.key.auth_and_decrypt.return_value  = b'plaintext'

        self.assertEqual(self.database.protect_database(b'plaintext'), b'ciphertext')
        self.key.encrypt_and_sign.assert_called_once_with(b'plaintext', rekey=BoolRekeyDB(False))

        self.assertEqual(self.database.validate_database(b'ciphertext'), b'plaintext')
        self.key.auth_and_decrypt.assert_called_once_with(b'ciphertext', rekey=BoolRekeyDB(False))

        self.key.auth_and_decrypt.reset_mock()
        self.assertEqual(self.database.validate_database(b'ciphertext', self.database.path_to_db), b'plaintext')
        self.key.auth_and_decrypt.assert_called_once_with(b'ciphertext',
                                                          database=self.database.path_to_db,
                                                          rekey=BoolRekeyDB(False))

    def test_validate_maps_authentication_failure_by_context(self) -> None:
        """Make verification failure nonfatal and active-database failure fatal."""
        self.key.auth_and_decrypt.side_effect = nacl.exceptions.CryptoError

        self.assertIsNone(self.database.validate_database(b'tampered'))
        with mock.patch('src.database.database.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.database.validate_database(b'tampered', self.database.path_to_db)

        critical_error.assert_called_once_with(f'Invalid data in database {self.database.path_to_db}')

    def test_set_database_key_selects_the_replacement_key(self) -> None:
        """Use a newly installed key provider for subsequent protection."""
        replacement, replacement_mock = master_key_mock()
        replacement_mock.encrypt_and_sign.return_value = b'new ciphertext'

        self.database.set_database_key(replacement)

        self.assertEqual(self.database.protect_database(b'plaintext'), b'new ciphertext')
        replacement_mock.encrypt_and_sign.assert_called_once_with(b'plaintext', rekey=BoolRekeyDB(False))
        self.key.encrypt_and_sign.assert_not_called()

    def test_real_encrypted_store_replaces_active_and_stale_temp_data(self) -> None:
        """Persist authenticated ciphertext and recover the new plaintext with the master key."""
        key = MasterKey.__new__(MasterKey)
        key.replace_active_key(b'k' * 32)
        self.database.set_database_key(key)
        self.database.store_database(b'old data')
        Path(self.database.path_to_temp_db).write_bytes(b'interrupted write')

        self.database.store_database(b'new data')

        ciphertext = Path(self.database.path_to_db).read_bytes()
        self.assertNotEqual(ciphertext, b'new data')
        self.assertEqual(key.auth_and_decrypt(ciphertext), b'new data')
        self.assertTrue(self.database.verify_file(self.database.path_to_db))
        self.assertFalse(Path(self.database.path_to_temp_db).exists())

    def test_real_encrypted_recovery_promotes_only_authenticated_temp_data(self) -> None:
        """Retain old data after same-length corruption and prefer intact pending data."""
        key = MasterKey.__new__(MasterKey)
        key.replace_active_key(b'k' * 32)
        self.database.set_database_key(key)

        for tampered in (False, True):
            with self.subTest(tampered=tampered):
                self.database.store_database(b'old data')
                pending = bytearray(key.encrypt_and_sign(b'pending data'))
                if tampered:
                    pending[-1] ^= 1
                Path(self.database.path_to_temp_db).write_bytes(pending)

                self.assertEqual(self.database.load_database(), b'old data' if tampered else b'pending data')
                self.assertFalse(Path(self.database.path_to_temp_db).exists())

    def test_rekey_database_selects_the_cached_key(self) -> None:
        """Pass the rekey selector for both encryption and decryption."""
        key, key_mock = master_key_mock()
        database = TFCEncryptedDatabase('rekey', key, ProgramID.TX, rekey=BoolRekeyDB(True))
        key_mock.encrypt_and_sign.return_value = b'ciphertext'
        key_mock.auth_and_decrypt.return_value  = b'plaintext'

        self.assertEqual(database.protect_database(b'plaintext'), b'ciphertext')
        self.assertEqual(database.validate_database(b'ciphertext'), b'plaintext')
        key_mock.encrypt_and_sign.assert_called_once_with(b'plaintext', rekey=BoolRekeyDB(True))
        key_mock.auth_and_decrypt.assert_called_once_with(b'ciphertext', rekey=BoolRekeyDB(True))

    def test_key_exchange_rejects_unsupported_programs_and_database_names(self) -> None:
        """Allow contact key staging only for Receiver contact and key databases."""
        key, _ = master_key_mock()
        for program_id, database_name in ((ProgramID.TX, DBName.CONTACTS),
                                          (ProgramID.RX, DBName.SETTINGS)):
            with self.subTest(program_id=program_id, database_name=database_name):
                database = TFCEncryptedDatabase(database_name, key, program_id)

                with self.assertRaisesRegex(RuntimeError, 'Invalid contact key database staging operation.'):
                    database.begin_key_exchange()

    def test_key_exchange_rejects_mismatched_migrations_without_changing_state(self) -> None:
        """Reject migrations from another directory or program before enabling staging."""
        key, _   = master_key_mock()
        database = TFCEncryptedDatabase(DBName.CONTACTS, key, ProgramID.RX)

        migrations = (DatabaseRekeying(f'{database.database_dir}/other', ProgramID.RX),
                      DatabaseRekeying(database.database_dir, ProgramID.TX))

        for migration in migrations:
            with self.subTest(directory=migration.directory, program_id=migration.program_id):
                with self.assertRaisesRegex(RuntimeError, 'Contact and key databases must share a directory and program.'):
                    database.begin_key_exchange(migration)

        migration = database.begin_key_exchange()
        self.assertEqual(str(migration.directory), database.database_dir)
        self.assertIs(migration.program_id, ProgramID.RX)

    def test_key_exchange_stages_a_shared_pair_and_restores_normal_writes(self) -> None:
        """Keep active data intact during shared staging and resume writes after it ends."""
        key = MasterKey.__new__(MasterKey)
        key.replace_active_key(b'k' * 32)
        contacts = TFCEncryptedDatabase(DBName.CONTACTS, key, ProgramID.RX)
        keys     = TFCEncryptedDatabase(DBName.KEY_STORE, key, ProgramID.RX)

        contacts.store_database(b'old contacts')
        keys.store_database(b'old keys')
        migration = contacts.begin_key_exchange()
        self.assertIs(keys.begin_key_exchange(migration), migration)

        with self.assertRaisesRegex(RuntimeError, 'Invalid contact key database staging operation.'):
            contacts.begin_key_exchange()

        for database, old_data, staged_data in ((contacts, b'old contacts', b'new contacts'),
                                                (keys, b'old keys', b'new keys')):
            with self.subTest(database_name=database.raw_database_name):
                staged_path = Path(f'{database.path_to_db}_rekey_{migration.migration_id}')
                database.store_database(staged_data, replace=BoolReplaceDB(False))

                self.assertFalse(staged_path.exists())
                self.assertEqual(key.auth_and_decrypt(Path(f'{staged_path}_temp').read_bytes()), staged_data)
                self.assertEqual(database.load_database(), old_data)

                database.store_database(staged_data)

                self.assertFalse(Path(f'{staged_path}_temp').exists())
                self.assertEqual(key.auth_and_decrypt(staged_path.read_bytes()), staged_data)
                self.assertEqual(database.load_database(), old_data)

                database.end_key_exchange()
                database.store_database(b'ordinary write')

                self.assertEqual(database.load_database(), b'ordinary write')
                self.assertEqual(key.auth_and_decrypt(staged_path.read_bytes()), staged_data)

    def test_rekey_with_migration_id_keeps_active_and_default_rekey_paths_untouched(self) -> None:
        """Write verified migration output under its own name until activation."""
        replacement, replacement_mock = master_key_mock()

        replacement_mock.encrypt_and_sign.return_value = b'rekeyed ciphertext'
        replacement_mock.auth_and_decrypt.return_value = b'rekeyed plaintext'
        Path(self.database.path_to_db).write_bytes(b'old ciphertext')

        self.database.rekey_to_temp_db(replacement, b'rekeyed plaintext', migration_id='migration-1')

        migration_path = Path(f'{self.directory.name}/user_data/tx_encrypted_rekey_migration-1')
        self.assertEqual(migration_path.read_bytes(), b'rekeyed ciphertext')
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), b'old ciphertext')
        self.assertFalse(Path(self.database.path_to_rekey_db).exists())
        self.assertFalse(Path(f'{migration_path}_temp').exists())
        replacement_mock.encrypt_and_sign.assert_called_once_with(b'rekeyed plaintext', rekey=BoolRekeyDB(True))
        replacement_mock.auth_and_decrypt.assert_called_once_with(b'rekeyed ciphertext', rekey=BoolRekeyDB(True))

    def test_rekey_writes_with_the_replacement_key_and_migrates_atomically(self) -> None:
        """Create rekey output with the cached key selector and activate it."""
        replacement, replacement_mock = master_key_mock()
        replacement_mock.encrypt_and_sign.return_value = b'rekeyed ciphertext'
        replacement_mock.auth_and_decrypt.return_value  = b'rekeyed plaintext'
        Path(self.database.path_to_db).write_bytes(b'old ciphertext')

        self.database.rekey_to_temp_db(replacement, b'rekeyed plaintext')

        self.assertEqual(self.database.rekey_filename,   'tx_encrypted_rekey')
        self.assertEqual(self.database.path_to_rekey_db, f'{self.directory.name}/user_data/tx_encrypted_rekey')
        self.assertEqual(Path(self.database.path_to_rekey_db).read_bytes(), b'rekeyed ciphertext')
        replacement_mock.encrypt_and_sign.assert_called_once_with(b'rekeyed plaintext', rekey=BoolRekeyDB(True))

        self.database.set_database_key(replacement)
        self.database.migrate_to_rekeyed_db()

        self.assertFalse(os.path.exists(self.database.path_to_rekey_db))
        self.assertEqual(self.database.load_database(), b'rekeyed plaintext')
        self.assertEqual(replacement_mock.auth_and_decrypt.call_args_list,
                         [mock.call(b'rekeyed ciphertext', rekey=BoolRekeyDB(True)),
                          mock.call(b'rekeyed ciphertext',
                                    database=self.database.path_to_db,
                                    rekey=BoolRekeyDB(False))])

    def test_profile_and_capacity_staging_preserve_active_data(self) -> None:
        """Stage supported Receiver writes and restore ordinary writes afterward."""
        key = MasterKey.__new__(MasterKey)
        key.replace_active_key(b'k' * 32)
        for name in (DBName.GROUPS, DBName.ONION_DB, DBName.SETTINGS):
            with self.subTest(name=name):
                database  = TFCEncryptedDatabase(name, key, ProgramID.RX)
                migration = DatabaseRekeying(database.database_dir, ProgramID.RX)
                database.store_database(b'active')
                if name == DBName.SETTINGS:
                    database.begin_contact_capacity_update(migration)
                    with self.assertRaises(RuntimeError):
                        database.begin_contact_capacity_update(migration)
                else:
                    database.begin_profile_update(migration)
                    with self.assertRaises(RuntimeError):
                        database.begin_profile_update(migration)
                database.store_database(b'staged')
                self.assertEqual(database.load_database(), b'active')
                staged_path = Path(f'{database.path_to_db}_rekey_{migration.migration_id}')
                self.assertEqual(key.auth_and_decrypt(staged_path.read_bytes()), b'staged')
                if name == DBName.SETTINGS:
                    database.end_contact_capacity_update()
                else:
                    database.end_profile_update()
                database.store_database(b'ordinary')
                self.assertEqual(database.load_database(), b'ordinary')

    def test_profile_and_capacity_staging_reject_invalid_migrations(self) -> None:
        """Reject unsupported programs, database names, directories, and owners."""
        key, _ = master_key_mock()
        for name in (DBName.GROUPS, DBName.SETTINGS):
            for program, other_dir, owner in ((ProgramID.TX, False, ProgramID.TX),
                                               (ProgramID.RX, True, ProgramID.RX),
                                               (ProgramID.RX, False, ProgramID.TX)):
                with self.subTest(name=name, program=program, other_dir=other_dir, owner=owner):
                    database  = TFCEncryptedDatabase(name, key, program)
                    directory = f'{database.database_dir}/other' if other_dir else database.database_dir
                    migration = DatabaseRekeying(directory, owner)
                    with self.assertRaises(RuntimeError):
                        if name == DBName.SETTINGS:
                            database.begin_contact_capacity_update(migration)
                        else:
                            database.begin_profile_update(migration)
        migration = DatabaseRekeying(self.database.database_dir, ProgramID.RX)
        with self.assertRaises(RuntimeError):
            self.database.begin_profile_update(migration)
        with self.assertRaises(RuntimeError):
            self.database.begin_contact_capacity_update(migration)
