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

from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Optional as O, TYPE_CHECKING

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.algorithms.csprng import csprng
from src.common.exceptions import SoftError
from src.common.statics import CryptoVarLength, DBName, KeyLength, ProgramID

if TYPE_CHECKING:
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings


@contextmanager
def lock_database_snapshot(directory: Path, *, exclusive: bool) -> Iterator[None]:
    """Keep live readers and committed database replacements from overlapping."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(descriptor)


def is_valid_migration_id(migration_id: str) -> bool:
    """Check that a migration ID is exactly 32 lowercase hexadecimal characters."""
    if len(migration_id) != 32:
        return False
    return all(character in '0123456789abcdef' for character in migration_id)


def migration_id_from_staged_database(filename: str, program_id: ProgramID) -> O[str]:
    """Read the migration ID from a program's staged database or unfinished write."""
    program_prefix = f'{program_id}_'
    if not filename.startswith(program_prefix):
        return None

    database_filename = filename.removeprefix(program_prefix).removesuffix('_temp')
    database_name, _, migration_id = database_filename.rpartition('_rekey_')
    if not database_name or '\n' in database_name:
        return None
    if not is_valid_migration_id(migration_id):
        return None
    return migration_id


class RekeyingError(RuntimeError):
    """Require a session restart after a failed rekey with suspended workers."""


class DatabaseRekeying:
    """Commit or discard one program's staged databases as a recoverable group."""

    def __init__(self,
                 database_dir : str,
                 program_id   : ProgramID,
                 migration_id : O[str] = None,
                 ) -> None:
        """Create a migration or reopen one discovered during startup recovery."""
        if migration_id is None:
            migration_id = csprng(KeyLength.DB_MIGRATION_ID).hex()

        if not is_valid_migration_id(migration_id):
            raise ValueError('Invalid database migration ID.')

        self.directory    = Path(database_dir)
        self.program_id   = program_id
        self.migration_id = migration_id

    @property
    def marker(self) -> Path:
        """Return the program-scoped marker that commits this migration."""
        return self.directory / f'{self.program_id}_rekey_complete_{self.migration_id}'

    def _staged_files(self) -> list[Path]:
        """Return completed replacement files belonging to this migration."""
        return sorted(self.directory.glob(f'{self.program_id}_*_rekey_{self.migration_id}'))

    def _unfinished_files(self) -> list[Path]:
        """Return interrupted atomic writes belonging to this migration."""
        return sorted(self.directory.glob(f'{self.program_id}_*_rekey_{self.migration_id}_temp'))

    def _sync_directory(self) -> None:
        """Persist file creation, replacement, and removal in the database directory."""
        descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def commit(self, database_count: int) -> None:
        """Durably commit only after every writer has verified its replacement file."""
        staged_files = self._staged_files()
        login_file   = self.directory / f'{self.program_id}_{DBName.LOGIN_DATA}_rekey_{self.migration_id}'

        if (len(staged_files) != database_count
                or login_file not in staged_files
                or self._unfinished_files()):
            raise RuntimeError('The replacement database set is incomplete.')

        self._write_commit_marker()

    def commit_contact_keys(self) -> None:
        """Commit exactly the Receiver contact and key databases without rekeying."""
        expected_files = {self.directory / f'{self.program_id}_{name}_rekey_{self.migration_id}'
                          for name in (DBName.CONTACTS, DBName.KEY_STORE)}
        if (self.program_id != ProgramID.RX
                or set(self._staged_files()) != expected_files
                or self._unfinished_files()):
            raise RuntimeError('The replacement contact/key database pair is incomplete.')

        self._write_commit_marker()

    def commit_contact_capacity(self) -> None:
        """Commit the Receiver capacity setting and both resized databases."""
        expected_files = {self.directory / f'{self.program_id}_{name}_rekey_{self.migration_id}'
                          for name in (DBName.SETTINGS, DBName.CONTACTS, DBName.KEY_STORE)}
        if (self.program_id != ProgramID.RX
                or set(self._staged_files()) != expected_files
                or self._unfinished_files()):
            raise RuntimeError('The replacement contact capacity database set is incomplete.')

        self._write_commit_marker()

    def _write_commit_marker(self) -> None:
        """Persist the complete replacement set and its verified file contents."""
        suffix  = f'_rekey_{self.migration_id}'
        records = []
        for path in self._staged_files():
            name = path.name.removesuffix(suffix)
            if any(character in name for character in ('/', '\\', '\n', '\t')):
                raise RuntimeError('Invalid replacement database filename.')
            with path.open('rb') as file:
                digest = hashlib.file_digest(file, 'blake2b').hexdigest()
            records.append(f'{name}\t{digest}')

        # A torn marker must not look like a complete migration with fewer files.
        contents = '\n'.join(records).encode()
        marker   = contents + blake2b(contents)

        # Writers fsync file contents; persist their final names before the marker.
        self._sync_directory()
        descriptor = os.open(self.marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            if os.write(descriptor, marker) != len(marker):
                raise OSError('Incomplete database migration marker write.')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        self._sync_directory()

    def _committed_files(self) -> list[tuple[Path, Path]]:
        """Check committed hashes, choosing staged or already-promoted files."""
        # Reject a torn or corrupted marker before reading its file list.
        marker = self.marker.read_bytes()
        contents, checksum = marker[:-CryptoVarLength.BLAKE2_DIGEST], marker[-CryptoVarLength.BLAKE2_DIGEST:]
        if blake2b(contents) != checksum:
            raise RuntimeError('Invalid committed database migration.')
        try:
            records = contents.decode().split('\n')
        except UnicodeDecodeError as error:
            raise RuntimeError('Invalid committed database migration.') from error

        files : list[tuple[Path, Path]] = []
        names : set[str]                = set()
        for record in records:

            # Require unique filenames for this program and valid hexadecimal hashes.
            name, separator, digest = record.partition('\t')
            if (not separator or not name.startswith(f'{self.program_id}_')
                    or name == f'{self.program_id}_' or name in names
                    or any(character in name for character in ('/', '\\', '\n', '\t'))
                    or len(digest) != 128 or any(character not in '0123456789abcdef' for character in digest)):
                raise RuntimeError('Invalid committed database migration.')
            names.add(name)

            # A previous recovery attempt may already have promoted this member.
            staged = self.directory / f'{name}_rekey_{self.migration_id}'
            active = self.directory / name
            source = staged if staged.exists() else active

            # Accept only the exact file contents recorded at commit.
            with source.open('rb') as file:
                if hashlib.file_digest(file, 'blake2b').hexdigest() != digest:
                    raise RuntimeError(f'Replacement database failed verification: {name}')
            files.append((source, active))

        # Reject staged files that were not part of the committed set.
        expected_staged = {self.directory / f'{name}_rekey_{self.migration_id}' for name in names}
        if not set(self._staged_files()).issubset(expected_staged):
            raise RuntimeError('Unexpected committed replacement database.')
        return files

    def commit_profiles(self) -> None:
        """Commit the Receiver profile directory and all dependent partitions."""
        expected_files = {self.directory / f'{self.program_id}_{name}_rekey_{self.migration_id}'
                          for name in (DBName.ONION_DB, DBName.CONTACTS, DBName.GROUPS, DBName.KEY_STORE)}
        if (self.program_id != ProgramID.RX
                or set(self._staged_files()) != expected_files
                or self._unfinished_files()):
            raise RuntimeError('The replacement profile database set is incomplete.')

        self._write_commit_marker()

    def complete(self, verify_file: Callable[[Path], bool]) -> None:
        """Validate and authenticate the whole committed set before any promotion."""
        if self._unfinished_files():
            raise RuntimeError('Invalid committed database migration.')

        files = self._committed_files()
        for source, _active in files:
            if not verify_file(source):
                raise RuntimeError(f'Replacement database failed verification: {source.name}')

        with lock_database_snapshot(self.directory, exclusive=True):
            # Ordinary write recovery must never promote an old-key temp over a new DB.
            for _source, active in files:
                (self.directory / f'{active.name}_temp').unlink(missing_ok=True)
            self._sync_directory()

            for source, active in files:
                if source != active:
                    os.replace(source, active)
                    self._sync_directory()

            # A crash here leaves only the marker; repeating completion is harmless.
            self.marker.unlink()
            self._sync_directory()

    def discard(self) -> None:
        """Remove uncommitted replacements while leaving every active file untouched."""
        if self.marker.exists():
            raise RuntimeError('A committed database migration cannot be discarded.')

        for path in self._staged_files() + self._unfinished_files():
            path.unlink()
        self._sync_directory()


def recover_database_rekeying(database_dir : str,
                              program_id   : ProgramID,
                              complete     : Callable[[DatabaseRekeying], None],
                              ) -> None:
    """Discard uncommitted writes or unlock and validate a committed migration."""
    directory = Path(database_dir)
    if not directory.exists():
        return

    marker_prefix = f'{program_id}_rekey_complete_'

    migration_ids : set[str] = set()
    committed_ids : set[str] = set()

    for path in directory.iterdir():
        if path.name.startswith(marker_prefix):
            marker_id = path.name.removeprefix(marker_prefix)
            if is_valid_migration_id(marker_id):
                migration_ids.add(marker_id)
                committed_ids.add(marker_id)
                continue

        staged_id = migration_id_from_staged_database(path.name, program_id)
        if staged_id is not None:
            migration_ids.add(staged_id)

    if len(committed_ids) > 1:
        raise RuntimeError('Multiple committed database migrations require manual recovery.')

    for migration_id in sorted(migration_ids):
        rekeying = DatabaseRekeying(database_dir, program_id, migration_id)
        if migration_id in committed_ids:
            complete(rekeying)
        else:
            rekeying.discard()


@contextmanager
def contact_key_update(contact_list: 'ContactList', key_store: 'KeyStore') -> Iterator[None]:
    """Stage contact/key writes together and finish recovery before reporting success.

    The output worker is the sole writer during this operation. Storage failures
    must stop it: startup discards uncommitted files or completes the committed
    pair before loading either database. Never continue with partially mutated
    in-memory contact/key state after an interrupted update.
    """
    try:
        try:
            migration = contact_list.begin_key_exchange()
            key_store.begin_key_exchange(migration)
            yield
            migration.commit_contact_keys()
            migration.complete(key_store.verify_rekeyed_database)
        finally:
            contact_list.end_key_exchange()
            key_store.end_key_exchange()
    except (KeyError, KeyboardInterrupt, SoftError) as error:
        # The output loop normally catches these and continues using its stores.
        raise RuntimeError('Contact key update interrupted; restart Receiver for database recovery.') from error


@contextmanager
def contact_capacity_update(settings     : 'Settings',
                            contact_list : 'ContactList',
                            key_store    : 'KeyStore',
                            ) -> Iterator[None]:
    """Commit settings and contact/key padding under one startup recovery marker.

    The output worker is the sole writer. A failed write must stop it before
    changed in-memory settings or stores can be reused. Startup discards the
    uncommitted set or finishes promoting every committed replacement.
    """
    try:
        try:
            migration = contact_list.begin_key_exchange()
            key_store.begin_key_exchange(migration)
            settings.begin_contact_capacity_update(migration)
            yield
            migration.commit_contact_capacity()
            migration.complete(key_store.verify_rekeyed_database)
        finally:
            contact_list.end_key_exchange()
            key_store.end_key_exchange()
            settings.end_contact_capacity_update()
    except (KeyError, KeyboardInterrupt, SoftError) as error:
        raise RuntimeError('Contact capacity update interrupted; restart Receiver for database recovery.') from error


@contextmanager
def profile_database_update(profiles     : 'ProfileDirectory',
                            contact_list : O['ContactList'],
                            group_list   : O['GroupList'],
                            key_store    : O['KeyStore'],
                            ) -> Iterator[None]:
    """Commit a profile change and its partition resizes as one recoverable set.

    Directory-only operations need only their ordinary atomic write. With
    dependent stores attached, the sole output writer stages every database;
    startup discards an uncommitted set or finishes promoting a committed set.
    Failed updates must stop the worker before it reuses changed memory state.
    """
    if contact_list is None and group_list is None and key_store is None:
        yield
        return
    if contact_list is None or group_list is None or key_store is None:
        raise RuntimeError('Profile updates require every dependent database.')

    try:
        try:
            migration = contact_list.begin_key_exchange()
            key_store .begin_key_exchange(migration)
            profiles  .begin_profile_update(migration)
            group_list.begin_profile_update(migration)
            yield
            migration.commit_profiles()
            migration.complete(key_store.verify_rekeyed_database)
        finally:
            contact_list.end_key_exchange()
            key_store   .end_key_exchange()
            profiles    .end_profile_update()
            group_list  .end_profile_update()
    except (KeyError, KeyboardInterrupt, SoftError) as error:
        raise RuntimeError('Profile update interrupted; restart Receiver for database recovery.') from error
