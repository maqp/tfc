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

from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast, Optional as O
from unittest.mock import patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.profile import disabled_weekly_schedule, Profile, PROFILE_REPLICA_RECORD_LENGTH, ProfileReplica
from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID
from src.common.types_custom import BoolReplaceDB, IntMaxNumberOfProfiles, IntOrderNo
from src.database.database import TFCEncryptedDatabase
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import MAX_PROFILE_CAPACITY, PROFILE_REPLICA_ACTIVE_ID_LENGTH, ProfileDirectory
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying


class MemoryDatabase(TFCEncryptedDatabase):
    """Record database operations without encrypting filesystem data."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an in-memory database backed by a path marker."""
        self._path_to_db : str                               = str(path)
        self.plaintext   : O[bytes]                          = plaintext
        self.store_calls : list[tuple[bytes, BoolReplaceDB]] = []
        self.rekeyed     : O[tuple[MasterKey, bytes]]        = None
        self.migrated    : bool                              = False
        self.store_error : O[OSError]                        = None
        super().__init__('profiles', object.__new__(MasterKey), ProgramID.RX)
        if plaintext is not None:
            self._touch_path()

    @property
    def database_dir(self) -> str:
        """Return the test-specific database directory."""
        return str(Path(self._path_to_db).parent)

    @property
    def path_to_db(self) -> str:
        """Return the test-specific database path."""
        return self._path_to_db

    def _touch_path(self) -> None:
        """Create the filesystem marker inspected by ProfileDirectory."""
        path = Path(self.path_to_db)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Record plaintext unless the test requested a storage failure."""
        if self.store_error is not None:
            raise self.store_error
        self.plaintext = data_to_write
        self.store_calls.append((data_to_write, replace))
        self._touch_path()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously recorded plaintext."""
        if self.plaintext is None:
            raise RuntimeError('Memory database has no plaintext.')
        if max_bytes is not None and len(self.plaintext) > max_bytes:
            raise AssertionError('Test database exceeded its byte limit.')
        return self.plaintext

    # Match the database API; this in-memory double does not name migration files.
    def rekey_to_temp_db(self,
                         new_master_key : MasterKey,
                         data_to_write  : bytes,
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Record a temporary rekey request."""
        self.rekeyed = new_master_key, data_to_write

    def migrate_to_rekeyed_db(self) -> None:
        """Record activation of the temporary rekeyed database."""
        self.migrated = True


def settings(max_profiles: object = 4) -> Settings:
    """Create the Settings fields consumed by ProfileDirectory."""
    value = object.__new__(Settings)
    value.program_id = ProgramID.RX
    value.max_number_of_profiles = cast(IntMaxNumberOfProfiles, max_profiles)
    return value


def source_profile(index: int, name: str, order: int, generation: int = 0) -> Profile:
    """Create deterministic source profile data."""
    return Profile(name              = name,
                   onion_private_key = OnionServicePrivateKey(bytes([0xb0 + index]) * 32),
                   timezone_name     = 'UTC',
                   schedule          = disabled_weekly_schedule(),
                   order_no          = IntOrderNo(order),
                   generation        = generation)


def replica(index: int, name: str, order: int, generation: int = 0) -> ProfileReplica:
    """Create a deterministic receiver-side profile record."""
    return ProfileReplica.from_profile(source_profile(index, name, order, generation))


def open_directory(database: MemoryDatabase, max_profiles: object = 4) -> ProfileDirectory:
    """Open a profile directory over an inspectable database."""
    return ProfileDirectory(object.__new__(MasterKey), settings(max_profiles), database=database)


PROFILE_A = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\xa1' * 32))
PROFILE_B = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\xa2' * 32))


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


class ProfileDirectoryTestCase(unittest.TestCase):
    """Provide an isolated filesystem for ProfileDirectory tests."""

    def setUp(self) -> None:
        """Create one unique temporary directory per test."""
        temporary_directory = TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.path = Path(temporary_directory.name)

    def directory(self,
                  plaintext    : O[bytes] = None,
                  max_profiles : object   = 4,
                  ) -> tuple[ProfileDirectory, MemoryDatabase]:
        """Create a directory and its inspectable database."""
        database = MemoryDatabase(self.path / 'rx_profiles', plaintext)
        return open_directory(database, max_profiles), database


class TestProfileDirectoryStorage(ProfileDirectoryTestCase):
    """Test database construction, serialization, and loading."""

    def test_profile_update_forwards_migration_and_completion(self) -> None:
        """Forward coordinated profile writes to the directory's database."""
        directory, _database = self.directory()
        migration            = object.__new__(DatabaseRekeying)
        with patch('src.database.database.TFCEncryptedDatabase.begin_profile_update') as begin, \
             patch('src.database.database.TFCEncryptedDatabase.end_profile_update') as end:
            directory.begin_profile_update(migration)
            begin.assert_called_once_with(migration)
            end.assert_not_called()
            directory.end_profile_update()
            end.assert_called_once_with()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Construction and Storage                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rejects_invalid_configured_capacities(self) -> None:
        """Accept only integer capacities within documented bounds."""
        for capacity in (0, MAX_PROFILE_CAPACITY + 1, True, '4'):
            with self.subTest(capacity=capacity):
                database = MemoryDatabase(self.path / f'invalid_{capacity!s}')
                with self.assertRaisesRegex(ValidationError, 'Maximum profile count must be between'):
                    open_directory(database, capacity)

    def test_empty_directory_is_padded_and_has_no_active_profile(self) -> None:
        """Store an empty active-ID field and one record per configured slot."""
        directory, database = self.directory()
        expected_length     = PROFILE_REPLICA_ACTIVE_ID_LENGTH + 4 * PROFILE_REPLICA_RECORD_LENGTH

        self.assertEqual(len(directory), 0)
        self.assertIsNone(directory.active_profile_pub_key)
        self.assertEqual(database.plaintext, bytes(expected_length))
        with self.assertRaisesRegex(ValidationError, 'No active Receiver profile'):
            _ = directory.active_profile

        writes_before_reopen = len(database.store_calls)
        restored             = open_directory(database)
        self.assertEqual(len(restored), 0)
        self.assertEqual(len(database.store_calls), writes_before_reopen)

    def test_default_database_factory_receives_receiver_context(self) -> None:
        """Construct the production database when none is injected."""
        master_key = object.__new__(MasterKey)
        database   = MemoryDatabase(self.path / 'rx_profiles')
        with patch('src.database.db_profiles.TFCEncryptedDatabase', return_value=database) as factory:
            ProfileDirectory(master_key, settings())

        factory.assert_called_once_with(DBName.ONION_DB, master_key, ProgramID.RX)
        self.assertEqual(len(database.store_calls), 1)

    def test_snapshot_round_trip_excludes_private_and_buffer_keys(self) -> None:
        """Persist public replica data and restore stable display order."""
        directory, database = self.directory()
        source_a = source_profile(1, 'Work', 0, generation=2)
        source_b = source_profile(2, 'Personal', 1, generation=3)
        replicas = (ProfileReplica.from_profile(source_a), ProfileReplica.from_profile(source_b))
        directory.apply_snapshot(replicas, replicas[1].profile_pub_key)
        plaintext = cast(bytes, database.plaintext)

        self.assertNotIn(source_a.onion_private_key.raw_private_bytes, plaintext)
        self.assertNotIn(source_b.onion_private_key.raw_private_bytes, plaintext)
        self.assertNotIn(BufferKey(b'\xc1' * 32).raw_bytes, plaintext)
        self.assertNotIn(BufferKey(b'\xc2' * 32).raw_bytes, plaintext)
        restored = open_directory(database)
        self.assertEqual(tuple(restored), replicas)
        self.assertEqual(restored.profile_pub_keys(),
                         (replicas[0].profile_pub_key, replicas[1].profile_pub_key))
        self.assertEqual(restored.active_profile, replicas[1])

    def test_current_layout_is_repacked_when_capacity_changes(self) -> None:
        """Resize stored padding to the current capacity."""
        directory, database = self.directory()
        profile             = replica(1, 'Work', 0)
        directory.apply_snapshot((profile,), profile.profile_pub_key)
        writes_before_reopen = len(database.store_calls)
        restored = open_directory(database, max_profiles=6)

        self.assertEqual(tuple(restored), (profile,))
        self.assertEqual(len(database.store_calls), writes_before_reopen + 1)
        self.assertEqual(len(cast(bytes, database.plaintext)),
                         PROFILE_REPLICA_ACTIVE_ID_LENGTH + 6 * PROFILE_REPLICA_RECORD_LENGTH)

    def test_store_and_rekey_forward_complete_snapshot(self) -> None:
        """Forward replacement policy, serialized state, and migration."""
        directory, database = self.directory()
        profile             = replica(1, 'Work', 0)
        directory.apply_snapshot((profile,), profile.profile_pub_key)
        directory.store_profiles(BoolReplaceDB(False))
        replacement_key = object.__new__(MasterKey)
        directory.rekey_to_temp_db(replacement_key)
        directory.migrate_to_rekeyed_db()

        self.assertEqual(database.store_calls[-1][1], BoolReplaceDB(False))
        self.assertEqual(database.rekeyed, (replacement_key, database.plaintext))
        self.assertTrue(database.migrated)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Plaintext Validation                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rejects_invalid_plaintext_lengths_and_capacity(self) -> None:
        """Reject truncated, misaligned, and oversized layouts."""
        minimum_length = PROFILE_REPLICA_ACTIVE_ID_LENGTH + PROFILE_REPLICA_RECORD_LENGTH
        cases = ((bytes(minimum_length - 1), 'at least'),
                 (bytes(minimum_length + 1), 'multiple'),
                 (bytes(PROFILE_REPLICA_ACTIVE_ID_LENGTH
                        + (MAX_PROFILE_CAPACITY + 1) * PROFILE_REPLICA_RECORD_LENGTH),
                  'capacity is invalid'))
        for index, (plaintext, message) in enumerate(cases):
            with self.subTest(message=message):
                database = MemoryDatabase(self.path / f'layout_{index}', plaintext)
                with self.assertRaisesRegex(ValidationError, message):
                    open_directory(database)

    def test_rejects_active_identity_for_empty_database(self) -> None:
        """Reject an active identity when every profile slot is padding."""
        plaintext = PROFILE_A.public_bytes_raw + bytes(4 * PROFILE_REPLICA_RECORD_LENGTH)
        database  = MemoryDatabase(self.path / 'active_empty', plaintext)
        with self.assertRaisesRegex(ValidationError, 'Empty Receiver profile database had an active profile'):
            open_directory(database)

    def test_rejects_profiles_beyond_configured_capacity(self) -> None:
        """Reject valid stored profiles beyond current configured capacity."""
        first     = replica(1, 'First', 0)
        second    = replica(2, 'Second', 1)
        plaintext = first.profile_pub_key.public_bytes_raw + first.serialize() + second.serialize()
        database  = MemoryDatabase(self.path / 'over_capacity', plaintext)
        with self.assertRaisesRegex(ValidationError, 'exceeds configured capacity'):
            open_directory(database, max_profiles=1)

    def test_rejects_nonempty_records_after_padding(self) -> None:
        """Require all real records to precede padding."""
        profile   = replica(1, 'Work', 0)
        plaintext = (profile.profile_pub_key.public_bytes_raw
                     + bytes(PROFILE_REPLICA_RECORD_LENGTH)
                     + profile.serialize())
        database = MemoryDatabase(self.path / 'bad_padding', plaintext)
        with self.assertRaisesRegex(ValidationError, 'non-empty padding'):
            open_directory(database)

    def test_rejects_missing_or_unknown_active_profile(self) -> None:
        """Require a nonempty database to identify one stored profile."""
        profile = replica(1, 'Work', 0)
        cases = ((bytes(PROFILE_REPLICA_ACTIVE_ID_LENGTH) + profile.serialize(), 'no active profile'),
                 (PROFILE_B.public_bytes_raw + profile.serialize(), 'absent from snapshot'))
        for index, (plaintext, message) in enumerate(cases):
            with self.subTest(message=message):
                database = MemoryDatabase(self.path / f'active_{index}', plaintext)
                with self.assertRaisesRegex(ValidationError, message):
                    open_directory(database)


class TestProfileSnapshots(ProfileDirectoryTestCase):
    """Test snapshot validation and transactional replacement."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Snapshot Validation                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_snapshot_replacement_is_atomic_on_storage_failure(self) -> None:
        """Restore the previous state when persistence fails."""
        directory, database = self.directory()
        original            = replica(1, 'Original', 0)
        replacement         = replica(2, 'Replacement', 0)
        directory.apply_snapshot((original,), original.profile_pub_key)
        database.store_error = OSError('disk full')
        with self.assertRaisesRegex(OSError, 'disk full'):
            directory.apply_snapshot((replacement,), replacement.profile_pub_key)

        self.assertEqual(tuple(directory), (original,))
        self.assertEqual(directory.active_profile_pub_key, original.profile_pub_key)

    def test_snapshot_rejects_invalid_container_owner_and_count(self) -> None:
        """Validate the snapshot container, active owner, and capacity."""
        directory, _database = self.directory(max_profiles=1)
        first                = replica(1, 'First', 0)
        second               = replica(2, 'Second', 1)

        cases: tuple[tuple[object, object, str], ...] = (
            ([first], first.profile_pub_key, 'must be a tuple'),
            ((first,), object(), 'invalid OnionPublicKeyProfile'),
            ((), first.profile_pub_key, 'count is invalid'),
            ((first, second), first.profile_pub_key, 'count is invalid'),
            ((object(),), first.profile_pub_key, 'invalid record'))
        for profiles, active, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    directory.apply_snapshot(cast(tuple[ProfileReplica, ...], profiles),
                                             cast(OnionPublicKeyProfile, active))

    def test_snapshot_rejects_duplicate_names_ids_order_and_absent_active(self) -> None:
        """Enforce unique identities, names, contiguous order, and active membership."""
        directory, _database = self.directory()
        first                = replica(1, 'First', 0)
        second               = replica(2, 'Second', 1)
        cases = (((first, first), first.profile_pub_key, 'duplicate IDs'),
                 ((first, ProfileReplica(second.profile_pub_key, 'first', IntOrderNo(1), 0)),
                  first.profile_pub_key, 'duplicate names'),
                 ((ProfileReplica(first.profile_pub_key, first.name, IntOrderNo(1), 0), second),
                  first.profile_pub_key, 'ordering'),
                 ((first, second), PROFILE_A, 'absent from snapshot'))
        for profiles, active, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    directory.apply_snapshot(profiles, active)

    def test_snapshot_discards_observations_for_removed_profiles(self) -> None:
        """Retain Relay observations only for profiles in the replacement."""
        directory, _database = self.directory()
        first                = replica(1, 'First', 0)
        second               = replica(2, 'Second', 1)
        directory.apply_observed_status(first.profile_pub_key, True, 0)
        directory.apply_observed_status(second.profile_pub_key, False, 0)
        directory.apply_snapshot((first,), first.profile_pub_key)

        self.assertEqual(directory.observed_status_snapshot(),
                         {first.profile_pub_key: (True, 0)})

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Serialization Validation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_serialize_rejects_inconsistent_internal_state(self) -> None:
        """Defend persistence against impossible profile/active-ID combinations."""
        profile = replica(1, 'Work', 0)
        cases: tuple[tuple[Mapping[str, object], str], ...] = (
            ({'_ProfileDirectory__profiles': {
                profile.profile_pub_key: profile,
                PROFILE_A: ProfileReplica(PROFILE_A, 'Extra', IntOrderNo(1), 0)}},
             'count exceeds'),
            ({'_ProfileDirectory__active_profile_id': PROFILE_A},
             'Empty Receiver profile directory had an active profile'),
            ({'_ProfileDirectory__profiles': {profile.profile_pub_key: profile},
              '_ProfileDirectory__active_profile_id': PROFILE_A},
             'active profile is absent'))
        for index, (changes, message) in enumerate(cases):
            with self.subTest(message=message):
                database  = MemoryDatabase(self.path / f'invalid_profile_state_{index}')
                candidate = open_directory(database, max_profiles=1)
                for attribute, value in changes.items():
                    setattr(candidate, attribute, value)
                with self.assertRaisesRegex(ValidationError, message):
                    candidate.serialize()


class TestProfileDirectoryChanges(ProfileDirectoryTestCase):
    """Test incremental profile creation, mutation, and deletion."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Profile Management                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_normal_order_preserves_pins_identity_and_active_selection_after_reload(self) -> None:
        """Persist consecutive normal positions without changing the independent pinned order."""
        directory, database = self.directory()
        first               = replica(1, 'First', 0, generation=2)
        second              = replica(2, 'Second', 1, generation=3)
        third               = replica(3, 'Third', 2, generation=4)
        directory.apply_snapshot((first, second, third), second.profile_pub_key)
        directory.reassign_order_numbers([second.profile_pub_key, first.profile_pub_key], pinned=True)
        writes_before = len(database.store_calls)

        directory.reassign_order_numbers([third.profile_pub_key, second.profile_pub_key, first.profile_pub_key])
        self.assertEqual(directory.profile_pub_keys(), (third.profile_pub_key, second.profile_pub_key, first.profile_pub_key))
        self.assertEqual([(profile.name, profile.order_no, profile.order_no_pinned, profile.generation)
                          for profile in directory], [('Third', 0, 0, 4), ('Second', 1, 1, 3), ('First', 2, 2, 2)])
        self.assertEqual(directory.active_profile_pub_key, second.profile_pub_key)
        self.assertEqual(len(database.store_calls), writes_before + 1)
        restored = open_directory(database)
        self.assertEqual(tuple(restored), tuple(directory))
        self.assertEqual(restored.active_profile_pub_key, second.profile_pub_key)
        self.assertEqual(first.order_no, 0)

    def test_pinned_orders_reorder_and_clear_omitted_profiles_without_changing_normal_order(self) -> None:
        """Persist pinned subsets with one-based positions and accept an empty pinned section."""
        directory, database = self.directory()
        first               = replica(1, 'First', 0)
        second              = replica(2, 'Second', 1)
        third               = replica(3, 'Third', 2)
        directory.apply_snapshot((first, second, third), second.profile_pub_key)
        normal_order = directory.profile_pub_keys()
        for ids, expected in (([third.profile_pub_key, first.profile_pub_key, second.profile_pub_key], (2, 3, 1)),
                              ([first.profile_pub_key, third.profile_pub_key],                        (1, 0, 2)),
                              ([third.profile_pub_key],                                               (0, 0, 1)),
                              ([],                                                                    (0, 0, 0))):
            with self.subTest(ids=ids):
                writes_before = len(database.store_calls)
                directory.reassign_order_numbers(ids, pinned=True)
                self.assertEqual(directory.profile_pub_keys(), normal_order)
                self.assertEqual(tuple(profile.order_no for profile in directory), (0, 1, 2))
                self.assertEqual(tuple(profile.order_no_pinned for profile in directory), expected)
                self.assertEqual(directory.active_profile_pub_key, second.profile_pub_key)
                self.assertEqual(len(database.store_calls), writes_before + 1)
                self.assertEqual(tuple(open_directory(database)), tuple(directory))

    def test_invalid_orders_do_not_change_replicas_selection_or_storage(self) -> None:
        """Reject duplicate, unknown, and incomplete orders before replacing any replicas."""
        directory, database = self.directory()
        first               = replica(1, 'First', 0)
        second              = replica(2, 'Second', 1)
        directory.apply_snapshot((first, second), second.profile_pub_key)
        directory.reassign_order_numbers([second.profile_pub_key], pinned=True)
        before = tuple(directory)
        stores = list(database.store_calls)
        for pinned in (False, True):
            orders = [[first.profile_pub_key, first.profile_pub_key], [PROFILE_A]]
            if not pinned:
                orders.extend([[], [first.profile_pub_key]])
            for ids in orders:
                with self.subTest(ids=ids, pinned=pinned), self.assertRaises(ValidationError):
                    directory.reassign_order_numbers(ids, pinned=pinned)
                self.assertEqual(tuple(directory), before)
                self.assertEqual(directory.active_profile_pub_key, second.profile_pub_key)
                self.assertEqual(database.store_calls, stores)

    def test_order_changes_roll_back_when_persistence_fails(self) -> None:
        """Keep the previous replicas and active profile if either order cannot be stored."""
        directory, database = self.directory()
        first               = replica(1, 'First', 0)
        second              = replica(2, 'Second', 1)
        directory.apply_snapshot((first, second), second.profile_pub_key)
        directory.reassign_order_numbers([first.profile_pub_key], pinned=True)
        before = tuple(directory)
        stores = list(database.store_calls)
        database.store_error = OSError('disk full')
        for pinned in (False, True):
            with self.subTest(pinned=pinned), self.assertRaisesRegex(OSError, 'disk full'):
                directory.reassign_order_numbers([second.profile_pub_key, first.profile_pub_key], pinned=pinned)
            self.assertEqual(tuple(directory), before)
            self.assertIs(directory.get_profile(first.profile_pub_key), before[0])
            self.assertIs(directory.get_profile(second.profile_pub_key), before[1])
            self.assertEqual(directory.active_profile_pub_key, second.profile_pub_key)
            self.assertEqual(database.store_calls, stores)

    def test_add_select_rename_and_query_profiles(self) -> None:
        """Save profile changes and expose the selected profile."""
        directory, _database = self.directory()
        first                = replica(1, 'First', 0)
        second               = replica(2, 'Second', 1)
        directory.add_profile(first)
        directory.add_profile(second)
        directory.rename_profile(second.profile_pub_key, 'Renamed', generation=4)
        directory.select_profile(second.profile_pub_key)

        self.assertEqual(directory.get_profile(first.profile_pub_key), first)
        self.assertEqual(directory.active_profile.name, 'Renamed')
        self.assertEqual(directory.active_profile.generation, 4)

    def test_add_rejects_invalid_and_duplicate_records(self) -> None:
        """Accept only a new ProfileReplica identity."""
        directory, _database = self.directory()
        profile              = replica(1, 'Work', 0)
        directory.add_profile(profile)
        cases = ((cast(ProfileReplica, object()), 'invalid record'),
                 (profile, 'already exists'))
        for candidate, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    directory.add_profile(candidate)

    def test_rename_rejects_invalid_or_stale_generations(self) -> None:
        """Require a nonnegative generation newer than stored state."""
        directory, _database = self.directory()
        profile              = replica(1, 'Work', 0, generation=3)
        directory.add_profile(profile)
        for generation in (-1, True, unchecked('4')):
            with unittest.TestCase.subTest(self, generation=generation):
                with self.assertRaisesRegex(ValidationError, 'non-negative integer'):
                    directory.rename_profile(profile.profile_pub_key, 'Renamed', generation)
        with self.assertRaisesRegex(ValidationError, 'stale'):
            directory.rename_profile(profile.profile_pub_key, 'Renamed', generation=3)

    def test_remove_inactive_profile_retains_selection_and_reorders(self) -> None:
        """Keep the active profile and close display-order gaps after deletion."""
        directory, _database = self.directory()
        first                = replica(1, 'First', 0)
        second               = replica(2, 'Second', 1)
        third                = replica(3, 'Third', 2)
        directory.apply_snapshot((first, second, third), second.profile_pub_key)
        directory.remove_profile(first.profile_pub_key)

        self.assertEqual(directory.active_profile_pub_key, second.profile_pub_key)
        self.assertEqual(tuple(profile.order_no for profile in directory), (0, 1))
        self.assertEqual(directory.profile_pub_keys(),
                         (second.profile_pub_key, third.profile_pub_key))

    def test_remove_active_profile_selects_first_remaining_profile(self) -> None:
        """Select the first remaining profile when deleting the active one."""
        directory, _database = self.directory()
        first                = replica(1, 'First', 0)
        second               = replica(2, 'Second', 1)
        directory.apply_snapshot((first, second), first.profile_pub_key)
        directory.remove_profile(first.profile_pub_key)

        self.assertEqual(directory.active_profile_pub_key, second.profile_pub_key)
        with self.assertRaisesRegex(ValidationError, 'last profile'):
            directory.remove_profile(second.profile_pub_key)

    def test_unknown_profile_queries_raise_key_error(self) -> None:
        """Surface lookup failures from select, get, status, rename, and remove."""
        directory, _database = self.directory()
        operations = (lambda: directory.get_profile(PROFILE_A),
                      lambda: directory.select_profile(PROFILE_A),
                      lambda: directory.observed_status(PROFILE_A),
                      lambda: directory.rename_profile(PROFILE_A, 'Missing', 1),
                      lambda: directory.remove_profile(PROFILE_A))
        for operation in operations:
            with self.subTest(operation=operation):
                with self.assertRaises(KeyError):
                    operation()


class TestProfileObservations(ProfileDirectoryTestCase):
    """Test ephemeral Relay online-status handling."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Relay Observation State                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rejects_invalid_status_inputs(self) -> None:
        """Ignore malformed status notifications at the Relay boundary."""
        directory, _database = self.directory()
        invalid_profile      = cast(OnionPublicKeyProfile, object())
        cases = ((invalid_profile, True, 0),
                 (PROFILE_A, unchecked(1), 0),
                 (PROFILE_A, True, unchecked('0')),
                 (PROFILE_A, True, True),
                 (PROFILE_A, True, -1))
        for profile_pub_key, online, generation in cases:
            with self.subTest(value=(profile_pub_key, online, generation)):
                self.assertFalse(directory.apply_observed_status(profile_pub_key, online, generation))
        self.assertEqual(directory.observed_status_snapshot(), {})

    def test_unknown_status_is_buffered_with_capacity_and_generation_limits(self) -> None:
        """Buffer bounded future-profile status and reject an older replacement."""
        directory, _database = self.directory(max_profiles=1)
        profile              = replica(1, 'Work', 0, generation=2)
        other                = replica(2, 'Other', 0)
        self.assertFalse(directory.apply_observed_status(profile.profile_pub_key, True, 2))
        self.assertFalse(directory.apply_observed_status(profile.profile_pub_key, False, 1))
        self.assertFalse(directory.apply_observed_status(other.profile_pub_key, True, 0))

        self.assertEqual(directory.observed_status_snapshot(),
                         {profile.profile_pub_key: (True, 2)})
        directory.apply_snapshot((profile,), profile.profile_pub_key)
        self.assertTrue(directory.observed_status(profile.profile_pub_key))

    def test_known_status_rejects_stale_profile_generation_and_updates(self) -> None:
        """Accept current/new status generations and reject stale reports."""
        directory, database = self.directory()
        profile             = replica(1, 'Work', 0, generation=5)
        directory.apply_snapshot((profile,), profile.profile_pub_key)

        self.assertFalse(directory.apply_observed_status(profile.profile_pub_key, True, 4))
        self.assertIsNone(directory.observed_status(profile.profile_pub_key))
        self.assertTrue(directory.apply_observed_status(profile.profile_pub_key, True, 5))
        self.assertTrue(directory.observed_status(profile.profile_pub_key))
        self.assertFalse(directory.apply_observed_status(profile.profile_pub_key, False, 4))
        restored = open_directory(database)
        self.assertIsNone(restored.observed_status(profile.profile_pub_key))

    def test_status_snapshot_is_a_copy_and_restores_after_reopen(self) -> None:
        """Copy ephemeral state and explicitly restore it after database reopen."""
        directory, database = self.directory()
        profile             = replica(1, 'Work', 0, generation=2)
        directory.apply_snapshot((profile,), profile.profile_pub_key)
        directory.apply_observed_status(profile.profile_pub_key, True, 3)
        snapshot = directory.observed_status_snapshot()
        snapshot[PROFILE_A] = (False, 0)
        self.assertNotIn(PROFILE_A, directory.observed_status_snapshot())

        reopened = open_directory(database)
        reopened.restore_observed_statuses(directory.observed_status_snapshot())
        self.assertTrue(reopened.observed_status(profile.profile_pub_key))

    def test_restore_rejects_malformed_observation_snapshots(self) -> None:
        """Validate restored observation mappings before mutating current state."""
        directory, _database = self.directory(max_profiles=1)
        invalid_profile      = cast(OnionPublicKeyProfile, object())
        cases: tuple[tuple[Any, str], ...] = (
            (unchecked([]),                                       'must be a mapping'),
            ({PROFILE_A:       (True, 0), PROFILE_B: (False, 0)}, 'count exceeds capacity'),
            ({invalid_profile: (True, 0)},                        'invalid OnionPublicKeyProfile'),
            ({PROFILE_A:        unchecked([True, 0])},            'invalid state'),
            ({PROFILE_A:        (True,)},                         'invalid state'),
            ({PROFILE_A:        (unchecked(1), 0)},               'invalid values'),
            ({PROFILE_A:        (True, unchecked('0'))},          'invalid values'),
            ({PROFILE_A:        (True, True)},                    'invalid values'),
            ({PROFILE_A:        (True, -1)},                      'invalid values'))
        for statuses, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    directory.restore_observed_statuses(statuses)
