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

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import MagicMock, patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.entities.profile import Profile, PROFILE_RECORD_LENGTH
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DBName, KeyLength, ProgramID
from src.common.types_custom import BoolReplaceDB
from src.database.database import TFCEncryptedDatabase
from src.database.db_masterkey import MasterKey
from src.database.db_onion import OnionService, ProfileList
from tests.factories import nick_to_profile_pub_key


def unchecked(value: object) -> Any:
    """Return a deliberate test double without static narrowing."""
    return value


class TestProfileListValidation(unittest.TestCase):
    """Check how the profile list rejects invalid stored records and internal state."""

    def test_active_profile_requires_a_selected_identity(self) -> None:
        """Reject access before a loaded profile list selects its initial profile."""
        profiles = ProfileList.__new__(ProfileList)
        setattr(profiles, '_ProfileList__active_profile_id', None)

        with self.assertRaisesRegex(ValidationError, '^No active profile is available\\.$'):
            _ = profiles.active_profile

    def test_insert_rejects_duplicate_identity_and_onion_address(self) -> None:
        """Prevent malformed stored records from reusing a profile identity or address."""
        private_key = OnionServicePrivateKey(b'\x01' * 32)
        profile = cast(Profile, cast(object, SimpleNamespace(profile_pub_key=private_key.onion_pub_key,
                                                             onion_address=private_key.onion_addr,
                                                             name='Alice')))
        profiles = ProfileList.__new__(ProfileList)
        setattr(profiles, '_ProfileList__profiles', {private_key.onion_pub_key: profile})
        setattr(profiles, '_ProfileList__confirmation_codes', {})

        with self.assertRaisesRegex(ValidationError, '^Duplicate OnionPublicKeyProfile'):
            profiles._insert(profile)

        other_key    = OnionServicePrivateKey(b'\x02' * 32)
        same_address = cast(Profile, cast(object, SimpleNamespace(profile_pub_key=other_key.onion_pub_key,
                                                                  onion_address=private_key.onion_addr,
                                                                  name='Bob')))
        with self.assertRaisesRegex(ValidationError, '^Duplicate Onion Service key'):
            profiles._insert(same_address)

    def test_serialization_rejects_an_invalid_profile_count(self) -> None:
        """Reject an internal collection that exceeds its configured capacity."""
        profiles = ProfileList.__new__(ProfileList)
        setattr(profiles, '_ProfileList__max_profiles', 1)
        setattr(profiles, '_ProfileList__profiles', {})

        with self.assertRaisesRegex(ValidationError, '^Profile count exceeds'):
            profiles.serialize()

    def test_loading_rejects_empty_and_invalidly_ordered_collections(self) -> None:
        """Reject encrypted records that omit profiles or violate their display ordering."""
        profiles = ProfileList.__new__(ProfileList)
        setattr(profiles, '_ProfileList__max_profiles', 2)
        setattr(profiles, '_ProfileList__profiles', {})
        setattr(profiles, '_ProfileList__confirmation_codes', {})

        with self.assertRaisesRegex(ValidationError, '^Profile database did not contain a profile'):
            profiles._load_profiles(bytes(PROFILE_RECORD_LENGTH))

    def test_loading_rejects_excess_profiles_and_nonconsecutive_orders(self) -> None:
        """Validate source capacity and order metadata after parsing every record."""
        keys = (OnionServicePrivateKey(b'\x04' * 32), OnionServicePrivateKey(b'\x05' * 32))

        def profile(key: OnionServicePrivateKey, order: int) -> SimpleNamespace:
            """Build the minimum profile record used by profile-list validation."""
            return SimpleNamespace(profile_pub_key=key.onion_pub_key, onion_address=key.onion_addr,
                                   name=key.short_addr, order_no=order)

        records = b'x' * (2 * PROFILE_RECORD_LENGTH)
        for max_profiles, orders, message in ((1, (0, 1), '^Profile database exceeds'),
                                              (2, (0, 2), '^Profile database ordering')):
            with self.subTest(max_profiles=max_profiles, orders=orders):
                profiles = ProfileList.__new__(ProfileList)
                setattr(profiles, '_ProfileList__max_profiles', max_profiles)
                setattr(profiles, '_ProfileList__profiles', {})
                setattr(profiles, '_ProfileList__confirmation_codes', {})

                with patch('src.database.db_onion.Profile.deserialize',
                           side_effect=[profile(keys[0], orders[0]), profile(keys[1], orders[1])]):
                    with self.assertRaisesRegex(ValidationError, message):
                        profiles._load_profiles(records)


class TestOnionServiceFacade(unittest.TestCase):
    """Test delegation through the active-profile Onion Service facade."""

    def setUp(self) -> None:
        """Create a facade with an isolated profile-list double."""
        self.profile = SimpleNamespace(onion_private_key=OnionServicePrivateKey(b'\x03' * 32),
                                       buffer_key=object(), onion_address='address')
        self.profile_list = MagicMock()
        self.profile_list.active_profile = self.profile
        self.profile_list.active_profile_pub_key = self.profile.onion_private_key.onion_pub_key
        self.service = OnionService.__new__(OnionService)
        setattr(self.service, '_OnionService__profiles', self.profile_list)
        self.buffer_database = SimpleNamespace(buffer_key=object())
        setattr(self.service, '_OnionService__buffer_key_db', self.buffer_database)

    def test_facade_exposes_active_profile_state(self) -> None:
        """Expose all active identity values through the single-profile interface."""
        self.profile_list.confirmation_code.return_value = 'confirmation'

        self.assertIs(self.service.onion_private_key, self.profile.onion_private_key)
        self.assertIs(self.service.buffer_key, self.buffer_database.buffer_key)
        self.assertIs(self.service.buffer_key_db, self.buffer_database)
        self.assertIs(self.service.profiles, self.profile_list)
        self.assertEqual(self.service.onion_pub_key_user, self.profile.onion_private_key.onion_pub_key)
        self.assertEqual(self.service.onion_addr_user, 'address')
        self.assertEqual(self.service.short_addr_user, self.profile.onion_private_key.short_addr)
        self.assertEqual(self.service.confirmation_code, 'confirmation')

    def test_delivery_and_rekey_operations_delegate_to_profile_list(self) -> None:
        """Route active delivery state and storage operations to the profile owner."""
        replacement_key = object()
        self.profile_list.is_delivered.return_value = True

        self.assertTrue(self.service.is_delivered)
        self.service.mark_delivered()
        self.service.rekey_to_temp_db(replacement_key)  # type: ignore[arg-type]
        self.service.migrate_to_rekeyed_db()

        self.profile_list.mark_delivered.assert_called_once_with(self.profile_list.active_profile_pub_key)
        self.profile_list.rekey_to_temp_db.assert_called_once_with(replacement_key, migration_id=None)
        self.profile_list.migrate_to_rekeyed_db.assert_called_once_with()

class ProfileListMemoryDatabase:
    """Atomic-database test double that retains plaintext across instances."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        self.path_to_db = str(path)
        self.plaintext  = plaintext
        self.rekeyed: O[tuple[object, bytes]] = None
        self.migrated = False
        self.replace  = BoolReplaceDB(True)
        if plaintext is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Retain one plaintext snapshot and mark the test path as present."""
        self.plaintext = data_to_write
        self.replace   = replace
        path = Path(self.path_to_db)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def load_database(self) -> bytes:
        """Return the retained plaintext snapshot."""
        if self.plaintext is None:
            raise RuntimeError('Profile database was not initialized.')
        return self.plaintext

    # Match the database API; this in-memory double does not name migration files.
    # noinspection PyUnusedParameter
    def rekey_to_temp_db(self,
                         new_master_key : object,
                         data_to_write  : bytes,
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Retain the replacement key and rekeyed plaintext snapshot."""
        self.rekeyed = (new_master_key, data_to_write)

    def migrate_to_rekeyed_db(self) -> None:
        """Record activation of the rekeyed test database."""
        self.migrated = True


class TestProfileListChanges(unittest.TestCase):
    """Test stored profiles and their individual Relay states."""

    def setUp(self) -> None:
        """Create a unique filesystem path for each in-memory profile database."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    @staticmethod
    def _settings(max_profiles: int = 4) -> Any:
        """Create settings required by the profile collection."""
        return unchecked(SimpleNamespace(program_id=ProgramID.TX, max_number_of_profiles=max_profiles))

    def _profile_list(self,
                      *,
                      max_profiles : int      = 4,
                      plaintext    : O[bytes] = None,
                      name         : str      = 'profiles',
                      ) -> tuple[ProfileList, ProfileListMemoryDatabase]:
        """Create a profile list backed by a deterministic in-memory database."""
        database = ProfileListMemoryDatabase(Path(self.directory.name) / name, plaintext)
        profiles = ProfileList(unchecked(object()),
                               self._settings(max_profiles),
                               database=unchecked(database))
        return profiles, database

    def test_creation_round_trip_and_capacity_preserve_profile_data(self) -> None:
        """Persist fixed-capacity records without changing profile identities or order."""
        profiles, database = self._profile_list()
        initial_size       = len(database.load_database())
        work               = profiles.create_profile('Work', created_at=1, desired_online=True)
        profiles.create_profile('Personal', created_at=2)
        profiles.rename(work.profile_pub_key, 'Office')

        restored = ProfileList(unchecked(object()), self._settings(), database=unchecked(database))
        self.assertEqual([profile.name for profile in restored], ['Default', 'Office', 'Personal'])
        self.assertTrue(restored.get_profile(work.profile_pub_key).desired_online)
        self.assertEqual(restored.get_profile(work.profile_pub_key).generation, 1)
        self.assertEqual(restored.profile_pub_keys(), profiles.profile_pub_keys())
        self.assertEqual(len(database.load_database()), initial_size)

        resized = ProfileList(unchecked(object()), self._settings(5), database=unchecked(database))
        self.assertEqual(resized.profile_pub_keys(), profiles.profile_pub_keys())
        self.assertEqual(len(database.load_database()), 5 * PROFILE_RECORD_LENGTH)

    def test_real_encrypted_profile_database_preserves_keys_and_rejects_tampering(self) -> None:
        """Restore the persisted Onion identity and reject a changed authentication tag."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        settings = self._settings(2)

        with patch('src.database.database.get_working_dir', return_value=self.directory.name):
            service = OnionService(master_key, settings)
            original_key = service.onion_private_key.raw_private_bytes
            service.mark_delivered()
            database = TFCEncryptedDatabase(DBName.ONION_DB, master_key, ProgramID.TX)
            path = Path(database.path_to_db)

            self.assertEqual(path.stat().st_size, 2 * PROFILE_RECORD_LENGTH
                                                 + KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG)
            restored = OnionService(master_key, settings)
            self.assertEqual(restored.onion_private_key.raw_private_bytes, original_key)
            self.assertEqual(restored.onion_addr_user, service.onion_addr_user)
            self.assertFalse(restored.is_delivered)

            damaged = bytearray(path.read_bytes())
            damaged[-1] ^= 1
            path.write_bytes(damaged)
            with self.assertRaises(SystemExit):
                OnionService(master_key, settings)

    def test_normal_order_is_persisted_without_changing_pins_or_active_selection(self) -> None:
        """Save a complete profile order while preserving independent pinned positions."""
        profiles, database = self._profile_list()
        default            = profiles.active_profile_pub_key
        work               = profiles.create_profile('Work').profile_pub_key
        personal           = profiles.create_profile('Personal').profile_pub_key
        profiles.set_active(work)
        profiles.reassign_order_numbers([work, default], pinned=True)

        with patch.object(profiles, 'store_profiles', wraps=profiles.store_profiles) as store:
            profiles.reassign_order_numbers([personal, work, default])
            store.assert_called_once_with()
        self.assertEqual(profiles.profile_pub_keys(), (personal, work, default))
        self.assertEqual([profile.order_no for profile in profiles], [0, 1, 2])
        self.assertEqual([profile.order_no_pinned for profile in profiles], [0, 1, 2])
        self.assertEqual(profiles.active_profile_pub_key, work)
        restored, _ = self._profile_list(plaintext=database.load_database(), name='normal-order')
        self.assertEqual(restored.profile_pub_keys(), profiles.profile_pub_keys())
        self.assertEqual([profile.order_no_pinned for profile in restored], [0, 1, 2])

    def test_pinned_orders_reorder_unpin_omitted_profiles_and_preserve_normal_positions(self) -> None:
        """Persist complete, partial, and empty pinned sections independently of normal order."""
        profiles, database = self._profile_list()
        default            = profiles.active_profile_pub_key
        work               = profiles.create_profile('Work').profile_pub_key
        personal           = profiles.create_profile('Personal').profile_pub_key
        profiles.set_active(work)

        for ids, expected in (([work, personal, default], (3, 1, 2)),
                              ([personal, work],          (0, 2, 1)),
                              ([work],                    (0, 1, 0)),
                              ([],                        (0, 0, 0))):
            with self.subTest(ids=ids), patch.object(profiles, 'store_profiles', wraps=profiles.store_profiles) as store:
                profiles.reassign_order_numbers(ids, pinned=True)
                store.assert_called_once_with()
                self.assertEqual(profiles.profile_pub_keys(), (default, work, personal))
                self.assertEqual([profile.order_no for profile in profiles], [0, 1, 2])
                self.assertEqual(tuple(profile.order_no_pinned for profile in profiles), expected)
                self.assertEqual(profiles.active_profile_pub_key, work)
                restored, _ = self._profile_list(plaintext=database.load_database(), name='pinned-order')
                self.assertEqual(restored.profile_pub_keys(), profiles.profile_pub_keys())
                self.assertEqual(tuple(profile.order_no_pinned for profile in restored), expected)

    def test_invalid_orders_preserve_profile_records_and_do_not_write_to_storage(self) -> None:
        """Reject duplicate, unknown, and incomplete orders before changing stored or runtime positions."""
        profiles, database = self._profile_list()
        default            = profiles.active_profile_pub_key
        work               = profiles.create_profile('Work').profile_pub_key
        profiles.set_active(work)
        profiles.reassign_order_numbers([work], pinned=True)

        before = database.load_database()
        for pinned in (False, True):
            orders = [[default, default], [nick_to_profile_pub_key('Unknown')]]
            if not pinned:
                orders.extend([[], [default]])
            for ids in orders:
                with self.subTest(ids=ids, pinned=pinned), \
                        patch.object(profiles, 'store_profiles', wraps=profiles.store_profiles) as store:
                    with self.assertRaises(ValidationError):
                        profiles.reassign_order_numbers(ids, pinned=pinned)
                    store.assert_not_called()
                    self.assertEqual(profiles.serialize(), before)
                    self.assertEqual(database.load_database(), before)
                    self.assertEqual(profiles.active_profile_pub_key, work)

    def test_selection_deletion_and_name_capacity_validation(self) -> None:
        """Retain a valid active profile while enforcing local naming and capacity rules."""
        profiles, _ = self._profile_list(max_profiles=3)

        default = profiles.active_profile_pub_key

        work = profiles.create_profile('Work')
        personal = profiles.create_profile('Personal')

        profiles.set_active(work.profile_pub_key)
        deleted = profiles.delete(work.profile_pub_key)

        self.assertEqual(deleted.profile_pub_key, work.profile_pub_key)
        self.assertEqual(profiles.active_profile_pub_key, default)
        self.assertIs(profiles.get_profile(personal.profile_pub_key), personal)
        self.assertEqual([profile.order_no for profile in profiles], [0, 1])
        with self.assertRaisesRegex(ValidationError, 'unique'):
            profiles.create_profile(' personal ')
        self.assertEqual(profiles.delete(personal.profile_pub_key).profile_pub_key, personal.profile_pub_key)
        self.assertEqual(profiles.active_profile_pub_key, default)
        with self.assertRaisesRegex(ValidationError, 'last profile'):
            profiles.delete(default)

        capacity_profiles, _ = self._profile_list(max_profiles=2, name='capacity')
        capacity_profiles.create_profile('Second')
        with self.assertRaisesRegex(ValidationError, 'Maximum number'):
            capacity_profiles.create_profile('Third')

    def test_deletion_compacts_pinned_order_and_persists_surviving_profiles(self) -> None:
        """Remove a middle pin without changing the active surviving profile."""
        profiles, database = self._profile_list()
        default            = profiles.active_profile_pub_key
        work               = profiles.create_profile('Work').profile_pub_key
        personal           = profiles.create_profile('Personal').profile_pub_key
        profiles.reassign_order_numbers([personal, work, default], pinned=True)
        profiles.set_active(personal)

        deleted = profiles.delete(work)

        self.assertEqual(deleted.profile_pub_key, work)
        self.assertEqual(profiles.profile_pub_keys(), (default, personal))
        self.assertEqual([profile.order_no for profile in profiles], [0, 1])
        self.assertEqual([profile.order_no_pinned for profile in profiles], [2, 1])
        self.assertEqual(profiles.active_profile_pub_key, personal)

        restored, _ = self._profile_list(plaintext=database.load_database(), name='deleted-pin')
        self.assertEqual(restored.profile_pub_keys(), (default, personal))
        self.assertEqual([profile.order_no_pinned for profile in restored], [2, 1])

    def test_loading_rejects_corrupt_length_padding_and_duplicate_records(self) -> None:
        """Reject malformed encrypted-database plaintext at the deserialization boundary."""
        profiles, database = self._profile_list()
        profiles.create_profile('Work')
        valid = database.load_database()

        with self.assertRaisesRegex(ValidationError, 'multiple'):
            self._profile_list(plaintext=valid[:-1], name='bad-length')
        invalid_padding = bytearray(valid)
        invalid_padding[-1] = 1

        with self.assertRaisesRegex(ValidationError, 'padding'):
            self._profile_list(plaintext=bytes(invalid_padding), name='bad-padding')

        duplicate = bytearray(valid)
        duplicate[PROFILE_RECORD_LENGTH:2 * PROFILE_RECORD_LENGTH] = duplicate[:PROFILE_RECORD_LENGTH]
        with self.assertRaisesRegex(ValidationError, 'Duplicate'):
            self._profile_list(plaintext=bytes(duplicate), name='duplicate')

    def test_delivery_snapshot_and_rekeying_remain_profile_scoped(self) -> None:
        """Keep Relay delivery state per profile and rekey the whole padded snapshot."""
        profiles, database = self._profile_list()
        work = profiles.create_profile('Work')
        default = profiles.active_profile_pub_key
        original_code = profiles.confirmation_code(work.profile_pub_key)
        profiles.mark_delivered(work.profile_pub_key)

        self.assertTrue(profiles.is_delivered(work.profile_pub_key))
        self.assertFalse(profiles.is_delivered(default))
        self.assertNotEqual(profiles.confirmation_code(work.profile_pub_key), original_code)

        profiles.mark_snapshot_delivered()
        self.assertTrue(profiles.has_delivered_profiles)
        self.assertTrue(all(profiles.is_delivered(key) for key in profiles.profile_pub_keys()))

        replacement_key = object()
        profiles.rekey_to_temp_db(replacement_key)  # type: ignore[arg-type]
        profiles.migrate_to_rekeyed_db()
        self.assertEqual(database.rekeyed, (replacement_key, database.load_database()))
        self.assertTrue(database.migrated)

    def test_onion_service_tracks_the_selected_profile(self) -> None:
        """Expose and update only the selected profile through the public facade."""
        database = ProfileListMemoryDatabase(Path(self.directory.name) / 'facade')
        with patch('src.database.db_onion.TFCEncryptedDatabase', return_value=database), \
                patch('src.database.db_onion.RelayBufferKeyDB'):
            onion_service = OnionService(unchecked(object()), self._settings())
        buffer_key = onion_service.buffer_key
        default    = onion_service.profiles.active_profile_pub_key
        work       = onion_service.profiles.create_profile('Work')
        onion_service.profiles.set_active(work.profile_pub_key)

        self.assertIs(onion_service.onion_private_key, work.onion_private_key)
        self.assertIs(onion_service.buffer_key, buffer_key)
        self.assertEqual(onion_service.onion_addr_user, work.onion_address)
        self.assertEqual(onion_service.onion_pub_key_user, work.onion_private_key.onion_pub_key)
        self.assertFalse(onion_service.is_delivered)

        onion_service.mark_delivered()
        self.assertTrue(onion_service.is_delivered)
        self.assertFalse(onion_service.profiles.is_delivered(default))
