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

import re
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast, Optional as O
from unittest.mock import patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CryptoVarLength, DataDir, DBName, FieldLength, KeyLength, MLKEMKeyMaterialType, ProgramID, PublicKeyEncoding
from src.common.types_custom import BoolReplaceDB
from src.common.utils.encoding import b58encode, bytes_to_int, int_to_bytes
from src.database.database import TFCBufferKeyDatabase, TFCEncryptedDatabase
from src.database.db_masterkey import MasterKey
from src.database.db_pending_keys import PENDING_KEY_RECORD_COUNT_LENGTH, PendingKeys
from src.database.db_profiles import ProfileDirectory


class MemoryEncryptedDatabase(TFCEncryptedDatabase):
    """Provide deterministic encrypted-database behavior without cryptography."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an in-memory database and optional filesystem marker."""
        self._path_to_db   : str                               = str(path)
        self.plaintext     : O[bytes]                          = plaintext
        self.store_calls   : list[tuple[bytes, BoolReplaceDB]] = []
        self.rekey_calls   : list[tuple[MasterKey, bytes]]     = []
        self.migrate_calls : int                               = 0
        super().__init__('pending', object.__new__(MasterKey), ProgramID.TX)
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
        """Create the filesystem marker inspected by PendingKeys."""
        path = Path(self.path_to_db)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Retain one plaintext write and its replacement policy."""
        self.plaintext = data_to_write
        self.store_calls.append((data_to_write, replace))
        self._touch_path()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously stored plaintext."""
        _ = max_bytes
        if self.plaintext is None:
            raise RuntimeError('Memory database has no plaintext.')
        return self.plaintext

    def rekey_to_temp_db(self,
                         new_master_key : MasterKey,
                         data_to_write  : bytes,
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Record a request to create a rekeyed temporary database."""
        self.rekey_calls.append((new_master_key, data_to_write))

    def migrate_to_rekeyed_db(self) -> None:
        """Record activation of the rekeyed temporary database."""
        self.migrate_calls += 1


class MemoryBufferDatabase(TFCBufferKeyDatabase):
    """Provide deterministic BufferKey-database behavior without cryptography."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an in-memory Relay database and optional filesystem marker."""
        self._path_to_db : str                               = str(path)
        self.plaintext   : O[bytes]                          = plaintext
        self.store_calls : list[tuple[bytes, BoolReplaceDB]] = []
        super().__init__('pending', BufferKey(b'\x70' * 32), ProgramID.RP)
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
        """Create the filesystem marker inspected by PendingKeys."""
        path = Path(self.path_to_db)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Retain one plaintext write and its replacement policy."""
        self.plaintext = data_to_write
        self.store_calls.append((data_to_write, replace))
        self._touch_path()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously stored plaintext."""
        _ = max_bytes
        if self.plaintext is None:
            raise RuntimeError('Memory database has no plaintext.')
        return self.plaintext


class Profiles:
    """Provide the profile-directory operations exercised by PendingKeys."""

    def __init__(self,
                 profile_pub_keys       : tuple[OnionPublicKeyProfile, ...],
                 active_profile_pub_key : O[OnionPublicKeyProfile] = None,
                 ) -> None:
        """Retain identities and an optional active selection."""
        self.ids    : tuple[OnionPublicKeyProfile, ...] = profile_pub_keys
        self.active : O[OnionPublicKeyProfile]          = active_profile_pub_key

    @property
    def active_profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the selected profile identity, if one exists."""
        return self.active

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return known profile identities in stable order."""
        return self.ids


PROFILE_A      = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x81' * 32))
PROFILE_B      = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x82' * 32))
REMOTE         = OnionServicePrivateKey(b'\x83' * 32).onion_addr
REMOTE_HYBRID  = OnionServicePrivateKey(b'\x84' * 32).onion_addr
REMOTE_PARTIAL = OnionServicePrivateKey(b'\x85' * 32).onion_addr
REMOTE_LOCAL   = OnionServicePrivateKey(b'\x86' * 32).onion_addr

BASE32              = bytes(PublicKeyEncoding.BASE32)
BASE58              = bytes(PublicKeyEncoding.BASE58)
ML_KEM_KEY_MATERIAL = (bytes(MLKEMKeyMaterialType.PUBLIC_KEY)
                       + b'\x01' * CryptoVarLength.ML_KEM_PUBLIC_KEY)
X448_PRIVATE_KEY    = b'\x02' * KeyLength.X448_PRIVATE_KEY
ML_KEM_PRIVATE_KEY  = b'\x03' * CryptoVarLength.ML_KEM_PRIVATE_KEY
ML_KEM_SECRET       = b'\x04' * KeyLength.SYMMETRIC_KEY
X448_PUBLIC_KEY     = b58encode(b'\x05' * CryptoVarLength.X448_PUBLIC_KEY, public_key=True)


def pending_keys(profiles: Profiles,
                 database: TFCEncryptedDatabase,
                 ) -> PendingKeys:
    """Create a Transmitter PendingKeys collection with a deterministic key."""
    return PendingKeys(object.__new__(MasterKey),
                       ProgramID.TX,
                       cast(ProfileDirectory, cast(object, profiles)),
                       database)


def hybrid_record(profile_pub_key: OnionPublicKeyProfile = PROFILE_A) -> PendingKey:
    """Create deterministic received hybrid public-key material."""
    return PendingKey.from_hybrid_public_key(REMOTE,
                                             X448_PUBLIC_KEY,
                                             ML_KEM_KEY_MATERIAL,
                                             profile_pub_key,
                                             False)


class TestPendingKeysInitialization(unittest.TestCase):
    """Test database selection and profile-owner validation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Construction and Storage                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_new_database_stores_authenticated_empty_plaintext(self) -> None:
        """Represent an empty collection with a zero-valued record count."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            pending_keys(Profiles((PROFILE_A,), PROFILE_A), database)

        self.assertEqual(len(database.store_calls), 1)
        plaintext, replace = database.store_calls[0]
        self.assertEqual(len(plaintext), PENDING_KEY_RECORD_COUNT_LENGTH)
        self.assertEqual(bytes_to_int(plaintext), 0)
        self.assertEqual(replace, BoolReplaceDB(True))

    def test_transmitter_database_factory_receives_requested_context(self) -> None:
        """Create the default encrypted database when none is injected."""
        profiles   = Profiles((PROFILE_A,), PROFILE_A)
        master_key = object.__new__(MasterKey)
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            with patch('src.database.db_pending_keys.TFCEncryptedDatabase', return_value=database) as factory:
                PendingKeys(master_key,
                            ProgramID.TX,
                            cast(ProfileDirectory, cast(object, profiles)))

        factory.assert_called_once_with(DBName.PENDING_KEYS, master_key, ProgramID.TX)
        self.assertEqual(bytes_to_int(cast(bytes, database.plaintext)), 0)

    def test_relay_databases_are_namespaced_per_profile(self) -> None:
        """Keep distinct profile BufferKeys from sharing one Relay file."""
        with TemporaryDirectory() as directory, \
                patch('src.database.database.get_working_dir', return_value=directory):
            key_a = BufferKey(b'\x71' * 32)
            key_b = BufferKey(b'\x72' * 32)

            pending_a = PendingKeys(key_a, ProgramID.RP, profile_pub_key=PROFILE_A)
            pending_b = PendingKeys(key_b, ProgramID.RP, profile_pub_key=PROFILE_B)

            pending_a.add_partial_public_key(REMOTE, '111', BASE58)
            pending_b.add_partial_public_key(REMOTE, '222', BASE58)

            restored_a = PendingKeys(key_a, ProgramID.RP, profile_pub_key=PROFILE_A)
            restored_b = PendingKeys(key_b, ProgramID.RP, profile_pub_key=PROFILE_B)
            files      = list((Path(directory) / DataDir.USER_DATA).glob(f'{ProgramID.RP}_pending_keys_*'))

        self.assertEqual(cast(PendingKey, restored_a.get(REMOTE)).public_key_input, '111')
        self.assertEqual(cast(PendingKey, restored_b.get(REMOTE)).public_key_input, '222')
        self.assertEqual(len(files), 2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Profile Owner Scope                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_constructor_rejects_missing_or_invalid_context(self) -> None:
        """Require a valid owner for Relay and a directory for Transmitter."""
        invalid_profile = cast(OnionPublicKeyProfile, object())
        cases = (('invalid OnionPublicKeyProfile',
                  lambda: PendingKeys(BufferKey(b'\x71' * 32), ProgramID.RP,
                                      profile_pub_key=invalid_profile)),
                 ('requires a profile owner',
                  lambda: PendingKeys(BufferKey(b'\x71' * 32), ProgramID.RP)),
                 ('requires a profile directory',
                  lambda: PendingKeys(object.__new__(MasterKey), ProgramID.TX)))
        for message, operation in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    operation()

    def test_operations_resolve_active_and_explicit_profile_owners(self) -> None:
        """Use the active owner by default and honor an explicit trusted owner."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            pending  = pending_keys(Profiles((PROFILE_A, PROFILE_B), PROFILE_A), database)
            pending.add_partial_public_key(REMOTE, '111', BASE58)
            pending.add_partial_public_key(REMOTE, '222', BASE58, PROFILE_B)

        self.assertEqual(cast(PendingKey, pending.get(REMOTE, PROFILE_A)).public_key_input, '111')
        self.assertEqual(cast(PendingKey, pending.get(REMOTE, PROFILE_B)).public_key_input, '222')
        self.assertEqual(len(pending.get_list_of_pending_keys()), 2)

    def test_relay_operations_use_database_profile_owner(self) -> None:
        """Resolve an omitted operation owner from the Relay database scope."""
        with TemporaryDirectory() as directory:
            database = MemoryBufferDatabase(Path(directory) / 'pending')
            pending  = PendingKeys(BufferKey(b'\x71' * 32), ProgramID.RP,
                                   database=database, profile_pub_key=PROFILE_A)
            pending.add_partial_public_key(REMOTE, '111', BASE58)

        self.assertIsNone(pending._active_profile_id())
        self.assertEqual(cast(PendingKey, pending.get(REMOTE)).profile_pub_key, PROFILE_A)

    def test_operations_reject_invalid_or_out_of_scope_owner(self) -> None:
        """Reject owners that cannot be resolved or violate configured scope."""
        invalid_profile = cast(OnionPublicKeyProfile, object())
        with TemporaryDirectory() as directory:
            root      = Path(directory)
            ownerless = pending_keys(Profiles(()), MemoryEncryptedDatabase(root / 'ownerless'))
            profiled  = pending_keys(Profiles((PROFILE_A,), PROFILE_A),
                                     MemoryEncryptedDatabase(root / 'profiled'))
            relay     = PendingKeys(BufferKey(b'\x71' * 32), ProgramID.RP,
                                    database=MemoryBufferDatabase(root / 'relay'),
                                    profile_pub_key=PROFILE_A)
            cases = (('owner is required',                         lambda: ownerless.get(REMOTE)),
                     ('invalid OnionPublicKeyProfile',             lambda: profiled.get(REMOTE, invalid_profile)),
                     ('not present in the profile directory',      lambda: profiled.get(REMOTE, PROFILE_B)),
                     ('does not match the Relay database profile', lambda: relay.get(REMOTE, PROFILE_B)))
            for message, operation in cases:
                with self.subTest(message=message):
                    with self.assertRaisesRegex(ValidationError, message):
                        operation()


class TestPendingKeyRecords(unittest.TestCase):
    """Test profile-scoped record changes and persistence."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Records and Transitions                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_all_record_payloads_survive_round_trip(self) -> None:
        """Preserve public, partial, and private pending state exactly."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            profiles = Profiles((PROFILE_A,), PROFILE_A)
            pending  = pending_keys(profiles, database)
            pending.add_hybrid_public_key(REMOTE_HYBRID, X448_PUBLIC_KEY,
                                          ML_KEM_KEY_MATERIAL, is_new_key_exchange=False)
            pending.add_partial_public_key(REMOTE_PARTIAL, 'abc', BASE32)
            pending.add_local_hybrid_key_state(REMOTE_LOCAL, 'def', BASE32,
                                               X448_PRIVATE_KEY, ML_KEM_PRIVATE_KEY,
                                               ML_KEM_KEY_MATERIAL, False,
                                               ML_KEM_SECRET, False)
            restored = pending_keys(profiles, database)

        hybrid  = cast(PendingKey, restored.get(REMOTE_HYBRID))
        partial = cast(PendingKey, restored.get(REMOTE_PARTIAL))
        local   = cast(PendingKey, restored.get(REMOTE_LOCAL))

        self.assertEqual(hybrid, PendingKey.from_hybrid_public_key(
            REMOTE_HYBRID, X448_PUBLIC_KEY, ML_KEM_KEY_MATERIAL, PROFILE_A, False))
        self.assertEqual(partial, PendingKey.from_partial_public_key(
            REMOTE_PARTIAL, 'abc', BASE32, PROFILE_A))
        self.assertEqual(local, PendingKey.from_local_hybrid_state(
            address= REMOTE_LOCAL,
            public_key_text                = 'def',
            encoding                       = BASE32,
            x448_private_key               = X448_PRIVATE_KEY,
            ml_kem_private_key             = ML_KEM_PRIVATE_KEY,
            local_ml_kem_key_material      = ML_KEM_KEY_MATERIAL,
            use_user_pubkey_and_contact_ct = False,
            profile_pub_key                = PROFILE_A,
            ml_kem_shared_secret           = ML_KEM_SECRET,
            is_new_key_exchange            = False))
        self.assertEqual(restored.get_list_of_pending_keys(), [hybrid, partial, local])

    def test_partial_input_updates_local_exchange_without_losing_private_state(self) -> None:
        """Retain resumable private state while extending manual key input."""
        with TemporaryDirectory() as directory:
            pending = pending_keys(Profiles((PROFILE_A,), PROFILE_A),
                                   MemoryEncryptedDatabase(Path(directory) / 'pending'))
            pending.add_local_hybrid_key_state(REMOTE, 'abc', BASE32, X448_PRIVATE_KEY, ML_KEM_PRIVATE_KEY,
                                               ML_KEM_KEY_MATERIAL, True, ML_KEM_SECRET, False)
            pending.add_partial_public_key(REMOTE, 'abcdef', BASE58)

        updated = cast(PendingKey, pending.get(REMOTE))
        self.assertIs(   updated.record_state,              PendingKeyState.LOCAL_EXCHANGE)
        self.assertEqual(updated.public_key_input,          'abcdef')
        self.assertEqual(updated.encoding,                  BASE58)
        self.assertEqual(updated.x448_private_key,          X448_PRIVATE_KEY)
        self.assertEqual(updated.ml_kem_private_key,        ML_KEM_PRIVATE_KEY)
        self.assertEqual(updated.local_ml_kem_key_material, ML_KEM_KEY_MATERIAL)
        self.assertEqual(updated.ml_kem_shared_secret,      ML_KEM_SECRET)
        self.assertTrue( updated.use_user_pubkey_and_contact_ct)
        self.assertFalse(updated.is_new_key_exchange)

    def test_partial_input_replaces_received_public_material(self) -> None:
        """Start a manual-input record when no resumable local state exists."""
        with TemporaryDirectory() as directory:
            pending = pending_keys(Profiles((PROFILE_A,), PROFILE_A),
                                   MemoryEncryptedDatabase(Path(directory) / 'pending'))
            pending.add_hybrid_public_key(REMOTE, X448_PUBLIC_KEY, ML_KEM_KEY_MATERIAL)
            pending.add_partial_public_key(REMOTE, 'abc', BASE32)

        replacement = cast(PendingKey, pending.get(REMOTE))
        self.assertIs(replacement.record_state, PendingKeyState.PUBLIC_KEY_INPUT)
        self.assertEqual(replacement.public_key_input, 'abc')
        self.assertEqual(replacement.ml_kem_key_material, b'')

    def test_remove_persists_only_when_record_exists(self) -> None:
        """Write one deletion and leave storage untouched for a missing record."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            pending  = pending_keys(Profiles((PROFILE_A,), PROFILE_A), database)
            pending.add_partial_public_key(REMOTE, 'abc', BASE32)
            writes_before_removal = len(database.store_calls)
            pending.remove(REMOTE)
            pending.remove(REMOTE)

        self.assertEqual(pending.get_list_of_pending_keys(), [])
        self.assertEqual(len(database.store_calls), writes_before_removal + 1)
        self.assertEqual(bytes_to_int(cast(bytes, database.plaintext)), 0)

    def test_deferred_input_and_private_state_persist_only_after_explicit_store(self) -> None:
        """Keep draft edits in memory until the caller flushes the pending keys."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            profiles = Profiles((PROFILE_A,), PROFILE_A)
            pending  = pending_keys(profiles, database)
            pending.add_partial_public_key(REMOTE_PARTIAL, 'abc', BASE32, persist=False)
            pending.add_local_hybrid_key_state(REMOTE_LOCAL, 'def', BASE32,
                                               X448_PRIVATE_KEY, ML_KEM_PRIVATE_KEY,
                                               ML_KEM_KEY_MATERIAL, True, persist=False)

            self.assertEqual(len(database.store_calls), 1)
            self.assertEqual(pending_keys(profiles, database).get_list_of_pending_keys(), [])
            self.assertEqual(cast(PendingKey, pending.get(REMOTE_PARTIAL)).public_key_input, 'abc')
            local = cast(PendingKey, pending.get(REMOTE_LOCAL))
            self.assertEqual(local.x448_private_key, X448_PRIVATE_KEY)
            self.assertEqual(local.ml_kem_private_key, ML_KEM_PRIVATE_KEY)

            pending.store_keys()
            restored = pending_keys(profiles, database)
            self.assertEqual(len(database.store_calls), 2)
            self.assertEqual(restored.get_list_of_pending_keys(), pending.get_list_of_pending_keys())

    def test_store_forwards_requested_replacement_policy(self) -> None:
        """Pass an explicit database replacement policy through unchanged."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            pending  = pending_keys(Profiles((PROFILE_A,), PROFILE_A), database)
            pending.store_keys(BoolReplaceDB(False))

        self.assertEqual(database.store_calls[-1][1], BoolReplaceDB(False))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                Rekeying                                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_encrypted_database_rekey_operations_receive_current_state(self) -> None:
        """Delegate serialized state and migration to an encrypted database."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending')
            pending  = pending_keys(Profiles((PROFILE_A,), PROFILE_A), database)
            pending.add_partial_public_key(REMOTE, 'abc', BASE32)
            new_master_key = object.__new__(MasterKey)
            pending.rekey_to_temp_db(new_master_key)
            pending.migrate_to_rekeyed_db()

        self.assertEqual(database.rekey_calls, [(new_master_key, database.plaintext)])
        self.assertEqual(database.migrate_calls, 1)

    def test_buffer_database_ignores_master_key_rekey_operations(self) -> None:
        """Keep Relay BufferKey databases outside the master-key migration path."""
        with TemporaryDirectory() as directory:
            database = MemoryBufferDatabase(Path(directory) / 'pending')
            pending  = PendingKeys(BufferKey(b'\x71' * 32), ProgramID.RP,
                                   database=database, profile_pub_key=PROFILE_A)
            writes_before_rekey = len(database.store_calls)
            pending.rekey_to_temp_db(object.__new__(MasterKey))
            pending.migrate_to_rekeyed_db()

        self.assertEqual(len(database.store_calls), writes_before_rekey)


class TestPendingKeysLoading(unittest.TestCase):
    """Test validation of untrusted pending-key database plaintext."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Plaintext Validation                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def assert_critical_plaintext(self, plaintext: bytes, message: str) -> None:
        """Verify that malformed database plaintext raises the expected error."""
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending', plaintext)
            with patch('src.common.exceptions.graceful_exit'):
                with self.assertRaisesRegex(CriticalError, re.escape(message)):
                    pending_keys(Profiles((PROFILE_A,), PROFILE_A), database)

    def test_rejects_truncated_header(self) -> None:
        """Require the complete fixed-width record-count header."""
        self.assert_critical_plaintext(int_to_bytes(0)[:-1],
                                       'Invalid pending-key database length.')

    def test_rejects_impossible_record_count(self) -> None:
        """Reject a count that cannot fit the available record bytes."""
        self.assert_critical_plaintext(int_to_bytes(1),
                                       'Invalid pending-key database record count.')

    def test_rejects_malformed_serialized_record(self) -> None:
        """Translate record-level validation failure into a database error."""
        serialized  = bytearray(hybrid_record().serialize())
        state_index = 2 * FieldLength.ONION_ADDRESS
        serialized[state_index] = 255
        self.assert_critical_plaintext(int_to_bytes(1) + serialized,
                                       'Invalid pending-key database record.')

    def test_rejects_trailing_data(self) -> None:
        """Reject bytes beyond the declared set of records."""
        plaintext = int_to_bytes(1) + hybrid_record().serialize() + b'\x00'
        self.assert_critical_plaintext(plaintext,
                                       'Pending-key database contained trailing data.')

    def test_rejects_duplicate_profile_contact_identity(self) -> None:
        """Reject two records for the same profile and contact."""
        serialized = hybrid_record().serialize()
        plaintext  = int_to_bytes(2) + serialized + serialized
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending', plaintext)
            with self.assertRaisesRegex(ValidationError, 'duplicate identity'):
                pending_keys(Profiles((PROFILE_A,), PROFILE_A), database)

    def test_transmitter_rejects_record_for_unknown_profile(self) -> None:
        """Reject a record whose owner is absent from the trusted directory."""
        plaintext = int_to_bytes(1) + hybrid_record().serialize()
        with TemporaryDirectory() as directory:
            database = MemoryEncryptedDatabase(Path(directory) / 'pending', plaintext)
            with self.assertRaisesRegex(ValidationError, 'unknown profile'):
                pending_keys(Profiles((PROFILE_B,), PROFILE_B), database)

    def test_relay_rejects_record_for_another_database_profile(self) -> None:
        """Reject a record outside the Relay database's fixed owner scope."""
        plaintext = int_to_bytes(1) + hybrid_record(PROFILE_B).serialize()
        with TemporaryDirectory() as directory:
            database = MemoryBufferDatabase(Path(directory) / 'pending', plaintext)
            with self.assertRaisesRegex(ValidationError, 'another Relay profile'):
                PendingKeys(BufferKey(b'\x71' * 32), ProgramID.RP,
                            database=database, profile_pub_key=PROFILE_A)

    def test_capacity_rejects_new_records_but_allows_replacement(self) -> None:
        """Enforce the configured contact capacity before adding another identity."""
        with TemporaryDirectory() as directory:
            pending = pending_keys(Profiles((PROFILE_A,), PROFILE_A),
                                   MemoryEncryptedDatabase(Path(directory) / 'pending'))
            with patch.object(pending, '_record_limit', return_value=1):
                pending.add_partial_public_key(REMOTE, 'abc', BASE32)
                pending.add_partial_public_key(REMOTE, 'def', BASE32)
                with self.assertRaisesRegex(ValidationError, 'contact capacity'):
                    pending.add_partial_public_key(REMOTE_PARTIAL, 'abc', BASE32)
            self.assertEqual(len(pending.get_list_of_pending_keys()), 1)
            self.assertEqual(cast(PendingKey, pending.get(REMOTE)).public_key_input, 'def')
