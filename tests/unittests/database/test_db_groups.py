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
from typing import cast, Optional as O
from unittest.mock import MagicMock, patch

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.contact import Contact
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import FileReceptionMode, CompoundFieldLength, DBName, FieldLength, KexStatus, ProgramID
from src.common.types_custom import (
    BoolLogMessages,
    BoolReplaceDB,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntMaxNumberOfGroupMembers,
    IntMaxNumberOfGroups,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.common.utils.encoding import int_to_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_masterkey import MasterKey
from src.database.db_onion import ProfileList
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class MemoryDatabase(TFCEncryptedDatabase):
    """Keep GroupList plaintext in memory while providing database boundaries."""

    def __init__(self, path: Path) -> None:
        """Create an absent database at ``path``."""
        self.rekey_data   : O[bytes]            = None
        self.plaintext    : O[bytes]            = None
        self.rekeyed_with : O[object]           = None
        self.store_calls  : list[BoolReplaceDB] = []

        self._path_to_db = str(path)
        self.migrated    = False
        super().__init__(DBName.GROUPS, object.__new__(MasterKey), ProgramID.TX)

    @property
    def database_dir(self) -> str:
        """Return the test-specific database directory."""
        return str(Path(self._path_to_db).parent)

    @property
    def path_to_db(self) -> str:
        """Return the test-specific database path."""
        return self._path_to_db

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Save plaintext and mark the database as present."""
        self.plaintext = data_to_write
        self.store_calls.append(replace)
        Path(self.path_to_db).touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously stored plaintext."""
        _ = max_bytes
        if self.plaintext is None:
            raise RuntimeError('No database snapshot')
        return self.plaintext

    # Match the database API; this in-memory double does not name migration files.
    def rekey_to_temp_db(self,
                         new_master_key : MasterKey,
                         data_to_write  : bytes,
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Record the data supplied for rekeying."""
        self.rekeyed_with = new_master_key
        self.rekey_data   = data_to_write

    def migrate_to_rekeyed_db(self) -> None:
        """Record rekey migration."""
        self.migrated = True


class Profiles:
    """Provide GroupList with a profile directory and active profile."""

    def __init__(self, profile_ids: tuple[OnionPublicKeyProfile, ...], active: O[OnionPublicKeyProfile]) -> None:
        """Store available local profiles and the selected one."""
        self.profile_ids            = profile_ids
        self.active_profile_pub_key = active

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return all available local profile identities."""
        return self.profile_ids


class TestGroupList(unittest.TestCase):
    """Test group lookup, profile separation, and encrypted-database boundaries."""

    def setUp(self) -> None:
        """Create two local profiles, profile-scoped contacts, and an empty group list."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.work_profile, self.cypherpunks_profile = (nick_to_profile_pub_key('Alice'),
                                                       nick_to_profile_pub_key('Bob'))
        self.profiles = Profiles((self.work_profile, self.cypherpunks_profile), self.work_profile)
        self.settings = cast(Settings, cast(object, SimpleNamespace(
            program_id                          = ProgramID.TX,
            max_number_of_contacts              = 2,
            max_number_of_groups                = 2,
            max_number_of_group_members         = 2,
            new_message_notify_preview           = True,
            respect_whisper_msg_by_default       = True,
            respect_self_destruct_msg_by_default = True,
            del_msg_on_request                  = True,
            store_settings                      = lambda: None)))

        self.contacts_database = MemoryDatabase(Path(self.directory.name) / 'contacts')
        master_key             = cast(MasterKey, cast(object, SimpleNamespace()))
        self.contacts          = ContactList(master_key, self.settings,
                                             cast(ProfileDirectory, cast(object, self.profiles)),
                                             self.contacts_database)
        self.alice             = self.add_contact(self.work_profile, 'Alice')
        self.bob               = self.add_contact(self.cypherpunks_profile, 'Bob')

        self.database = MemoryDatabase(Path(self.directory.name) / 'groups')
        self.groups   = self.new_group_list()

    def new_group_list(self,
                       profiles : O[Profiles]       = None,
                       database : O[MemoryDatabase] = None,
                       ) -> GroupList:
        """Create GroupList with a test double for its profile directory."""
        profile_directory = self.profiles if profiles is None else profiles
        target_database   = self.database if database is None else database
        master_key        = cast(MasterKey, cast(object, SimpleNamespace()))
        return GroupList(master_key,
                         self.settings,
                         self.contacts,
                         cast(ProfileList | ProfileDirectory, cast(object, profile_directory)),
                         target_database)

    def add_contact(self, profile: OnionPublicKeyProfile, nick: str) -> Contact:
        """Add and return one profile-scoped contact."""
        public_key = nick_to_contact_pub_key(nick)
        self.contacts.add_contact(public_key, Nick(nick), FingerprintUser(b'u' * 32), FingerprintContact(b'c' * 32),
                                  KexStatus.PUB_KEY_UNVERIFIED_TOFU, BoolLogMessages(True), FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                  BoolShowNotifications(True), profile)
        return self.contacts.get_contact_by_pub_key(public_key, profile)

    def add_group(self,
                  name     : str,
                  group_id : bytes,
                  members  : list[Contact],
                  profile  : O[OnionPublicKeyProfile] = None,
                  ) -> None:
        """Add a group with the selected profile's default settings."""
        self.groups.add_group(GroupName(name), GroupID(group_id), BoolLogMessages(True), BoolShowNotifications(True),
                              members, profile)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile-Scoped Operations                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    @patch('src.database.db_groups.TFCEncryptedDatabase')
    def test_constructor_builds_the_default_database_and_stores_initial_padding(self, database_type: MagicMock) -> None:
        """Create the named encrypted database and initialize every profile partition."""
        database = MemoryDatabase(Path(self.directory.name) / 'default-groups')
        database_type.return_value = database

        key = cast(MasterKey, cast(object, SimpleNamespace()))

        groups = GroupList(key,
                           self.settings,
                           self.contacts,
                           cast(ProfileList | ProfileDirectory, cast(object, self.profiles)))

        database_type.assert_called_once_with(DBName.GROUPS, key, ProgramID.TX)
        self.assertEqual(len(groups), 0)
        self.assertEqual(database.store_calls, [BoolReplaceDB(True)])

        plaintext     = cast(bytes, database.plaintext)
        header        = b''.join(int_to_bytes(value) for value in (2, 2, 0, 0))
        record_length = (FieldLength.ONION_ADDRESS
                         + CompoundFieldLength.GROUP_STATIC
                         + 2 * FieldLength.ONION_ADDRESS)

        records = [plaintext[offset:offset + record_length]
                   for offset in range(FieldLength.GROUP_DB_HEADER, len(plaintext), record_length)]
        owners  = [record[:FieldLength.ONION_ADDRESS] for record in records]

        self.assertEqual(plaintext[:FieldLength.GROUP_DB_HEADER], header)
        self.assertEqual(len(plaintext), FieldLength.GROUP_DB_HEADER + 4 * record_length)
        self.assertEqual(owners, [self.work_profile.serialize()] * 2
                                 + [self.cypherpunks_profile.serialize()] * 2)

    def test_adds_and_looks_up_equal_group_names_and_ids_per_profile(self) -> None:
        """Keep identically named groups isolated by their local profile."""
        group_id = b'\x01\x02\x03\x04'
        self.add_group('Discussion', group_id, [self.alice])
        self.add_group('Discussion', group_id, [self.bob], self.cypherpunks_profile)

        work_group = self.groups.get_group(GroupName('Discussion'))
        cypherpunks_group = self.groups.get_group_by_id(GroupID(group_id), self.cypherpunks_profile)

        self.assertEqual(len(self.groups), 2)
        self.assertEqual(list(self.groups), [work_group, cypherpunks_group])
        self.assertEqual(work_group.profile_pub_key, self.work_profile)
        self.assertEqual(cypherpunks_group.profile_pub_key, self.cypherpunks_profile)
        self.assertEqual(self.groups.get_group_by_window_uid(self.groups.get_list_of_win_uids()[0]), work_group)
        self.assertEqual(self.groups.get_groups_for_profile(self.work_profile), [work_group])
        self.assertEqual(self.groups.get_list_of_group_names(self.cypherpunks_profile), [GroupName('Discussion')])
        self.assertEqual(self.groups.get_list_of_group_ids(), [GroupID(group_id)])
        self.assertTrue(self.groups.has_group(GroupName('Discussion'), self.work_profile))
        self.assertTrue(self.groups.has_group_id(GroupID(group_id), self.cypherpunks_profile))

    def test_replaces_a_group_only_within_its_profile_namespace(self) -> None:
        """Replace matching group names without disturbing another profile's group."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.add_group('Discussion', b'\x05\x06\x07\x08', [self.bob], self.cypherpunks_profile)
        self.add_group('Discussion', b'\x09\x0a\x0b\x0c', [self.alice])

        self.assertEqual(len(self.groups), 2)
        self.assertEqual(self.groups.get_group(GroupName('Discussion')).group_id, GroupID(b'\x09\x0a\x0b\x0c'))
        self.assertEqual(self.groups.get_group(GroupName('Discussion'), self.cypherpunks_profile).group_id,
                         GroupID(b'\x05\x06\x07\x08'))

    def test_unscoped_lookup_requires_unique_group_id_and_name(self) -> None:
        """Reject unscoped lookups when local profiles contain equal selectors."""
        group_id = GroupID(b'\x01\x02\x03\x04')
        self.add_group('Discussion', group_id.raw_bytes, [self.alice])
        self.add_group('Discussion', group_id.raw_bytes, [self.bob], self.cypherpunks_profile)
        self.profiles.active_profile_pub_key = None

        with self.assertRaisesRegex(ValidationError, 'name lookup requires'):
            self.groups.get_group(GroupName('Discussion'))
        with self.assertRaisesRegex(ValidationError, 'ID lookup requires'):
            self.groups.get_group_by_id(group_id)
        with self.assertRaisesRegex(ValidationError, 'required'):
            self.groups.size_for_profile()
        self.assertFalse(self.groups.has_group(GroupName('Discussion')))
        self.assertFalse(self.groups.has_group_id(group_id))

    def test_unscoped_group_id_lookup_returns_a_unique_match_or_raises_key_error(self) -> None:
        """Allow an unscoped ID lookup only when it identifies one group."""
        group_id = GroupID(b'\x01\x02\x03\x04')
        self.add_group('Discussion', group_id.raw_bytes, [self.alice])
        self.profiles.active_profile_pub_key = None

        self.assertEqual(self.groups.get_group_by_id(group_id).group_name, GroupName('Discussion'))
        with self.assertRaises(KeyError):
            self.groups.get_group_by_id(GroupID(b'\x05\x06\x07\x08'))

    def test_rejects_missing_invalid_unknown_and_cross_profile_owners(self) -> None:
        """Require a known local owner and members belonging to that owner."""
        self.profiles.active_profile_pub_key = None
        with self.assertRaisesRegex(ValidationError, 'required'):
            self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])

        with self.assertRaisesRegex(ValidationError, 'invalid'):
            self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice], cast(OnionPublicKeyProfile, object()))

        with self.assertRaisesRegex(ValidationError, 'not present'):
            self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice], nick_to_profile_pub_key('4Alice'))

        with self.assertRaisesRegex(ValidationError, 'selected profile'):
            self.add_group('Discussion', b'\x01\x02\x03\x04', [self.bob], self.work_profile)

        self.assertEqual(len(self.groups), 0)

    def test_removes_groups_by_id_without_storing_for_an_unknown_id(self) -> None:
        """Persist only a successful group removal."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        stores_before = len(self.database.store_calls)

        self.groups.remove_group_by_id(GroupID(b'\x05\x06\x07\x08'))
        with patch('src.database.db_groups.GroupList._key_for_group', return_value=MagicMock()):
            self.groups.remove_group_by_id(GroupID(b'\x01\x02\x03\x04'))
        self.assertTrue(self.groups.has_group_id(GroupID(b'\x01\x02\x03\x04')))
        self.assertEqual(len(self.database.store_calls), stores_before)

        self.groups.remove_group_by_id(GroupID(b'\x01\x02\x03\x04'))

        self.assertEqual(len(self.groups), 0)
        self.assertEqual(len(self.database.store_calls), stores_before + 1)
        self.assertFalse(self.groups.has_group(GroupName('Discussion')))
        self.assertFalse(self.groups.has_group_id(GroupID(b'\x01\x02\x03\x04')))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Serialization and Loading                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_round_trip_preserves_profile_partitions_and_group_settings(self) -> None:
        """Restore equal profile partitions with their respective group settings."""
        group_id = b'\x01\x02\x03\x04'
        self.add_group('Discussion', group_id, [self.alice])
        self.groups.add_group(GroupName('Discussion'), GroupID(group_id), BoolLogMessages(False),
                              BoolShowNotifications(False), [self.bob], self.cypherpunks_profile)

        restored = self.new_group_list()
        work_group = restored.get_group_by_id(GroupID(group_id), self.work_profile)
        cypherpunks_group = restored.get_group_by_id(GroupID(group_id), self.cypherpunks_profile)

        self.assertTrue(work_group.log_messages)
        self.assertTrue(work_group.notifications)
        self.assertFalse(cypherpunks_group.log_messages)
        self.assertFalse(cypherpunks_group.notifications)
        self.assertEqual(work_group.members, [self.alice])
        self.assertEqual(cypherpunks_group.members, [self.bob])
        self.assertEqual(restored.size_of_largest_group(), 1)
        self.assertEqual(restored.size_of_largest_profile(), 1)

    def test_preview_round_trip_preserves_preferences_for_identical_group_ids(self) -> None:
        """Keep preview choices independent across profile partitions and repeated reloads."""
        group_id = GroupID(b'GRP1')
        self.add_group('Discussion', group_id.raw_bytes, [self.alice])
        self.add_group('Discussion', group_id.raw_bytes, [self.bob], self.cypherpunks_profile)
        work_group        = self.groups.get_group_by_id(group_id, self.work_profile)
        cypherpunks_group = self.groups.get_group_by_id(group_id, self.cypherpunks_profile)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                work_group.show_message_preview       = BoolShowMessagePreview(enabled)
                cypherpunks_group.show_message_preview = BoolShowMessagePreview(not enabled)
                self.groups.store_groups()
                stores_before = len(self.database.store_calls)
                restored      = self.new_group_list()
                self.assertEqual(restored.get_group_by_id(group_id, self.work_profile).show_message_preview, enabled)
                self.assertEqual(restored.get_group_by_id(group_id, self.cypherpunks_profile).show_message_preview, not enabled)
                self.assertEqual(restored.serialize(), self.groups.serialize())
                self.assertEqual(len(self.database.store_calls), stores_before)

    def test_load_rejects_groups_without_preview_without_rewriting_storage(self) -> None:
        """Reject incomplete group records without changing their stored data."""
        group_id = GroupID(b'GRP1')
        self.add_group('Discussion', group_id.raw_bytes, [self.alice])
        self.groups.add_group(GroupName('Private'), group_id, BoolLogMessages(False), BoolShowNotifications(False),
                              [self.bob], self.cypherpunks_profile)
        work_group = self.groups.get_group_by_id(group_id, self.work_profile)

        work_group.show_message_preview = BoolShowMessagePreview(True)
        work_group.order_no             = IntOrderNo(2)
        work_group.order_no_pinned       = IntOrderNoPinned(1)

        current = self.groups.serialize()

        record_length = (FieldLength.ONION_ADDRESS + CompoundFieldLength.GROUP_STATIC
                         + self.settings.max_number_of_group_members * FieldLength.ONION_ADDRESS)
        preview_offset = (FieldLength.ONION_ADDRESS + FieldLength.PADDED_UTF32_STR
                          + FieldLength.GROUP_ID + 2 * FieldLength.ENCODED_BOOLEAN)
        group_data = current[FieldLength.GROUP_DB_HEADER:]
        records    = [group_data[offset:offset + record_length] for offset in range(0, len(group_data), record_length)]
        incomplete = current[:FieldLength.GROUP_DB_HEADER] + b''.join(
            record[:preview_offset] + record[preview_offset + FieldLength.ENCODED_BOOLEAN:] for record in records)
        database = MemoryDatabase(Path(self.directory.name) / 'no-preview')
        database.store_database(incomplete)
        database.store_calls.clear()

        with self.assertRaises(ValidationError):
            self.new_group_list(database=database)
        self.assertEqual(database.load_database(), incomplete)
        self.assertEqual(database.store_calls, [])

    def test_store_groups_forwards_deferred_replacement(self) -> None:
        """Pass the current serialization and replacement choice to the database wrapper."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])

        self.groups.store_groups(BoolReplaceDB(False))

        self.assertEqual(self.database.plaintext, self.groups.serialize())
        self.assertFalse(self.database.store_calls[-1])

    def test_loading_prunes_removed_contacts_and_rewrites_the_database(self) -> None:
        """Remove stored group members that no longer exist in the contact list."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.contacts.remove_contact(self.alice.onion_pub_key, self.work_profile)
        stores_before = len(self.database.store_calls)

        restored = self.new_group_list()

        self.assertEqual(len(restored.get_group(GroupName('Discussion'))), 0)
        self.assertEqual(len(self.database.store_calls), stores_before + 1)

    def test_loading_rejects_unknown_profile_partitions(self) -> None:
        """Reject storage whose records belong to a profile no longer available."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        unavailable_profiles = Profiles((self.cypherpunks_profile, nick_to_profile_pub_key('4Alice')),
                                        self.cypherpunks_profile)

        with self.assertRaisesRegex(ValidationError, 'unknown profile'):
            self.new_group_list(unavailable_profiles)

    def test_loading_grows_group_limit_from_database_metadata(self) -> None:
        """Increase the local group limit when stored content exceeds it."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.add_group('News',       b'\x05\x06\x07\x08', [self.alice])
        self.settings.max_number_of_groups = IntMaxNumberOfGroups(1)
        settings_updates: list[None] = []
        self.settings.store_settings = lambda: settings_updates.append(None)

        self.new_group_list()

        self.assertGreaterEqual(self.settings.max_number_of_groups, 2)
        self.assertEqual(settings_updates, [None])

    def test_rejects_malformed_database_content(self) -> None:
        """Reject a present database that does not contain a complete header."""
        malformed = MemoryDatabase(Path(self.directory.name) / 'malformed-groups')
        malformed.plaintext = b'bad'
        Path(malformed.path_to_db).touch()

        with self.assertRaises(ValidationError):
            self.new_group_list(database=malformed)

    def test_rejects_invalid_group_database_metadata(self) -> None:
        """Reject non-positive padding and metadata that exceeds its capacity."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.assertIsNotNone(self.database.plaintext)
        group_data = cast(bytes, self.database.plaintext)[FieldLength.GROUP_DB_HEADER:]

        for values, message in (((0, 2, 0, 0), 'invalid padding'),
                                ((2, 2, 3, 0), 'impossible content')):
            database = MemoryDatabase(Path(self.directory.name) / f'{values[0]}-groups')
            database.plaintext = b''.join(int_to_bytes(value) for value in values) + group_data
            Path(database.path_to_db).touch()

            with self.subTest(values=values), self.assertRaisesRegex(ValidationError, message):
                self.new_group_list(database=database)

    def test_rejects_invalid_profile_and_member_addresses_in_storage(self) -> None:
        """Reject malformed Onion Addresses before constructing profiles or members."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.assertIsNotNone(self.database.plaintext)
        plaintext    = cast(bytes, self.database.plaintext)
        record_start = FieldLength.GROUP_DB_HEADER
        member_start = record_start + FieldLength.ONION_ADDRESS + CompoundFieldLength.GROUP_STATIC

        for start, message in ((record_start, 'invalid profile address'),
                               (member_start, 'invalid member address')):
            database = MemoryDatabase(Path(self.directory.name) / f'{start}-groups')
            database.plaintext = (plaintext[:start]
                                  + bytes([255]) * FieldLength.ONION_ADDRESS
                                  + plaintext[start + FieldLength.ONION_ADDRESS:])
            Path(database.path_to_db).touch()

            with self.subTest(start=start), self.assertRaisesRegex(ValidationError, message):
                self.new_group_list(database=database)

    def test_rejects_unknown_profiles_and_overfull_partitions_when_serializing(self) -> None:
        """Require every stored group to fit an available profile partition."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.profiles.profile_ids = (self.cypherpunks_profile,)

        with self.assertRaisesRegex(ValidationError, 'unknown profile'):
            self.groups.serialize()

        self.profiles.profile_ids = (self.work_profile, self.cypherpunks_profile)
        self.settings.max_number_of_groups = IntMaxNumberOfGroups(0)
        with self.assertRaisesRegex(ValidationError, 'exceeds configured capacity'):
            self.groups.serialize()

    def test_loading_grows_member_limit_from_database_metadata(self) -> None:
        """Increase the member limit when a stored group exceeds the local setting."""
        charlie = self.add_contact(self.work_profile, 'Charlie')
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice, charlie])
        settings_updates: list[None] = []
        self.settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(1)
        self.settings.store_settings = lambda: settings_updates.append(None)

        restored = self.new_group_list()

        self.assertGreaterEqual(self.settings.max_number_of_group_members, 2)
        self.assertEqual(settings_updates, [None])
        self.assertEqual(len(restored.get_group(GroupName('Discussion'))), 2)

    def test_member_limit_update_rounds_up_and_persists_settings(self) -> None:
        """Round up a larger member limit and persist the changed setting."""
        settings_updates: list[None] = []
        self.settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(1)
        self.settings.store_settings = lambda: settings_updates.append(None)
        update_size_setting = getattr(self.groups, '_GroupList__update_db_size_setting')

        update_size_setting(groups_in_largest_profile=0, members_in_largest_group=2)

        self.assertEqual(self.settings.max_number_of_group_members, 100)
        self.assertEqual(settings_updates, [None])

    def test_rejects_inconsistent_group_records_in_storage(self) -> None:
        """Reject duplicate identities, malformed partitions, and false metadata counts."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        self.assertIsNotNone(self.database.plaintext)
        plaintext     = cast(bytes, self.database.plaintext)
        header_length = FieldLength.GROUP_DB_HEADER
        record_length = (FieldLength.ONION_ADDRESS
                         + CompoundFieldLength.GROUP_STATIC
                         + self.settings.max_number_of_group_members * FieldLength.ONION_ADDRESS)

        records    = [plaintext[offset:offset + record_length]
                      for offset in range(header_length, len(plaintext), record_length)]
        work_owner = records[0][:FieldLength.ONION_ADDRESS]

        malformed_partition = records[:2] + [work_owner + record[FieldLength.ONION_ADDRESS:]
                                             for record in records[2:]]

        cases = (
            ((2, 2, 2, 1), [records[0], records[0], records[2], records[3]], 'duplicate identity'),
            ((2, 2, 1, 1), malformed_partition,                              'incorrectly padded'),
            ((2, 2, 0, 1), records,                                          'incorrect group count'),
            ((2, 2, 1, 0), records,                                          'incorrect member count'),
        )
        for values, altered_records, message in cases:
            database           = MemoryDatabase(Path(self.directory.name) / f'{message}-groups')
            database.plaintext = b''.join(int_to_bytes(value) for value in values) + b''.join(altered_records)
            Path(database.path_to_db).touch()

            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                self.new_group_list(database=database)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Database Maintenance                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_new_group_id_retries_an_active_profile_collision(self) -> None:
        """Skip a generated ID already used by the active profile."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])

        with patch('src.database.db_groups.os.urandom', side_effect=[b'\x01\x02\x03\x04', b'\x05\x06\x07\x08']):
            group_id = self.groups.new_group_id()

        self.assertEqual(group_id, GroupID(b'\x05\x06\x07\x08'))

    def test_new_group_id_rejects_malformed_operating_system_randomness(self) -> None:
        """Reject a group ID when the operating system returns the wrong byte length."""
        with patch('src.database.db_groups.os.urandom', return_value=b'bad') as urandom:
            with self.assertRaises(ValidationError):
                self.groups.new_group_id()

        urandom.assert_called_once_with(FieldLength.GROUP_ID)

    def test_rekeys_and_migrates_the_serialized_database(self) -> None:
        """Delegate maintenance operations with the current serialized plaintext."""
        self.add_group('Discussion', b'\x01\x02\x03\x04', [self.alice])
        new_master_key = object()

        self.groups.rekey_to_temp_db(cast(MasterKey, new_master_key))
        self.groups.migrate_to_rekeyed_db()

        self.assertIs(self.database.rekeyed_with, new_master_key)
        self.assertEqual(self.database.rekey_data, self.groups.serialize())
        self.assertTrue(self.database.migrated)

    def test_profile_staging_delegates_to_the_database(self) -> None:
        """Forward the shared migration and end staging at the database boundary."""
        database = MagicMock()
        database.path_to_db = str(Path(self.directory.name) / 'staged-groups')
        groups = GroupList(cast(MasterKey, object()), self.settings, self.contacts,
                           cast(ProfileDirectory, cast(object, self.profiles)), database)
        migration = DatabaseRekeying(self.directory.name, ProgramID.RX)
        groups.begin_profile_update(migration)
        groups.end_profile_update()
        database.begin_profile_update.assert_called_once_with(migration)
        database.end_profile_update.assert_called_once_with()
