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
from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.entities.nick import Nick
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import FileReceptionMode, CompoundFieldLength, CryptoVarLength, DBName, DummyID, FieldLength, KexStatus, ProgramID
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolLogMessages,
    BoolReplaceDB,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntSelfDestructMsgTimer,
    IntMaxNumberOfContacts,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.database.database import TFCEncryptedDatabase
from src.database.db_contacts import ContactList
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

PROFILE_A = nick_to_profile_pub_key('Alice')
PROFILE_B = nick_to_profile_pub_key('Bob')

REMOTE_A = nick_to_contact_pub_key('Charlie')
REMOTE_B = nick_to_contact_pub_key('David')
REMOTE_C = nick_to_contact_pub_key('Eric')

TX_FINGERPRINT     = FingerprintUser(   b't' * CryptoVarLength.FINGERPRINT)
RX_FINGERPRINT     = FingerprintContact(b'r' * CryptoVarLength.FINGERPRINT)
NEW_TX_FINGERPRINT = FingerprintUser(   b'T' * CryptoVarLength.FINGERPRINT)
NEW_RX_FINGERPRINT = FingerprintContact(b'R' * CryptoVarLength.FINGERPRINT)


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


class MemoryDatabase(TFCEncryptedDatabase):
    """Retain ContactList plaintext and database-maintenance calls in memory."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create a database path, optionally containing a plaintext snapshot."""
        self._path_to_db = str(path)
        self.plaintext   = plaintext

        self.store_calls : list[tuple[bytes, BoolReplaceDB]] = []
        self.rekey_calls : list[tuple[object, bytes]]        = []
        self.migration_count = 0
        super().__init__(DBName.CONTACTS, object.__new__(MasterKey), ProgramID.TX)
        if plaintext is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()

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
        """Record a plaintext snapshot and make the database path present."""
        self.plaintext = data_to_write
        self.store_calls.append((data_to_write, replace))
        path = Path(self.path_to_db)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the current plaintext snapshot."""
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
        """Record the key and plaintext selected for rekeying."""
        self.rekey_calls.append((new_master_key, data_to_write))

    def migrate_to_rekeyed_db(self) -> None:
        """Record activation of the rekeyed database."""
        self.migration_count += 1


class Profiles:
    """Provide known and active profile identities to ContactList.

    Cast this mutable test double at ContactList boundaries so tests can retain
    direct access to its profile IDs and active selection.
    """

    def __init__(self,
                 profile_ids : tuple[OnionPublicKeyProfile, ...],
                 active      : O[OnionPublicKeyProfile],
                 ) -> None:
        """Retain the profile directory and its current selection."""
        self.profile_ids            = profile_ids
        self.active_profile_pub_key = active

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return known profile identities in directory order."""
        return self.profile_ids


def settings(max_contacts: int = 2) -> Settings:
    """Return the settings fields consumed by ContactList."""
    value = SimpleNamespace(program_id                           = ProgramID.TX,
                            max_number_of_contacts               = max_contacts,
                            new_message_notify_preview           = True,
                            respect_whisper_msg_by_default       = True,
                            respect_self_destruct_msg_by_default = True,
                            del_msg_on_request                   = True)
    return cast(Settings, cast(object, value))


def master_key() -> MasterKey:
    """Return an opaque typed master-key placeholder for injected databases."""
    return cast(MasterKey, cast(object, SimpleNamespace()))


def add_contact(contact_list    : ContactList,
                onion_pub_key   : OnionPublicKeyContact    = REMOTE_A,
                nick            : str                      = 'Charlie',
                profile_pub_key : O[OnionPublicKeyProfile] = PROFILE_A,
                tx_fingerprint  : FingerprintUser          = TX_FINGERPRINT,
                rx_fingerprint  : FingerprintContact       = RX_FINGERPRINT,
                kex_status      : KexStatus                = KexStatus.PUB_KEY_UNVERIFIED_TOFU,
                log_messages    : BoolLogMessages          = BoolLogMessages(True),
                file_reception  : FileReceptionMode        = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                notifications   : BoolShowNotifications    = BoolShowNotifications(True),
                ) -> None:
    """Add one deterministic contact through the public API."""
    contact_list.add_contact(onion_pub_key,
                             Nick(nick),
                             tx_fingerprint,
                             rx_fingerprint,
                             kex_status,
                             log_messages,
                             file_reception,
                             notifications,
                             profile_pub_key)


def blocks(plaintext: bytes) -> list[bytes]:
    """Split a plaintext database into complete profiled-contact records."""
    size = CompoundFieldLength.PROFILE_CONTACT
    return [plaintext[offset:offset + size] for offset in range(0, len(plaintext), size)]


class TestContactListConstruction(unittest.TestCase):
    """Test database selection and profile-partition initialization."""

    def setUp(self) -> None:
        """Create an isolated directory for database presence markers."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def test_constructor_creates_equal_padded_partitions_for_known_profiles(self) -> None:
        """Hide contact counts by storing one fixed-size empty partition per profile."""
        database = MemoryDatabase(Path(self.directory.name) / 'contacts')
        contacts = ContactList(master_key(), settings(),
                               cast(ProfileDirectory, cast(object, Profiles((PROFILE_A, PROFILE_B), PROFILE_A))),
                               database)

        self.assertEqual(len(contacts), 0)
        self.assertEqual(len(database.store_calls), 1)
        plaintext, replace = database.store_calls[0]
        self.assertTrue(replace)
        self.assertEqual(len(plaintext), 2 * 3 * CompoundFieldLength.PROFILE_CONTACT)

        owners = [block[:FieldLength.ONION_ADDRESS] for block in blocks(plaintext)]
        self.assertEqual(owners, [PROFILE_A.serialize()] * 3 + [PROFILE_B.serialize()] * 3)

    def test_constructor_defers_storage_until_a_profile_is_available(self) -> None:
        """Leave the Receiver database absent before its authenticated profiles arrive."""
        database = MemoryDatabase(Path(self.directory.name) / 'contacts')

        contacts = ContactList(master_key(), settings(),
                               cast(ProfileDirectory, cast(object, Profiles((), None))),
                               database)

        self.assertEqual(len(contacts), 0)
        self.assertEqual(database.store_calls, [])
        self.assertFalse(Path(database.path_to_db).exists())

    def test_key_exchange_uses_and_releases_the_database_migration(self) -> None:
        """Return the database's migration and restore ordinary writes when finished."""
        database = MagicMock(spec=TFCEncryptedDatabase, path_to_db=str(Path(self.directory.name) / 'contacts'))
        contacts = ContactList(master_key(), settings(),
                               cast(ProfileDirectory, cast(object, Profiles((), None))),
                               database)

        migration = contacts.begin_key_exchange()
        contacts.end_key_exchange()

        self.assertIs(migration, database.begin_key_exchange.return_value)
        database.begin_key_exchange.assert_called_once_with()
        database.end_key_exchange.assert_called_once_with()

    @mock.patch('src.database.db_contacts.TFCEncryptedDatabase')
    def test_constructor_builds_the_default_encrypted_database(self, database_type: MagicMock) -> None:
        """Use the contacts database name, master key, and program identifier by default."""
        database = MemoryDatabase(Path(self.directory.name) / 'contacts')
        database_type.return_value = database
        key = master_key()

        ContactList(key, settings(), cast(ProfileDirectory, cast(object, Profiles((), None))))

        database_type.assert_called_once_with(DBName.CONTACTS, key, ProgramID.TX)


class TestContactListOperations(unittest.TestCase):
    """Test profile-scoped mutation, lookup, and collection views."""

    def setUp(self) -> None:
        """Create an empty contact list with two local profiles."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = MemoryDatabase(Path(self.directory.name) / 'contacts')
        self.profiles = Profiles((PROFILE_A, PROFILE_B), PROFILE_A)
        self.settings = settings()
        self.contacts = ContactList(master_key(), self.settings,
                                    cast(ProfileDirectory, cast(object, self.profiles)),
                                    self.database)
        self.database.store_calls.clear()

    def test_same_remote_is_independent_under_each_profile(self) -> None:
        """Key duplicate remote accounts by their local profile identity."""
        add_contact(self.contacts, nick='Work Charlie')
        add_contact(self.contacts, nick='Personal Charlie', profile_pub_key=PROFILE_B)

        work     = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        personal = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_B)

        self.assertEqual(len(self.contacts), 2)
        self.assertEqual(work.nick,     Nick('Work Charlie'))
        self.assertEqual(personal.nick, Nick('Personal Charlie'))
        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_A), work)
        self.assertIs(self.contacts.get_contact_by_window_uid(WindowUID.for_contact(personal)), personal)
        self.assertEqual(self.contacts.get_contacts_for_profile(PROFILE_A), [work])
        self.assertEqual(self.contacts.get_contacts_for_profile(PROFILE_B), [personal])
        self.assertEqual(self.contacts.size_of_largest_profile(), 1)

        self.profiles.active_profile_pub_key = PROFILE_B
        self.assertIs(self.contacts.get_contact_by_address_or_nick(REMOTE_A.onion_address), personal)

    def test_readding_refreshes_identity_data_but_preserves_user_settings(self) -> None:
        """Update key-exchange metadata without resetting per-contact preferences."""
        add_contact(self.contacts,
                    log_messages   = BoolLogMessages(False),
                    file_reception = FileReceptionMode.REJECT_AUTOMATICALLY,
                    notifications  = BoolShowNotifications(False))

        add_contact(self.contacts,
                    nick           = 'Charlie renewed',
                    tx_fingerprint = NEW_TX_FINGERPRINT,
                    rx_fingerprint = NEW_RX_FINGERPRINT,
                    kex_status     = KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING,
                    log_messages   = BoolLogMessages(True),
                    notifications  = BoolShowNotifications(True))

        renewed = self.contacts.get_contact_by_pub_key(REMOTE_A)
        self.assertEqual(len(self.contacts),     1)
        self.assertEqual(renewed.nick,           Nick('Charlie renewed'))
        self.assertEqual(renewed.tx_fingerprint, NEW_TX_FINGERPRINT)
        self.assertEqual(renewed.rx_fingerprint, NEW_RX_FINGERPRINT)
        self.assertIs(   renewed.kex_status,     KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING)
        self.assertFalse(renewed.log_messages)
        self.assertFalse(renewed.file_reception)
        self.assertFalse(renewed.notifications)
        # Replacing the contact must not persist an intermediate deletion.
        self.assertEqual(len(self.database.store_calls), 2)

    def test_contact_limit_rejects_new_contact_but_allows_readding_existing_contact(self) -> None:
        """Keep the total contact count bounded while allowing a key exchange to be renewed."""
        with mock.patch('src.database.db_contacts.SettingLimitsInt', MAX_NUMBER_OF_CONTACTS_MAX=1):
            add_contact(self.contacts)
            with self.assertRaisesRegex(ValidationError, 'contacts across all profiles'):
                add_contact(self.contacts, onion_pub_key=REMOTE_B, profile_pub_key=PROFILE_B)
            self.assertEqual(len(self.database.store_calls), 1)

            add_contact(self.contacts, nick='Charlie renewed')

        self.assertEqual(self.contacts.get_list_of_nick_strings(), ['Charlie renewed'])
        self.assertEqual(len(self.database.store_calls), 2)

    def test_failed_add_restores_the_contact_list_and_saved_snapshot(self) -> None:
        """Roll back both insertion and replacement when contact storage fails."""
        add_contact(self.contacts)
        original = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        snapshot = self.database.plaintext

        with mock.patch.object(self.database, 'store_database', side_effect=OSError('Write failed')):
            with self.assertRaisesRegex(OSError, 'Write failed'):
                add_contact(self.contacts, onion_pub_key=REMOTE_B)
            with self.assertRaisesRegex(OSError, 'Write failed'):
                add_contact(self.contacts, nick='Charlie renewed')

        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A), original)
        self.assertFalse(self.contacts.has_onion_pub_key(REMOTE_B, PROFILE_A))
        self.assertEqual(self.database.plaintext, snapshot)

    def test_owner_validation_rejects_missing_invalid_and_unknown_profiles(self) -> None:
        """Reject contacts without one valid owner from the attached profile directory."""
        cases = ((None,                               'Contact owner is required.'),
                 (unchecked(REMOTE_A),                'Contact owner had an invalid OnionPublicKeyProfile.'),
                 (nick_to_profile_pub_key('Unknown'), 'Contact owner is not present in the profile directory.'))
        self.profiles.active_profile_pub_key = None

        for owner, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    add_contact(self.contacts, profile_pub_key=owner)

        self.assertEqual(len(self.contacts), 0)
        self.assertEqual(self.database.store_calls, [])

    def test_remove_deletes_only_the_selected_profile_and_ignores_missing_contacts(self) -> None:
        """Persist one scoped deletion and make an absent-contact deletion a no-op."""
        add_contact(self.contacts)
        add_contact(self.contacts, profile_pub_key=PROFILE_B)
        self.database.store_calls.clear()

        stale_key = WindowUID.for_profile_contact(PROFILE_A, REMOTE_B)
        with mock.patch('src.database.db_contacts.ContactList._key_for_contact', return_value=stale_key):
            self.contacts.remove_contact(REMOTE_A, PROFILE_A)
        self.assertTrue(self.contacts.has_pub_key(REMOTE_A, PROFILE_A))
        self.assertEqual(self.database.store_calls, [])

        self.contacts.remove_contact(REMOTE_A, PROFILE_A)

        self.assertFalse(self.contacts.has_pub_key(REMOTE_A, PROFILE_A))
        self.assertTrue( self.contacts.has_pub_key(REMOTE_A, PROFILE_B))
        self.assertEqual(len(self.database.store_calls), 1)

        self.contacts.remove_contact(REMOTE_B, PROFILE_A)
        self.assertEqual(len(self.database.store_calls), 1)

    def test_serialization_rejects_an_ownerless_contact(self) -> None:
        """Reject an in-memory contact whose profile ownership was lost."""
        database = MemoryDatabase(Path(self.directory.name) / 'ownerless')
        contacts = ContactList(master_key(), settings(), database=database)
        add_contact(contacts)
        contact = contacts.get_contact_by_pub_key(REMOTE_A)
        contact.__dict__['_Contact__profile_pub_key'] = None

        with self.assertRaisesRegex(ValidationError, 'unknown profile'):
            contacts.serialize()

    def test_lookup_without_a_profile_rejects_ambiguous_identity_and_selector(self) -> None:
        """Require a profile when one remote identity or nickname has multiple owners."""
        database = MemoryDatabase(Path(self.directory.name) / 'unscoped')
        contacts = ContactList(master_key(), settings(), database=database)

        with self.assertRaises(KeyError):
            contacts.get_contact_by_pub_key(REMOTE_A)
        with self.assertRaises(KeyError):
            contacts.get_contact_by_address_or_nick('Missing')

        add_contact(contacts, nick='Shared')

        only_match = contacts.get_contact_by_pub_key(REMOTE_A)
        self.assertIs(contacts.get_contact_by_address_or_nick('Shared'), only_match)

        add_contact(contacts, nick='Shared', profile_pub_key=PROFILE_B)

        with self.assertRaisesRegex(ValidationError, 'Contact lookup requires an explicit profile.'):
            contacts.get_contact_by_pub_key(REMOTE_A)
        for selector in (REMOTE_A.onion_address, 'Shared'):
            with self.subTest(selector=selector):
                with self.assertRaisesRegex(ValidationError, 'Contact lookup requires an explicit profile.'):
                    contacts.get_contact_by_address_or_nick(selector)

        self.assertFalse(contacts.has_onion_pub_key(REMOTE_A))

    def test_lookup_reports_missing_keys_and_selectors(self) -> None:
        """Raise KeyError when neither the active profile nor its contacts contain a match."""
        add_contact(self.contacts)

        with self.assertRaises(KeyError):
            self.contacts.get_contact_by_pub_key(REMOTE_B)
        for selector in (REMOTE_B.onion_address, 'Nobody'):
            with self.subTest(selector=selector):
                with self.assertRaises(KeyError):
                    self.contacts.get_contact_by_address_or_nick(selector)

    def test_collection_views_filter_by_profile_exclusion_and_group_eligibility(self) -> None:
        """Return each public collection in insertion order with its documented filters."""
        add_contact(self.contacts, profile_pub_key=None)
        add_contact(self.contacts, REMOTE_B, 'David',
                    kex_status=KexStatus.PUB_KEY_PENDING)
        add_contact(self.contacts, REMOTE_C, 'Eric', profile_pub_key=PROFILE_B)

        charlie = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        self.assertEqual(list(self.contacts), [charlie,
                                               self.contacts.get_contact_by_pub_key(REMOTE_B, PROFILE_A),
                                               self.contacts.get_contact_by_pub_key(REMOTE_C, PROFILE_B)])

        self.assertEqual(self.contacts.get_nick_by_pub_key(REMOTE_A), Nick('Charlie'))
        self.assertIs(self.contacts.get_contact_by_address_or_nick('Charlie'), charlie)
        self.assertIs(self.contacts.get_contact_by_address_or_nick(REMOTE_A.onion_address, PROFILE_A), charlie)

        self.assertEqual(self.contacts.get_list_of_addresses(),
                         [REMOTE_A.onion_address, REMOTE_B.onion_address, REMOTE_C.onion_address])
        self.assertEqual(self.contacts.get_list_of_nicks(REMOTE_A), [Nick('David')])
        self.assertEqual(self.contacts.get_list_of_nick_strings(PROFILE_B), ['Eric'])
        self.assertEqual(self.contacts.get_list_of_win_uids(),
                         [WindowUID.for_profile_contact(PROFILE_A, REMOTE_A),
                          WindowUID.for_profile_contact(PROFILE_A, REMOTE_B),
                          WindowUID.for_profile_contact(PROFILE_B, REMOTE_C)])
        self.assertEqual(self.contacts.get_list_of_group_eligible_pub_keys(), [REMOTE_A, REMOTE_C])

        self.assertTrue(self.contacts.has_contacts)
        self.assertTrue(self.contacts.has_pub_key(REMOTE_C, PROFILE_B))

    def test_address_change_preserves_live_contact_and_persists_only_selected_profile(self) -> None:
        """Move the account index without replacing the contact used by windows and groups."""
        add_contact(self.contacts)
        add_contact(self.contacts, profile_pub_key=PROFILE_B)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        original_fields = contact.serialize()[56:]
        changed = self.contacts.change_contact_address(PROFILE_A, REMOTE_A, REMOTE_B)
        self.assertIs(changed, contact)
        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_B, PROFILE_A), contact)
        self.assertFalse(self.contacts.has_onion_pub_key(REMOTE_A, PROFILE_A))
        self.assertTrue(self.contacts.has_onion_pub_key(REMOTE_A, PROFILE_B))
        self.assertIsNone(contact.onion_pub_key_migration)
        self.assertEqual(contact.serialize()[56:], original_fields)
        restored = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        self.assertTrue(restored.has_onion_pub_key(REMOTE_B, PROFILE_A))
        self.assertFalse(restored.has_onion_pub_key(REMOTE_A, PROFILE_A))

    def test_address_change_rejects_identical_and_occupied_addresses_before_storage(self) -> None:
        """Keep indexes and serialized state unchanged when replacement is invalid."""
        add_contact(self.contacts)
        add_contact(self.contacts, REMOTE_B, 'David')
        original = self.contacts.serialize()
        self.database.store_calls.clear()
        for new, message in ((REMOTE_A, 'different contact address'), (REMOTE_B, 'already belongs')):
            with self.subTest(new=new), self.assertRaisesRegex(ValidationError, message):
                self.contacts.change_contact_address(PROFILE_A, REMOTE_A, new)
        self.assertEqual(self.contacts.serialize(), original)
        self.assertEqual(self.database.store_calls, [])

    def test_address_write_failure_restores_index_and_keeps_live_contact_unchanged(self) -> None:
        """Retain the old account when either storage or serialization fails."""
        add_contact(self.contacts)
        contact  = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        original = self.contacts.serialize()
        for failure in (OSError('disk full'), ValidationError('invalid snapshot')):
            with self.subTest(failure=failure), mock.patch.object(self.database, 'store_database', side_effect=failure):
                with self.assertRaises(type(failure)):
                    self.contacts.change_contact_address(PROFILE_A, REMOTE_A, REMOTE_B, retain_previous=True)
            self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A), contact)
            self.assertFalse(self.contacts.has_onion_pub_key(REMOTE_B, PROFILE_A))
            self.assertIsNone(contact.onion_pub_key_migration)
            self.assertEqual(self.contacts.serialize(), original)

    def test_relay_confirmation_clears_retained_address_only_after_persistence(self) -> None:
        """Keep the old routing identity available after restart until Relay confirms it."""
        add_contact(self.contacts)
        contact = self.contacts.change_contact_address(PROFILE_A, REMOTE_A, REMOTE_B, retain_previous=True)
        self.assertEqual(contact.onion_pub_key_migration, REMOTE_A)
        restored = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        self.assertEqual(restored.get_contact_by_pub_key(REMOTE_B, PROFILE_A).onion_pub_key_migration, REMOTE_A)
        with mock.patch.object(self.database, 'store_database', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.contacts.confirm_contact_address_change(PROFILE_A, REMOTE_B)
        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_B, PROFILE_A), contact)
        self.assertEqual(contact.onion_pub_key_migration, REMOTE_A)
        self.contacts.confirm_contact_address_change(PROFILE_A, REMOTE_B)
        self.assertIsNone(contact.onion_pub_key_migration)
        restored = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        self.assertIsNone(restored.get_contact_by_pub_key(REMOTE_B, PROFILE_A).onion_pub_key_migration)
        self.database.store_calls.clear()
        self.contacts.confirm_contact_address_change(PROFILE_A, REMOTE_B)
        self.assertEqual(self.database.store_calls, [])

    def test_starting_migrations_assigns_distinct_relay_codes_in_one_write(self) -> None:
        """Reserve each Relay code and keep it stable when the same migration is requested again."""
        add_contact(self.contacts)
        add_contact(self.contacts, onion_pub_key=REMOTE_B, nick='David')
        pending = self.contacts.get_contacts_for_profile(PROFILE_A)
        self.database.store_calls.clear()

        with mock.patch('src.database.db_contacts.choice', side_effect=min):
            self.contacts.start_migrations(pending, PROFILE_B)
        self.contacts.start_migrations(pending, PROFILE_B)

        self.assertEqual(len(self.database.store_calls), 1)
        reopened = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        for remote, code in ((REMOTE_A, '000'), (REMOTE_B, '001')):
            contact = reopened.get_contact_by_pub_key(remote, PROFILE_A)
            self.assertEqual(contact.profile_pub_key_migration, PROFILE_B)
            self.assertEqual(contact.migration_confirmation_code, ConfirmationCodeMigration.from_hex(code))
            self.assertIsNone(contact.receiver_migration_code)

    def test_starting_migrations_rolls_back_the_batch_if_codes_run_out(self) -> None:
        """Clear newly assigned Relay codes while preserving a previously pending migration."""
        add_contact(self.contacts)
        add_contact(self.contacts, onion_pub_key=REMOTE_B, nick='David')
        add_contact(self.contacts, onion_pub_key=REMOTE_C, nick='Eric')
        existing, first, second = self.contacts.get_contacts_for_profile(PROFILE_A)
        code = ConfirmationCodeMigration.from_hex('000')
        existing.set_migration(PROFILE_B, code)
        self.contacts.store_contacts()
        self.database.store_calls.clear()

        with mock.patch('src.database.db_contacts.SettingLimitsInt', MAX_NUMBER_OF_CONTACTS_MAX=2), \
             self.assertRaisesRegex(ValidationError, 'No confirmation code is available'):
            self.contacts.start_migrations([existing, first, second], PROFILE_B)

        self.assertEqual(existing.profile_pub_key_migration, PROFILE_B)
        self.assertEqual(existing.migration_confirmation_code, code)
        for contact in (first, second):
            self.assertIsNone(contact.profile_pub_key_migration)
            self.assertIsNone(contact.migration_confirmation_code)
        self.assertEqual(self.database.store_calls, [])

    def test_receiver_confirmation_can_retry_after_a_failed_write(self) -> None:
        """Require a Relay code and keep it available until the Receiver code is saved."""
        add_contact(self.contacts)
        add_contact(self.contacts, onion_pub_key=REMOTE_B, nick='David')
        contact, other = self.contacts.get_contacts_for_profile(PROFILE_A)
        with self.assertRaisesRegex(ValidationError, 'no pending Relay migration'):
            self.contacts.start_receiver_migration(contact)

        relay_code = ConfirmationCodeMigration.from_hex('000')
        contact.set_migration(PROFILE_B, relay_code)
        other.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('002'),
                            ConfirmationCodeMigration.from_hex('001'))
        self.contacts.store_contacts()
        snapshot = self.database.plaintext

        with mock.patch('src.database.db_contacts.choice', side_effect=min), \
             mock.patch.object(self.database, 'store_database', side_effect=OSError('Write failed')), \
             self.assertRaisesRegex(OSError, 'Write failed'):
            self.contacts.start_receiver_migration(contact)
        self.assertEqual(contact.migration_confirmation_code, relay_code)
        self.assertIsNone(contact.receiver_migration_code)
        self.assertEqual(self.database.plaintext, snapshot)

        with mock.patch('src.database.db_contacts.choice', side_effect=min):
            receiver_code = self.contacts.start_receiver_migration(contact)
        self.assertEqual(receiver_code, ConfirmationCodeMigration.from_hex('002'))

        reopened = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        restored = reopened.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        self.assertEqual(restored.profile_pub_key_migration, PROFILE_B)
        self.assertEqual(restored.migration_confirmation_code, relay_code)
        self.database.store_calls.clear()
        self.assertEqual(reopened.start_receiver_migration(restored), receiver_code)
        self.assertEqual(self.database.store_calls, [])

    def test_profile_migration_promotes_original_contact_and_persists_destination_index(self) -> None:
        """Keep live references while moving ownership and clearing both pending fields."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        contact.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        self.assertIs(self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A), contact)
        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_B), contact)
        self.assertFalse(self.contacts.has_onion_pub_key(REMOTE_A, PROFILE_A))
        self.assertIsNone(contact.profile_pub_key_migration)
        self.assertIsNone(contact.migration_confirmation_code)
        restored = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        self.assertTrue(restored.has_onion_pub_key(REMOTE_A, PROFILE_B))
        self.assertFalse(restored.has_onion_pub_key(REMOTE_A, PROFILE_A))

    def test_profile_migration_rejects_missing_pending_state_removed_destination_and_collision(self) -> None:
        """Reject stale migration attempts without changing the stored contact's owner."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        with self.assertRaisesRegex(ValidationError, 'no pending migration'):
            self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        contact.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        self.profiles.profile_ids = (PROFILE_A,)
        with self.assertRaisesRegex(ValidationError, 'no longer exists'):
            self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        self.profiles.profile_ids = (PROFILE_A, PROFILE_B)
        add_contact(self.contacts, profile_pub_key=PROFILE_B)
        original = self.contacts.serialize()
        self.database.store_calls.clear()
        with self.assertRaisesRegex(ValidationError, 'already contains'):
            self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        self.assertEqual(self.contacts.serialize(), original)
        self.assertEqual(self.database.store_calls, [])

    def test_profile_migration_rejects_full_destination_partition(self) -> None:
        """Reject promotion when all contact and local-contact slots are occupied."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        contact.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        for index, remote in enumerate((REMOTE_B, REMOTE_C, nick_to_contact_pub_key('Frank'))):
            add_contact(self.contacts, remote, f'Contact {index}', profile_pub_key=PROFILE_B)
        original = self.contacts.serialize()
        self.database.store_calls.clear()
        with self.assertRaisesRegex(ValidationError, 'no room'):
            self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        self.assertEqual(self.contacts.serialize(), original)
        self.assertEqual(self.database.store_calls, [])

    def test_profile_migration_failed_write_preserves_pending_state_and_can_retry(self) -> None:
        """Restore the source index and pending code until the promoted snapshot is stored."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        code    = ConfirmationCodeMigration.from_hex('0ab')
        contact.set_migration(PROFILE_B, code)
        original = self.contacts.serialize()
        with mock.patch.object(self.database, 'store_database', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A), contact)
        self.assertFalse(self.contacts.has_onion_pub_key(REMOTE_A, PROFILE_B))
        self.assertEqual(contact.profile_pub_key_migration, PROFILE_B)
        self.assertEqual(contact.migration_confirmation_code, code)
        self.assertEqual(self.contacts.serialize(), original)
        self.contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        self.assertIs(self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_B), contact)

    def test_profile_migration_without_directory_derives_destination_partition(self) -> None:
        """Move an explicitly owned standalone contact without a profile-directory dependency."""
        database = MemoryDatabase(Path(self.directory.name) / 'standalone-migration')
        contacts = ContactList(master_key(), settings(), database=database)
        add_contact(contacts)
        contact = contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        contact.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        contacts.complete_contact_migration(PROFILE_A, REMOTE_A)
        self.assertIs(contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_B), contact)
        self.assertEqual(contacts._storage_profile_ids(), (PROFILE_B,))


class TestContactListStorage(unittest.TestCase):
    """Test the contact record format, loading, validation, and maintenance."""

    def setUp(self) -> None:
        """Create an isolated two-profile contact database."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = MemoryDatabase(Path(self.directory.name) / 'contacts')
        self.profiles = Profiles((PROFILE_A, PROFILE_B), PROFILE_A)
        self.settings = settings()
        self.contacts = ContactList(master_key(), self.settings,
                                    cast(ProfileDirectory, cast(object, self.profiles)),
                                    self.database)
        self.database.store_calls.clear()

    def test_round_trip_preserves_every_contact_field_and_equal_partition_sizes(self) -> None:
        """Decode real records while discarding each profile's padding records."""
        add_contact(self.contacts, log_messages=BoolLogMessages(False))
        add_contact(self.contacts,
                    onion_pub_key   = REMOTE_B,
                    nick            = 'David',
                    profile_pub_key = PROFILE_B,
                    tx_fingerprint  = NEW_TX_FINGERPRINT,
                    rx_fingerprint  = NEW_RX_FINGERPRINT,
                    kex_status      = KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP,
                    file_reception  = FileReceptionMode.REJECT_AUTOMATICALLY,
                    notifications   = BoolShowNotifications(False))

        plaintext = cast(bytes, self.database.plaintext)
        restored  = ContactList(master_key(), settings(), cast(ProfileDirectory, cast(object, self.profiles)),
                                MemoryDatabase(Path(self.directory.name) / 'restored', plaintext))
        charlie   = restored.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        david     = restored.get_contact_by_pub_key(REMOTE_B, PROFILE_B)

        self.assertEqual(len(plaintext), 2 * 3 * CompoundFieldLength.PROFILE_CONTACT)
        self.assertEqual(len(restored), 2)

        self.assertEqual(charlie.nick, Nick('Charlie'))
        self.assertEqual(charlie.tx_fingerprint.to_bytes(), TX_FINGERPRINT.to_bytes())
        self.assertEqual(charlie.rx_fingerprint.to_bytes(), RX_FINGERPRINT.to_bytes())
        self.assertFalse(charlie.log_messages)

        self.assertEqual(david.nick, Nick('David'))
        self.assertEqual(david.tx_fingerprint.to_bytes(), NEW_TX_FINGERPRINT.to_bytes())
        self.assertEqual(david.rx_fingerprint.to_bytes(), NEW_RX_FINGERPRINT.to_bytes())
        self.assertIs(   david.kex_status,     KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP)
        self.assertFalse(david.file_reception)
        self.assertFalse(david.notifications)

    def test_pending_migration_round_trip_preserves_source_destination_and_zero_code(self) -> None:
        """Restore the original private code without promoting a pending contact on load."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        contact.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('000'))
        self.contacts.store_contacts()
        restored = ContactList(master_key(), self.settings,
                               cast(ProfileDirectory, cast(object, self.profiles)),
                               self.database)
        pending  = restored.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        self.assertEqual(pending.profile_pub_key_migration, PROFILE_B)
        self.assertEqual(pending.migration_confirmation_code, ConfirmationCodeMigration.from_hex('000'))
        self.assertFalse(restored.has_onion_pub_key(REMOTE_A, PROFILE_B))
        self.assertEqual(restored.serialize(), self.contacts.serialize())

    def test_timer_round_trip_and_contact_replacement_preserve_profile_scoped_values(self) -> None:
        """Retain each profile's timer during reload and replacement of the same peer."""
        add_contact(self.contacts)
        add_contact(self.contacts, profile_pub_key=PROFILE_B)
        other                         = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_B)
        other.self_destruct_msg_timer = IntSelfDestructMsgTimer(600)
        for seconds in (60, 2 ** 64 - 1, 0):
            with self.subTest(seconds=seconds):
                selected                         = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
                selected.self_destruct_msg_timer = IntSelfDestructMsgTimer(seconds)
                self.contacts.store_contacts()
                restored = ContactList(master_key(), self.settings,
                                       cast(ProfileDirectory, cast(object, self.profiles)),
                                       self.database)
                self.assertEqual(restored.get_contact_by_pub_key(REMOTE_A, PROFILE_A).self_destruct_msg_timer, seconds)
                self.assertEqual(restored.get_contact_by_pub_key(REMOTE_A, PROFILE_B).self_destruct_msg_timer, 600)

                add_contact(restored, tx_fingerprint=NEW_TX_FINGERPRINT)
                replaced = restored.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
                self.assertEqual(replaced.tx_fingerprint, NEW_TX_FINGERPRINT)
                self.assertEqual(replaced.self_destruct_msg_timer, seconds)
                reloaded = ContactList(master_key(), self.settings,
                                       cast(ProfileDirectory, cast(object, self.profiles)),
                                       self.database)
                self.assertEqual(reloaded.get_contact_by_pub_key(REMOTE_A, PROFILE_A).self_destruct_msg_timer, seconds)
                self.assertEqual(reloaded.get_contact_by_pub_key(REMOTE_A, PROFILE_B).self_destruct_msg_timer, 600)

    def test_preview_round_trip_and_contact_replacement_preserve_profile_scope(self) -> None:
        """Retain independent preview preferences when the same peer exists in two profiles."""
        add_contact(self.contacts)
        add_contact(self.contacts, profile_pub_key=PROFILE_B)
        selected = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        other    = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_B)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                selected.show_message_preview = BoolShowMessagePreview(enabled)
                other.show_message_preview    = BoolShowMessagePreview(not enabled)
                self.contacts.store_contacts()
                restored = ContactList(master_key(), self.settings,
                                       cast(ProfileDirectory, cast(object, self.profiles)),
                                       self.database)
                self.assertEqual(restored.get_contact_by_pub_key(REMOTE_A, PROFILE_A).show_message_preview, enabled)
                self.assertEqual(restored.get_contact_by_pub_key(REMOTE_A, PROFILE_B).show_message_preview, not enabled)

                add_contact(restored, tx_fingerprint=NEW_TX_FINGERPRINT)
                reloaded = ContactList(master_key(), self.settings,
                                       cast(ProfileDirectory, cast(object, self.profiles)),
                                       self.database)
                self.assertEqual(reloaded.get_contact_by_pub_key(REMOTE_A, PROFILE_A).tx_fingerprint.to_bytes(),
                                 NEW_TX_FINGERPRINT.to_bytes())
                self.assertEqual(reloaded.get_contact_by_pub_key(REMOTE_A, PROFILE_A).show_message_preview, enabled)
                self.assertEqual(reloaded.get_contact_by_pub_key(REMOTE_A, PROFILE_B).show_message_preview, not enabled)

    def test_serialization_rejects_unknown_migration_destination(self) -> None:
        """Refuse to persist pending ownership outside the authenticated profile directory."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        contact.set_migration(nick_to_profile_pub_key('Unknown'), ConfirmationCodeMigration.from_hex('0ab'))
        with self.assertRaisesRegex(ValidationError, 'unknown destination profile'):
            self.contacts.serialize()

    def test_load_rejects_incomplete_records_with_and_without_profile_directory(self) -> None:
        """Reject incomplete records without adding fields or rewriting storage."""
        add_contact(self.contacts)
        current = blocks(cast(bytes, self.database.plaintext))
        for removed_bytes in (32, 65):
            incomplete = b''.join(record[:-removed_bytes] for record in current)
            for attached in (False, True):
                with self.subTest(removed_bytes=removed_bytes, attached=attached):
                    database = MemoryDatabase(Path(self.directory.name) / f'incomplete-{removed_bytes}-{attached}', incomplete)
                    profiles = self.profiles if attached else None
                    stored_plaintext = database.plaintext
                    with self.assertRaises(ValidationError):
                        ContactList(master_key(), self.settings,
                                    cast(O[ProfileDirectory], cast(object, profiles)),
                                    database)
                    self.assertEqual(database.plaintext, stored_plaintext)
                    self.assertEqual(database.store_calls, [])

    def test_load_rejects_records_without_timers(self) -> None:
        """Reject records missing timer fields without rewriting storage."""
        add_contact(self.contacts)
        selected = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        selected.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        selected.retain_previous_address(REMOTE_C)
        selected.self_destruct_msg_timer = IntSelfDestructMsgTimer(60)
        self.contacts.store_contacts()
        current = blocks(cast(bytes, self.database.plaintext))
        timer_offset = FieldLength.ONION_ADDRESS + CompoundFieldLength.CONTACT - FieldLength.ENCODED_INTEGER
        for removed_bytes in (0, 32, 65):
            records = [record[:timer_offset] + record[timer_offset + FieldLength.ENCODED_INTEGER:]
                       for record in current]
            if removed_bytes:
                records = [record[:-removed_bytes] for record in records]
            plaintext = b''.join(records)
            for attached in (False, True):
                with self.subTest(removed_bytes=removed_bytes, attached=attached):
                    database = MemoryDatabase(Path(self.directory.name) / f'timerless-{removed_bytes}-{attached}', plaintext)
                    profiles = self.profiles if attached else None
                    stored_plaintext = database.plaintext
                    with self.assertRaises(ValidationError):
                        ContactList(master_key(), self.settings,
                                    cast(O[ProfileDirectory], cast(object, profiles)),
                                    database)
                    self.assertEqual(database.plaintext, stored_plaintext)
                    self.assertEqual(database.store_calls, [])

    def test_load_rejects_records_without_positions(self) -> None:
        """Reject records missing position fields without rewriting storage."""
        add_contact(self.contacts)
        selected = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        selected.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        selected.retain_previous_address(REMOTE_C)
        selected.self_destruct_msg_timer = IntSelfDestructMsgTimer(60)
        self.contacts.store_contacts()
        current = blocks(cast(bytes, self.database.plaintext))

        integer_length   = FieldLength.ENCODED_INTEGER
        positions_offset = FieldLength.ONION_ADDRESS + CompoundFieldLength.CONTACT - 3 * integer_length
        for timerless in (False, True):
            removed_length = (3 if timerless else 2) * integer_length
            records = [record[:positions_offset] + record[positions_offset + removed_length:] for record in current]
            for removed_bytes in (0, 32, 65):
                incomplete = b''.join(record[:-removed_bytes] if removed_bytes else record for record in records)
                for attached in (False, True):
                    with self.subTest(timerless=timerless, removed_bytes=removed_bytes, attached=attached):
                        path = Path(self.directory.name) / f'orderless-{timerless}-{removed_bytes}-{attached}'
                        database = MemoryDatabase(path, incomplete)
                        profiles = self.profiles if attached else None
                        stored_plaintext = database.plaintext
                        with self.assertRaises(ValidationError):
                            ContactList(master_key(), self.settings,
                                        cast(O[ProfileDirectory], cast(object, profiles)),
                                        database)
                        self.assertEqual(database.plaintext, stored_plaintext)
                        self.assertEqual(database.store_calls, [])

    def test_load_rejects_records_without_blocking(self) -> None:
        """Reject records missing blocking fields without rewriting storage."""
        add_contact(self.contacts, log_messages=BoolLogMessages(False), notifications=BoolShowNotifications(False))
        selected                         = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        selected.is_blocked              = BoolContactIsBlocked(True)
        selected.order_no                = IntOrderNo(2)
        selected.order_no_pinned         = IntOrderNoPinned(1)
        selected.self_destruct_msg_timer = IntSelfDestructMsgTimer(60)
        selected.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        selected.retain_previous_address(REMOTE_C)
        self.contacts.store_contacts()
        current = blocks(cast(bytes, self.database.plaintext))

        integer_length   = FieldLength.ENCODED_INTEGER
        contact_end      = FieldLength.ONION_ADDRESS + CompoundFieldLength.CONTACT
        positions_offset = contact_end - 3 * integer_length
        blocked_offset   = (2 * FieldLength.ONION_ADDRESS + 2 * CryptoVarLength.FINGERPRINT
                            + FieldLength.KEX_STATUS + FieldLength.ENCODED_BYTE + 3 * FieldLength.ENCODED_BOOLEAN)
        for timerless, orderless in ((False, False), (True, False), (False, True), (True, True)):
            records = current
            if timerless:
                timer_offset = contact_end - integer_length
                records = [record[:timer_offset] + record[contact_end:] for record in records]
            if orderless:
                records = [record[:positions_offset] + record[positions_offset + 2 * integer_length:]
                           for record in records]
            records = [record[:blocked_offset] + record[blocked_offset + FieldLength.ENCODED_BOOLEAN:]
                       for record in records]
            for removed_bytes in (0, 32, 65):
                incomplete = b''.join(record[:-removed_bytes] if removed_bytes else record for record in records)
                for attached in (False, True):
                    with self.subTest(timerless=timerless, orderless=orderless,
                                      removed_bytes=removed_bytes, attached=attached):
                        path = Path(self.directory.name) / f'unblocked-{timerless}-{orderless}-{removed_bytes}-{attached}'
                        database = MemoryDatabase(path, incomplete)
                        profiles = self.profiles if attached else None
                        stored_plaintext = database.plaintext
                        with self.assertRaises(ValidationError):
                            ContactList(master_key(), self.settings,
                                        cast(O[ProfileDirectory], cast(object, profiles)),
                                        database)
                        self.assertEqual(database.plaintext, stored_plaintext)
                        self.assertEqual(database.store_calls, [])

    def test_load_rejects_records_without_blocking_or_preview(self) -> None:
        """Reject incomplete preference fields without rewriting storage."""
        add_contact(self.contacts, log_messages=BoolLogMessages(False), notifications=BoolShowNotifications(False))
        selected                         = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        selected.is_blocked              = BoolContactIsBlocked(True)
        selected.show_message_preview    = BoolShowMessagePreview(True)
        selected.order_no                = IntOrderNo(2)
        selected.order_no_pinned         = IntOrderNoPinned(1)
        selected.self_destruct_msg_timer = IntSelfDestructMsgTimer(60)
        selected.set_migration(PROFILE_B, ConfirmationCodeMigration.from_hex('0ab'))
        selected.retain_previous_address(REMOTE_C)
        self.contacts.store_contacts()
        current = blocks(self.database.load_database())

        contact_end    = FieldLength.ONION_ADDRESS + CompoundFieldLength.CONTACT
        blocked_offset = (2 * FieldLength.ONION_ADDRESS + 2 * CryptoVarLength.FINGERPRINT
                          + FieldLength.KEX_STATUS + FieldLength.ENCODED_BYTE + 3 * FieldLength.ENCODED_BOOLEAN)
        for timerless in (False, True):
            records = current
            if timerless:
                records = [record[:contact_end - FieldLength.ENCODED_INTEGER] + record[contact_end:]
                           for record in records]
            incomplete = b''.join(record[:blocked_offset] + record[blocked_offset + 2 * FieldLength.ENCODED_BOOLEAN:]
                                  for record in records)
            for attached in (False, True):
                with self.subTest(timerless=timerless, attached=attached):
                    database = MemoryDatabase(Path(self.directory.name) / f'no-preferences-{timerless}-{attached}', incomplete)
                    profiles = self.profiles if attached else None
                    stored_plaintext = database.plaintext
                    with self.assertRaises(ValidationError):
                        ContactList(master_key(), self.settings,
                                    cast(O[ProfileDirectory], cast(object, profiles)),
                                    database)
                    self.assertEqual(database.plaintext, stored_plaintext)
                    self.assertEqual(database.store_calls, [])

    def test_load_rejects_migration_corruption_in_real_and_dummy_records(self) -> None:
        """Validate pending destinations, orphan codes, and retained account identities."""
        add_contact(self.contacts)
        plaintext        = cast(bytes, self.database.plaintext)
        migration_offset = FieldLength.ONION_ADDRESS + CompoundFieldLength.CONTACT
        relay_offset     = migration_offset + CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        previous_offset  = relay_offset + 2 * FieldLength.MIGRATION_CONFIRM_CODE
        unknown          = nick_to_profile_pub_key('Unknown').public_bytes_raw
        reserved_code    = ConfirmationCodeMigration.from_hex('0ab').reserved_bytes()
        cases = ((0, migration_offset, unknown,                         'unknown destination profile'),
                 (0, relay_offset,     b'\x00\xab',                    'code required a destination profile'),
                 (0, relay_offset,     reserved_code,                  'reservation did not match'),
                 (1, migration_offset, PROFILE_B.public_bytes_raw,    'Dummy contact contained a pending migration'),
                 (1, previous_offset, REMOTE_B.public_bytes_raw,      'Dummy contact contained a pending migration'),
                 (0, previous_offset, PROFILE_A.public_bytes_raw,     'referenced its owning profile'),
                 (0, previous_offset, REMOTE_A.public_bytes_raw,      'must differ from the installed address'))
        for index, field_offset, replacement, message in cases:
            with self.subTest(message=message, record=index):
                offset    = index * CompoundFieldLength.PROFILE_CONTACT + field_offset
                malformed = plaintext[:offset] + replacement + plaintext[offset + len(replacement):]
                database  = MemoryDatabase(Path(self.directory.name) / f'corrupt-{index}-{field_offset}', malformed)
                with self.assertRaisesRegex(ValidationError, message):
                    ContactList(master_key(), self.settings,
                                cast(ProfileDirectory, cast(object, self.profiles)),
                                database)
                self.assertEqual(database.store_calls, [])

    def test_only_receiver_can_restore_a_pending_migration_with_no_relay_code(self) -> None:
        """Restore a separately delivered Receiver code and reject it in a Transmitter database."""
        add_contact(self.contacts)
        contact = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        code    = ConfirmationCodeMigration.from_hex('0ab')
        contact.set_migration(PROFILE_B, None, code)
        self.contacts.store_contacts()
        self.database.store_calls.clear()
        profiles = cast(ProfileDirectory, cast(object, self.profiles))

        with mock.patch.object(self.settings, 'program_id', ProgramID.RX):
            reopened = ContactList(master_key(), self.settings, profiles, self.database)
        restored = reopened.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        self.assertEqual(restored.profile_pub_key_migration, PROFILE_B)
        self.assertIsNone(restored.migration_confirmation_code)
        self.assertEqual(restored.receiver_migration_code, code)

        with self.assertRaisesRegex(ValidationError, 'had no Relay confirmation code'):
            ContactList(master_key(), self.settings, profiles, self.database)
        self.assertEqual(self.database.store_calls, [])

    def test_transmitter_rejects_duplicate_codes_within_either_confirmation_stage(self) -> None:
        """Reject reuse of a Relay or Receiver code across contacts in a saved snapshot."""
        add_contact(self.contacts)
        add_contact(self.contacts, onion_pub_key=REMOTE_B, nick='David', profile_pub_key=PROFILE_B)
        first  = self.contacts.get_contact_by_pub_key(REMOTE_A, PROFILE_A)
        second = self.contacts.get_contact_by_pub_key(REMOTE_B, PROFILE_B)
        relay, receiver, other = (ConfirmationCodeMigration.from_hex(value) for value in ('000', '001', '002'))
        first.set_migration(PROFILE_B, relay, receiver)
        profiles = cast(ProfileDirectory, cast(object, self.profiles))

        for relay_code, receiver_code in ((relay, other), (other, receiver)):
            with self.subTest(relay_code=relay_code, receiver_code=receiver_code):
                second.set_migration(PROFILE_A, relay_code, receiver_code)
                self.contacts.store_contacts()
                self.database.store_calls.clear()

                with self.assertRaisesRegex(ValidationError, 'reused a migration confirmation code'):
                    ContactList(master_key(), self.settings, profiles, self.database)
                self.assertEqual(self.database.store_calls, [])

    def test_unknown_owner_is_rejected_without_rewriting_storage(self) -> None:
        """Reject an unknown profile owner without rewriting its stored snapshot."""
        add_contact(self.contacts)
        plaintext = cast(bytes, self.database.plaintext)
        plaintext = nick_to_profile_pub_key('Unknown').serialize() + plaintext[FieldLength.ONION_ADDRESS:]
        database  = MemoryDatabase(Path(self.directory.name) / 'unknown-owner', plaintext)
        with self.assertRaisesRegex(ValidationError, 'unknown profile'):
            ContactList(master_key(), self.settings, cast(ProfileDirectory, cast(object, self.profiles)), database)
        self.assertEqual(database.plaintext, plaintext)
        self.assertEqual(database.store_calls, [])

    def test_store_forwards_the_replacement_choice(self) -> None:
        """Pass the exact serialized snapshot and deferred-replacement flag to storage."""
        add_contact(self.contacts)
        self.database.store_calls.clear()

        self.contacts.store_contacts(BoolReplaceDB(False))

        self.assertEqual(self.database.store_calls,
                         [(self.contacts.serialize(), BoolReplaceDB(False))])

    def test_unattached_profile_directory_is_derived_in_stable_key_order(self) -> None:
        """Derive standalone partitions from contacts and sort them by public key bytes."""
        database = MemoryDatabase(Path(self.directory.name) / 'standalone')
        contacts = ContactList(master_key(), settings(), database=database)
        add_contact(contacts, profile_pub_key=PROFILE_B)
        add_contact(contacts, REMOTE_B, 'David')
        add_contact(contacts, REMOTE_C, 'Eric')

        plaintext = contacts.serialize()
        expected_profiles = sorted((PROFILE_A, PROFILE_B), key=lambda profile: profile.public_bytes_raw)
        owners = [block[:FieldLength.ONION_ADDRESS] for block in blocks(plaintext)]

        self.assertEqual(owners,
                         [owner.serialize() for owner in expected_profiles for _ in range(3)])

        restored = ContactList(master_key(), settings(),
                               database=MemoryDatabase(Path(self.directory.name) / 'standalone-restored', plaintext))
        self.assertEqual(len(restored), 3)

    def test_empty_database_loads_with_or_without_a_profile_directory(self) -> None:
        """Accept empty storage only when zero profile partitions are expected."""
        cases = (None, Profiles((), None))

        for index, profiles in enumerate(cases):
            with self.subTest(profiles=profiles):
                database = MemoryDatabase(Path(self.directory.name) / f'empty-{index}', b'')
                self.assertEqual(len(ContactList(master_key(), settings(),
                                                 cast(O[ProfileDirectory], cast(object, profiles)),
                                                 database)), 0)

    def test_serialize_rejects_unknown_profiles_and_partition_overflow(self) -> None:
        """Reject directory changes and contact counts that violate fixed partitions."""
        add_contact(self.contacts)
        add_contact(self.contacts, REMOTE_B, 'David')

        self.profiles.profile_ids = (PROFILE_B,)
        with self.assertRaisesRegex(ValidationError, 'unknown profile'):
            self.contacts.serialize()

        self.profiles.profile_ids = (PROFILE_A, PROFILE_B)
        self.settings.max_number_of_contacts = IntMaxNumberOfContacts(0)
        with self.assertRaisesRegex(ValidationError, 'exceeds configured capacity'):
            self.contacts.serialize()

    def test_load_rejects_incorrect_total_length_and_unknown_profile(self) -> None:
        """Require the exact configured size and ownership by a known profile."""
        database = MemoryDatabase(Path(self.directory.name) / 'one-profile')
        contacts = ContactList(master_key(), settings(),
                               cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                               database)
        add_contact(contacts)
        plaintext = cast(bytes, database.plaintext)

        for suffix, malformed in (('short', plaintext[:-1]), ('long', plaintext + b'\x00')):
            with self.subTest(case=suffix):
                with self.assertRaises(ValidationError):
                    ContactList(master_key(), settings(),
                                cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                                MemoryDatabase(Path(self.directory.name) / suffix, malformed))

        with self.assertRaisesRegex(ValidationError, 'referenced an unknown profile'):
            ContactList(master_key(), settings(),
                        cast(ProfileDirectory, cast(object, Profiles((PROFILE_B,), PROFILE_B))),
                        MemoryDatabase(Path(self.directory.name) / 'unknown', plaintext))

    def test_load_rejects_invalid_profile_addresses(self) -> None:
        """Reject stored owner identities containing non-ASCII text or invalid address spelling."""
        database = MemoryDatabase(Path(self.directory.name) / 'valid')
        contacts = ContactList(master_key(), settings(),
                               cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                               database)
        add_contact(contacts)
        plaintext = cast(bytes, database.plaintext)

        cases = ((b'\xff' + plaintext[1:], 'non-ascii', ValidationError),
                 (b'a' * FieldLength.ONION_ADDRESS + plaintext[FieldLength.ONION_ADDRESS:],
                  'invalid-onion', CheckInputError))
        for malformed, name, exception in cases:
            with self.subTest(case=name):
                with self.assertRaises(exception):
                    ContactList(master_key(), settings(),
                                cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                                MemoryDatabase(Path(self.directory.name) / name, malformed))

    def test_load_rejects_duplicate_contacts_and_unequal_partitions(self) -> None:
        """Reject repeated identities and profile partitions with revealing sizes."""
        one_database = MemoryDatabase(Path(self.directory.name) / 'one')
        one          = ContactList(master_key(), settings(),
                                   cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                                   one_database)
        add_contact(one)

        one_blocks = blocks(cast(bytes, one_database.plaintext))
        duplicate  = one_blocks[0] + one_blocks[0] + one_blocks[1]

        with self.assertRaisesRegex(ValidationError, 'duplicate identity'):
            ContactList(master_key(), settings(),
                        cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                        MemoryDatabase(Path(self.directory.name) / 'duplicate', duplicate))

        empty_blocks = blocks(cast(bytes, self.database.plaintext))
        reassigned   = (empty_blocks[0]
                        + empty_blocks[1]
                        + empty_blocks[2]
                        + PROFILE_A.serialize() + empty_blocks[3][FieldLength.ONION_ADDRESS:]
                        + empty_blocks[4]
                        + empty_blocks[5])

        with self.assertRaisesRegex(ValidationError, 'incorrectly padded profile partition'):
            ContactList(master_key(), settings(), cast(ProfileDirectory, cast(object, self.profiles)),
                        MemoryDatabase(Path(self.directory.name) / 'unequal', reassigned))

    def test_load_rejects_malformed_contact_fields(self) -> None:
        """Reject invalid remote identities, key-exchange states, and encoded booleans."""
        database = MemoryDatabase(Path(self.directory.name) / 'valid-fields')
        contacts = ContactList(master_key(), settings(),
                               cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                               database)
        add_contact(contacts)
        plaintext = cast(bytes, database.plaintext)

        remote_offset = FieldLength.ONION_ADDRESS
        kex_offset    = remote_offset + FieldLength.ONION_ADDRESS + 2 * CryptoVarLength.FINGERPRINT
        file_offset   = kex_offset + FieldLength.KEX_STATUS + FieldLength.ENCODED_BYTE + FieldLength.ENCODED_BOOLEAN
        cases         = ((remote_offset, b'x' * FieldLength.ONION_ADDRESS, CheckInputError),
                         (kex_offset,    b'\xff',                          ValueError),
                         (file_offset,   b'\x03',                          ValidationError))

        for offset, replacement, exception in cases:
            with self.subTest(offset=offset):
                malformed = plaintext[:offset] + replacement + plaintext[offset + len(replacement):]
                with self.assertRaises(exception):
                    ContactList(master_key(), settings(),
                                cast(ProfileDirectory, cast(object, Profiles((PROFILE_A,), PROFILE_A))),
                                MemoryDatabase(Path(self.directory.name) / f'field-{offset}', malformed))

    def test_dummy_contact_has_inert_default_values_and_requires_an_owner(self) -> None:
        """Use a valid fixed-size placeholder that cannot represent a real contact."""
        dummy = self.contacts.generate_dummy_contact(PROFILE_B)

        self.assertEqual(dummy.onion_address, DummyID.DUMMY_CONTACT)
        self.assertEqual(dummy.nick,          Nick(DummyID.DUMMY_NICK))

        self.assertEqual(dummy.tx_fingerprint.to_bytes(), bytes(CryptoVarLength.FINGERPRINT))
        self.assertEqual(dummy.rx_fingerprint.to_bytes(), bytes(CryptoVarLength.FINGERPRINT))

        self.assertIs(   dummy.kex_status, KexStatus.NONE)
        self.assertFalse(dummy.log_messages)
        self.assertFalse(dummy.file_reception)
        self.assertFalse(dummy.notifications)
        self.assertIs(   dummy.profile_pub_key, PROFILE_B)
        self.assertEqual(len(dummy.serialize_profiled()), CompoundFieldLength.PROFILE_CONTACT)

        self.profiles.active_profile_pub_key = None
        with self.assertRaisesRegex(ValidationError, 'Dummy contact owner is required.'):
            self.contacts.generate_dummy_contact()

    def test_rekey_and_migration_delegate_exact_database_operations(self) -> None:
        """Rekey the current serialization and activate it through the database wrapper."""
        add_contact(self.contacts)
        replacement = cast(MasterKey, cast(object, SimpleNamespace()))
        expected    = self.contacts.serialize()

        self.contacts.rekey_to_temp_db(replacement)
        self.contacts.migrate_to_rekeyed_db()

        self.assertEqual(self.database.rekey_calls, [(replacement, expected)])
        self.assertEqual(self.database.migration_count, 1)
