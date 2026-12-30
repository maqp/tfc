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
from typing import cast
from unittest.mock import patch

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.nick import Nick
from src.common.statics import FileReceptionMode, CryptoVarLength, DBName, KexStatus, KeyLength, ProgramID
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.database import TFCEncryptedDatabase
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_masterkey import MasterKey
from src.database.db_onion import ProfileList
from src.database.db_settings import Settings
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class Profiles:
    """Provide stable profile identities without involving profile storage."""

    def __init__(self) -> None:
        """Create two profiles with Work selected initially."""
        self.work = nick_to_profile_pub_key('Work')
        self.personal = nick_to_profile_pub_key('Personal')
        self.active_profile_pub_key = self.work

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return both profile identities in stable order."""
        return self.work, self.personal


class TestProfiledDatabaseStorage(unittest.TestCase):
    """Exercise collection persistence through real authenticated database files."""

    def setUp(self) -> None:
        """Keep every encrypted file inside a test-specific working directory."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        working_dir = patch('src.database.database.get_working_dir', return_value=self.directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)
        extra_directory = patch('src.database.db_keys.ensure_dir')
        extra_directory.start()
        self.addCleanup(extra_directory.stop)

        self.master_key = MasterKey.__new__(MasterKey)
        self.master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        self.profile_source = Profiles()
        self.profiles = cast(ProfileList, cast(object, self.profile_source))
        self.settings = cast(Settings, cast(object, SimpleNamespace(
            program_id=ProgramID.TX, max_number_of_contacts=2,
            max_number_of_groups=2, max_number_of_group_members=2,
            new_message_notify_preview=True,
            respect_whisper_msg_by_default=True, respect_self_destruct_msg_by_default=True,
            del_msg_on_request=True)))
        self.remote = nick_to_contact_pub_key('Charlie')
        self.contacts = ContactList(self.master_key, self.settings, self.profiles)
        self.groups = GroupList(self.master_key, self.settings, self.contacts, self.profiles)
        self.keys = KeyStore(self.master_key, self.settings, self.profile_source)

    def add_contact(self, owner: OnionPublicKeyProfile, nick: str = 'Charlie', enabled: bool = True) -> None:
        """Persist a contact with explicit preferences and deterministic fingerprints."""
        self.contacts.add_contact(self.remote, Nick(nick), FingerprintUser(b't' * 32), FingerprintContact(b'r' * 32),
                                  KexStatus.PUB_KEY_UNVERIFIED_TOFU, BoolLogMessages(enabled),
                                  (FileReceptionMode.ACCEPT_AUTOMATICALLY if enabled else FileReceptionMode.REJECT_AUTOMATICALLY), BoolShowNotifications(enabled), owner)

    def assert_encrypted_snapshot(self, database_name: DBName, plaintext: bytes) -> None:
        """Check ciphertext size and independent decryption of the actual stored snapshot."""
        database = TFCEncryptedDatabase(database_name, self.master_key, ProgramID.TX)
        ciphertext = Path(database.path_to_db).read_bytes()
        self.assertEqual(len(ciphertext), len(plaintext) + KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG)
        self.assertEqual(self.master_key.auth_and_decrypt(ciphertext), plaintext)

    def test_contact_replacement_preserves_preferences_after_encrypted_reload(self) -> None:
        """Refresh one contact's identity without resetting preferences or changing the other profile."""
        work, personal = self.profile_source.profile_pub_keys()
        self.add_contact(work, enabled=False)
        self.add_contact(personal, 'Personal Charlie')
        self.add_contact(work, 'Charlie renewed')
        self.assert_encrypted_snapshot(DBName.CONTACTS, self.contacts.serialize())

        restored = ContactList(self.master_key, self.settings, self.profiles)
        contact = restored.get_contact_by_pub_key(self.remote, work)
        self.assertEqual(contact.nick, Nick('Charlie renewed'))
        self.assertFalse(contact.log_messages)
        self.assertFalse(contact.file_reception)
        self.assertFalse(contact.notifications)
        self.assertEqual(restored.get_contact_by_pub_key(self.remote, personal).nick, Nick('Personal Charlie'))
        self.assertEqual(restored.serialize(), self.contacts.serialize())

    def test_group_reload_permanently_prunes_a_deleted_contact_only_from_its_profile(self) -> None:
        """Rewrite stale membership while retaining the same remote account in another profile."""
        group_id = GroupID(b'\x01\x02\x03\x04')
        for owner in self.profile_source.profile_pub_keys():
            self.add_contact(owner)
            member = self.contacts.get_contact_by_pub_key(self.remote, owner)
            self.groups.add_group(GroupName('Friends'), group_id, BoolLogMessages(True),
                                  BoolShowNotifications(False), [member], owner)
        self.assert_encrypted_snapshot(DBName.GROUPS, self.groups.serialize())
        self.contacts.remove_contact(self.remote, self.profile_source.work)

        contacts = ContactList(self.master_key, self.settings, self.profiles)
        groups = GroupList(self.master_key, self.settings, contacts, self.profiles)
        self.assertEqual(len(groups.get_group_by_id(group_id, self.profile_source.work)), 0)
        personal = groups.get_group_by_id(group_id, self.profile_source.personal)
        self.assertEqual(personal.get_list_of_member_pub_keys(), [self.remote])
        self.assertTrue(personal.log_messages)
        self.assertFalse(personal.notifications)
        self.assert_encrypted_snapshot(DBName.GROUPS, groups.serialize())
        reloaded = GroupList(self.master_key, self.settings, contacts, self.profiles)
        self.assertEqual(reloaded.serialize(), groups.serialize())

    def test_key_reload_preserves_advanced_ratchets_and_unchanged_header_keys(self) -> None:
        """Persist each direction's next usable key and counter without changing static keys."""
        owner = self.profile_source.work
        self.keys.add_keyset(self.remote, HeaderKeyUser(b'a' * 32), MessageKeyUser(b'b' * 32),
                             HeaderKeyContact(b'c' * 32), MessageKeyContact(b'd' * 32), owner)
        keyset = self.keys.get_keysets_for_profile(owner)[0]
        keyset.tx_rk = keyset.tx_rk.next_key()
        keyset.rx_rk = keyset.rx_rk.next_key().next_key()
        self.keys.store_keys()
        database = TFCEncryptedDatabase(DBName.KEY_STORE, self.master_key, ProgramID.TX)
        self.assertEqual(Path(database.path_to_db).stat().st_size,
                         len(self.keys.serialize()) + KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG)

        restored = KeyStore(self.master_key, self.settings, self.profile_source)
        restored_keys = restored.get_keysets_for_profile(owner)[0]
        self.assertEqual(restored_keys.tx_rk.ratchet_state.value, 1)
        self.assertEqual(restored_keys.rx_rk.ratchet_state.value, 2)
        self.assertEqual(restored_keys.tx_rk.raw_bytes, keyset.tx_rk.raw_bytes)
        self.assertEqual(restored_keys.rx_rk.raw_bytes, keyset.rx_rk.raw_bytes)
        self.assertEqual(restored_keys.tx_hk.raw_bytes, b'a' * 32)
        self.assertEqual(restored_keys.rx_hk.raw_bytes, b'c' * 32)
        # Dummy key records are freshly randomized on each serialization.
        self.assertEqual(restored_keys.serialize(), keyset.serialize())

    def test_each_collection_rejects_same_length_ciphertext_corruption(self) -> None:
        """Reject a changed authentication tag before exposing contacts, groups, or keys."""
        loaders = ((DBName.CONTACTS, lambda: ContactList(self.master_key, self.settings, self.profiles)),
                   (DBName.GROUPS, lambda: GroupList(self.master_key, self.settings, self.contacts, self.profiles)),
                   (DBName.KEY_STORE, lambda: KeyStore(self.master_key, self.settings, self.profile_source)))
        for database_name, load in loaders:
            with self.subTest(database=database_name):
                database = TFCEncryptedDatabase(database_name, self.master_key, ProgramID.TX)
                path = Path(database.path_to_db)
                ciphertext = bytearray(path.read_bytes())
                ciphertext[-1] ^= 1
                path.write_bytes(ciphertext)
                with self.assertRaises(SystemExit):
                    load()
