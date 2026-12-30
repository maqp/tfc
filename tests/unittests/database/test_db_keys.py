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

import queue

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MasterKeyRekeying, MessageKeyContact, MessageKeyUser
from src.common.crypto.pt_ct import MessageAssemblyPacketUserPT
from src.common.entities.assembly_packet import MessageAssemblyPacket, MessageAssemblyPacketUser
from src.common.exceptions import CriticalError, ValidationError
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, DBName, KeyDBMgmt, KeyLength, ProgramID
from src.common.types_compound import KeyStoreMgmt
from src.common.types_custom import BoolReplaceDB
from src.common.utils.encoding import int_to_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.db_keys import is_master_key_update, KeyStore
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key
from tests.utils import TFCTestCase


class MemoryDatabase(TFCEncryptedDatabase):
    """Retain encrypted-database plaintext and maintenance calls in memory."""

    def __init__(self, path: Path) -> None:
        """Create a database that does not yet exist."""
        self.store_calls     : list[BoolReplaceDB]     = []
        self.rekey_arguments : O[tuple[object, bytes]] = None
        self.plaintext       : O[bytes]                = None
        self.database_key    : O[object]               = None

        self._path_to_db = str(path)
        self.migrated    = False
        super().__init__(DBName.KEY_STORE, object.__new__(MasterKey), ProgramID.TX)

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
        """Store plaintext and make the database path present."""
        self.plaintext = data_to_write
        self.store_calls.append(replace)
        Path(self.path_to_db).touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return stored plaintext."""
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
        """Record a rekey request."""
        self.rekey_arguments = new_master_key, data_to_write

    def migrate_to_rekeyed_db(self) -> None:
        """Record migration to a rekeyed database."""
        self.migrated = True

    def set_database_key(self, master_key: MasterKey) -> None:
        """Record the active database master-key provider."""
        self.database_key = master_key


class Profiles:
    """Expose a stable profile snapshot to KeyStore."""

    def __init__(self, profile_ids: tuple[OnionPublicKeyProfile, ...]) -> None:
        """Store profile identities."""
        self.profile_ids = profile_ids

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return local profile identities in database order."""
        return self.profile_ids


class TestKeyStore(TFCTestCase):
    """Test profile-scoped keysets, storage, and maintenance operations."""

    def setUp(self) -> None:
        """Create a two-profile store with small, deterministic partitions."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        user_data_directory = patch('src.database.db_keys.ensure_dir')
        user_data_directory.start()
        self.addCleanup(user_data_directory.stop)
        self.work_profile, self.cypherpunks_profile = (nick_to_profile_pub_key('Work'),
                                                       nick_to_profile_pub_key('Cypherpunks'))

        self.profiles = Profiles((self.work_profile, self.cypherpunks_profile))
        self.settings = cast(Settings, cast(object, SimpleNamespace(program_id=ProgramID.TX,
                                                                      max_number_of_contacts=2)))
        self.replace_active_key = Mock()
        self.master_key = cast(MasterKey, cast(object, SimpleNamespace(replace_active_key=self.replace_active_key)))
        self.database   = MemoryDatabase(Path(self.directory.name) / 'keys')
        self.store      = KeyStore(self.master_key, self.settings, self.profiles, self.database)
        self.alice      = nick_to_contact_pub_key('Alice')
        self.bob        = nick_to_contact_pub_key('Bob')

    def add_keyset(self,
                   contact: OnionPublicKeyContact,
                   profile: O[OnionPublicKeyProfile] = None,
                   ) -> None:
        """Add deterministic directional keys for one contact and profile."""
        owner = self.work_profile if profile is None else profile
        self.store.add_keyset(contact,
                              HeaderKeyUser(    KeyLength.SYMMETRIC_KEY * b'a'),
                              MessageKeyUser(   KeyLength.SYMMETRIC_KEY * b'b'),
                              HeaderKeyContact( KeyLength.SYMMETRIC_KEY * b'c'),
                              MessageKeyContact(KeyLength.SYMMETRIC_KEY * b'd'),
                              owner)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile-Scoped Keysets                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_profile_snapshot_does_not_create_a_database(self) -> None:
        """Leave Receiver's key database absent before its first profile snapshot."""
        database = MemoryDatabase(Path(self.directory.name) / 'empty-keys')
        KeyStore(self.master_key, self.settings, Profiles(()), database)

        self.assertIsNone(database.plaintext)
        self.assertFalse(Path(database.path_to_db).exists())

    def test_live_reader_leaves_a_verified_key_store_write_to_the_writer(self) -> None:
        """Read the previous keysets between the writer's verification and replacement."""
        key = MasterKey.__new__(MasterKey)
        key.replace_active_key(KeyLength.SYMMETRIC_KEY * b'k')
        settings = cast(Settings, cast(object, SimpleNamespace(program_id=ProgramID.RX, max_number_of_contacts=2)))

        with patch('src.database.database.get_working_dir', return_value=self.directory.name):
            database = TFCEncryptedDatabase(DBName.KEY_STORE, key, ProgramID.RX)
            database.store_database(self.store.serialize())
            self.add_keyset(self.alice)
            database.store_database(self.store.serialize(), replace=BoolReplaceDB(False))

            pending    = Path(database.path_to_temp_db)
            ciphertext = pending.read_bytes()
            reader     = KeyStore(key, settings, self.profiles, recover_pending_write=False)
            self.assertFalse(reader.has_keyset(self.alice, self.work_profile))
            self.assertEqual(pending.read_bytes(), ciphertext)

            database.replace_database()
            reader = KeyStore(key, settings, self.profiles, recover_pending_write=False)
            self.assertTrue(reader.has_keyset(self.alice, self.work_profile))
            self.assertFalse(Path(database.path_to_temp_db).exists())

    def test_live_reader_does_not_initialize_missing_key_partitions(self) -> None:
        """Only startup can initialize the key database when profiles already exist."""
        with patch('src.database.database.get_working_dir', return_value=self.directory.name):
            database = TFCEncryptedDatabase(DBName.KEY_STORE, self.master_key, ProgramID.TX)
            with self.assertRaises(FileNotFoundError):
                KeyStore(self.master_key, self.settings, self.profiles, database, recover_pending_write=False)

            self.assertFalse(Path(database.path_to_db).exists())
            self.assertFalse(Path(database.path_to_temp_db).exists())

    def test_verify_rekeyed_database_uses_the_replacement_layout_limit(self) -> None:
        """Authenticate each replacement using its own database size limit."""
        path = Path(f'{ProgramID.TX}_contacts')
        with patch('src.database.db_keys.encrypted_database_size_limit', return_value=123) as size_limit, \
                patch.object(self.database, 'verify_file', create=True, return_value=True) as verify:
            self.assertTrue(self.store.verify_rekeyed_database(path))
        size_limit.assert_called_once_with('contacts', ProgramID.TX)
        verify.assert_called_once_with(str(path), max_bytes=123)

    def test_failed_psk_store_restores_all_receive_keys(self) -> None:
        """Restore the original receive keys when persisting a new PSK fails."""
        self.add_keyset(self.alice)
        key_set = self.store._get_keyset(self.alice, self.work_profile)
        original = key_set.rx_hk, key_set.rx_mk, key_set.rx_rk

        for error in (OSError('write failed'), ValidationError('invalid')):
            with self.subTest(error=error), patch.object(self.store, 'store_keys', side_effect=error):
                with self.assertRaises(type(error)):
                    self.store.add_contact_psk(self.alice, self.work_profile,
                                               HeaderKeyContact(KeyLength.SYMMETRIC_KEY * b'x'),
                                               MessageKeyContact(KeyLength.SYMMETRIC_KEY * b'y'))
            for restored, previous in zip((key_set.rx_hk, key_set.rx_mk, key_set.rx_rk), original):
                self.assertIs(restored, previous)

    def test_same_contact_has_independent_keysets_per_profile(self) -> None:
        """Scope duplicate remote contacts by the local profile identity."""
        self.add_keyset(self.alice)
        self.add_keyset(self.alice, self.cypherpunks_profile)

        self.assertEqual(len(self.store.get_keysets_for_profile(self.work_profile)), 1)
        self.assertEqual(len(self.store.get_keysets_for_profile(self.cypherpunks_profile)), 1)
        self.assertTrue(self.store.has_keyset(self.alice, self.work_profile))
        self.assertTrue(self.store.has_keyset(self.alice, self.cypherpunks_profile))

    def test_replacing_and_removing_keysets_only_affects_the_selected_profile(self) -> None:
        """Replace a matching profile/contact pair and persist only successful removals."""
        self.add_keyset(self.alice)
        self.add_keyset(self.alice, self.cypherpunks_profile)
        stores_before = len(self.database.store_calls)

        self.add_keyset(self.alice)
        self.store.remove_keyset(self.bob,   self.work_profile)
        self.store.remove_keyset(self.alice, self.work_profile)

        self.assertFalse(self.store.has_keyset(self.alice, self.work_profile))
        self.assertTrue(self.store.has_keyset(self.alice,  self.cypherpunks_profile))
        self.assertEqual(len(self.database.store_calls), stores_before + 2)

    def test_psk_identifier_uses_the_selected_profile_and_outgoing_key(self) -> None:
        """Identify the outgoing PSK for the exact contact and profile pair."""
        self.add_keyset(self.alice)
        other_key = MessageKeyUser(KeyLength.SYMMETRIC_KEY * b'e')
        self.store.add_keyset(self.alice,
                              HeaderKeyUser(KeyLength.SYMMETRIC_KEY * b'a'),
                              other_key,
                              HeaderKeyContact.generate_zero_key(),
                              MessageKeyContact.generate_zero_key(),
                              self.cypherpunks_profile)

        self.assertEqual(self.store.get_psk_identifier(self.alice, self.work_profile),
                         MessageKeyUser(KeyLength.SYMMETRIC_KEY * b'b').psk_identifier())
        self.assertEqual(self.store.get_psk_identifier(self.alice, self.cypherpunks_profile),
                         other_key.psk_identifier())
        with self.assertRaises(KeyError):
            self.store.get_psk_identifier(self.bob, self.work_profile)

    def test_rejects_invalid_or_unknown_profile_identities(self) -> None:
        """Require a known typed profile identity at all keyset boundaries."""
        with self.assertRaisesRegex(ValidationError, 'invalid'):
            self.add_keyset(self.alice, cast(OnionPublicKeyProfile, object()))
        with self.assertRaisesRegex(ValidationError, 'not present'):
            self.add_keyset(self.alice, nick_to_profile_pub_key('4Alice'))
        with self.assertRaisesRegex(ValidationError, 'contact public key'):
            self.store.has_rx_mk(cast(OnionPublicKeyContact, object()), self.work_profile)
        with self.assertRaisesRegex(ValidationError, 'profile public key'):
            self.store.has_rx_mk(self.alice, cast(OnionPublicKeyProfile, object()))
        with self.assertRaisesRegex(ValidationError, 'not present'):
            self.store.has_rx_mk(self.alice, nick_to_profile_pub_key('4Alice'))

    def test_pending_psk_is_updated_without_an_unrequested_store(self) -> None:
        """Install a contact PSK and honor the caller's persistence choice."""
        self.store.add_keyset(self.alice,
                              HeaderKeyUser(KeyLength.SYMMETRIC_KEY  * b'a'),
                              MessageKeyUser(KeyLength.SYMMETRIC_KEY * b'b'),
                              HeaderKeyContact.generate_zero_key(),
                              MessageKeyContact.generate_zero_key(),
                              self.work_profile)
        stores_before = len(self.database.store_calls)

        self.store.add_contact_psk(self.alice, self.work_profile,
                                   HeaderKeyContact(KeyLength.SYMMETRIC_KEY * b'c'),
                                   MessageKeyContact(KeyLength.SYMMETRIC_KEY * b'd'), store=False)

        self.assertTrue(self.store.has_rx_mk(self.alice, self.work_profile))
        self.assertEqual(len(self.database.store_calls), stores_before)

        self.store.add_contact_psk(self.alice, self.work_profile,
                                   HeaderKeyContact(KeyLength.SYMMETRIC_KEY  * b'c'),
                                   MessageKeyContact(KeyLength.SYMMETRIC_KEY * b'd'))
        self.assertEqual(len(self.database.store_calls), stores_before + 1)

    def test_cryptographic_operations_use_the_profile_scoped_directional_ratchets(self) -> None:
        """Delegate encryption, headers, and packet catch-up to the selected keyset."""
        self.add_keyset(self.alice)
        key_set = self.store._get_keyset(self.alice, self.work_profile)
        packet  = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))

        tx_header_key, tx_ratchet           = Mock(), Mock()
        rx_header_key, rx_ratchet           = Mock(), Mock()
        next_tx_ratchet, next_rx_ratchet    = Mock(), Mock()
        tx_ratchet.ratchet_plaintext        = Mock()
        tx_ratchet.next_key.return_value    = next_tx_ratchet
        next_tx_ratchet.ratchet_state.value = 5

        next_tx_ratchet.catch_up_and_decrypt.return_value = ('sent plaintext', next_tx_ratchet)

        rx_ratchet.ratchet_state.value = 7

        tx_header_key.auth_and_decrypt.return_value  = SimpleNamespace(pt_bytes=int_to_bytes(8))
        rx_header_key.auth_and_decrypt.return_value  = SimpleNamespace(pt_bytes=int_to_bytes(10))
        rx_ratchet.catch_up_and_decrypt.return_value = ('received plaintext', next_rx_ratchet)
        key_set.tx_hk, key_set.tx_rk = tx_header_key, tx_ratchet
        key_set.rx_hk, key_set.rx_rk = rx_header_key, rx_ratchet

        with patch.object(self.store, 'store_keys') as store_keys:
            encrypted_header, encrypted_packet = self.store.encrypt_and_sign_message(packet, self.alice,
                                                                                       self.work_profile)

            sent_offset     = self.store.auth_and_decrypt_sent_packet_header(      self.alice, self.work_profile, Mock())
            received_offset = self.store.auth_and_decrypt_received_packet_header(  self.alice, self.work_profile, Mock())
            sent            = self.store.auth_and_decrypt_sent_assembly_packet(    self.alice, self.work_profile, Mock())
            received        = self.store.auth_and_decrypt_received_assembly_packet(self.alice, self.work_profile, Mock())

        self.assertEqual(encrypted_header, tx_header_key.encrypt_and_sign.return_value)
        self.assertEqual(encrypted_packet, tx_ratchet.encrypt_and_sign.return_value)

        encrypted_plaintext = tx_ratchet.encrypt_and_sign.call_args.args[0]
        self.assertIs(type(encrypted_plaintext), MessageAssemblyPacketUserPT)
        self.assertEqual(encrypted_plaintext.pt_bytes, packet.raw_bytes)

        tx_header_key.encrypt_and_sign.assert_called_once_with(tx_ratchet.ratchet_plaintext)
        tx_ratchet.next_key           .assert_called_once_with()
        next_tx_ratchet.catch_up_and_decrypt.assert_called_once()
        rx_ratchet     .catch_up_and_decrypt.assert_called_once()

        self.assertIs(key_set.tx_rk, next_tx_ratchet)
        self.assertIs(key_set.rx_rk, next_rx_ratchet)
        self.assertEqual(sent_offset, 3)
        self.assertEqual(received_offset, 3)
        self.assertEqual(sent,     'sent plaintext')
        self.assertEqual(received, 'received plaintext')
        self.assertEqual(store_keys.call_count, 3)

    def test_cryptographic_input_and_header_conversion_failures_are_critical_or_soft_errors(self) -> None:
        """Reject invalid encryption inputs and malformed decrypted ratchet counters."""
        self.add_keyset(self.alice)
        key_set = self.store._get_keyset(self.alice, self.work_profile)
        key_set.tx_hk = Mock(auth_and_decrypt=Mock(return_value=SimpleNamespace(pt_bytes=b'bad')))
        key_set.rx_hk = Mock(auth_and_decrypt=Mock(return_value=SimpleNamespace(pt_bytes=b'bad')))

        with patch('src.database.db_keys.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.store.encrypt_and_sign_message(cast(MessageAssemblyPacket, object()), self.alice, self.work_profile)
            packet = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
            with self.assertRaises(RuntimeError):
                self.store.encrypt_and_sign_message(packet, cast(OnionPublicKeyContact, object()), self.work_profile)
        self.assertEqual(critical_error.call_count, 2)

        with patch('src.database.db_keys.bytes_to_int', side_effect=ValueError):
            self.assert_se('Failed to convert hash ratchet bytes to int.',
                           self.store.auth_and_decrypt_sent_packet_header,     self.alice, self.work_profile, Mock())
            self.assert_se('Failed to convert hash ratchet bytes to int.',
                           self.store.auth_and_decrypt_received_packet_header, self.alice, self.work_profile, Mock())

    def test_malformed_decrypted_header_is_reported_as_soft_error(self) -> None:
        """Convert a malformed authenticated counter into the documented soft failure."""
        self.add_keyset(self.alice)
        key_set       = self.store._get_keyset(self.alice, self.work_profile)
        key_set.tx_hk = Mock(auth_and_decrypt=Mock(return_value=SimpleNamespace(pt_bytes=b'bad')))

        self.assert_se('Failed to convert hash ratchet bytes to int.',
                       self.store.auth_and_decrypt_sent_packet_header, self.alice, self.work_profile, Mock())

    def test_cryptographic_services_reject_missing_directional_keys(self) -> None:
        """Fail closed when a required header or ratchet key is unavailable."""
        self.add_keyset(self.alice)
        key_set = self.store._get_keyset(self.alice, self.work_profile)
        packet = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER
                                           + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))

        lookup_args = (self.alice, self.work_profile, Mock())
        cases = (('tx_hk', 'Missing header encryption key for outgoing packets',  self.store.encrypt_and_sign_message, (packet, self.alice, self.work_profile)),
                 ('tx_rk', 'Missing ratchet encryption key for outgoing packets', self.store.encrypt_and_sign_message, (packet, self.alice, self.work_profile)),
                 ('tx_hk', 'Missing header decryption key for outgoing packets',  self.store.auth_and_decrypt_sent_packet_header,       lookup_args),
                 ('tx_rk', 'Missing ratchet key for outgoing packets',            self.store.auth_and_decrypt_sent_packet_header,       lookup_args),
                 ('rx_hk', 'Missing header decryption key for incoming packets',  self.store.auth_and_decrypt_received_packet_header,   lookup_args),
                 ('rx_rk', 'Missing ratchet key for incoming packets',            self.store.auth_and_decrypt_received_packet_header,   lookup_args),
                 ('tx_rk', 'Missing payload decryption key for outgoing packets', self.store.auth_and_decrypt_sent_assembly_packet,     lookup_args),
                 ('rx_rk', 'Missing payload decryption key for incoming packets', self.store.auth_and_decrypt_received_assembly_packet, lookup_args))

        for attribute, message, operation, arguments in cases:
            with self.subTest(attribute=attribute, operation=operation.__name__):
                original = getattr(key_set, attribute)
                setattr(key_set, attribute, None)
                try:
                    with patch('src.common.exceptions.graceful_exit'):
                        with self.assertRaisesRegex(CriticalError, message):
                            operation(*arguments)
                finally:
                    setattr(key_set, attribute, original)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Storage and Profile Updates                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_address_change_command_preserves_live_keys_ratchets_and_other_profiles(self) -> None:
        """Move the existing keyset index without changing its cryptographic state."""
        self.add_keyset(self.alice)
        self.add_keyset(self.alice, self.cypherpunks_profile)
        key_set = self.store._get_keyset(self.alice, self.work_profile)
        original_keys = key_set.tx_hk, key_set.rx_hk, key_set.tx_rk, key_set.rx_rk
        queues = cast(TxQueue, Mock())
        self.store.manage(queues, (KeyDBMgmt.CHANGE_ACCOUNT, self.work_profile, self.alice, self.bob))

        self.assertIs(self.store._get_keyset(self.bob, self.work_profile), key_set)
        self.assertFalse(self.store.has_keyset(self.alice, self.work_profile))
        self.assertTrue(self.store.has_keyset(self.alice, self.cypherpunks_profile))
        self.assertEqual((key_set.tx_hk, key_set.rx_hk, key_set.tx_rk, key_set.rx_rk), original_keys)
        restored = KeyStore(self.master_key, self.settings, self.profiles, self.database)
        self.assertTrue(restored.has_keyset(self.bob, self.work_profile))
        self.assertFalse(restored.has_keyset(self.alice, self.work_profile))

    def test_address_change_rejects_identical_or_occupied_addresses_without_writing(self) -> None:
        """Keep both existing keysets when replacement would collide with their identity."""
        self.add_keyset(self.alice)
        self.add_keyset(self.bob)
        original = [key_set.serialize() for key_set in self.store.get_keysets_for_profile(self.work_profile)]
        stores   = len(self.database.store_calls)
        for new, message in ((self.alice, 'different contact address'), (self.bob, 'already has a keyset')):
            with self.subTest(new=new), self.assertRaisesRegex(ValidationError, message):
                self.store.change_contact_address(self.work_profile, self.alice, new)
        self.assertEqual([key_set.serialize() for key_set in self.store.get_keysets_for_profile(self.work_profile)], original)
        self.assertEqual(len(self.database.store_calls), stores)

    def test_migration_command_moves_one_live_keyset_and_persists_destination(self) -> None:
        """Promote profile ownership while preserving every directional key and ratchet."""
        self.add_keyset(self.alice)
        self.add_keyset(self.bob)
        key_set = self.store._get_keyset(self.alice, self.work_profile)
        original_keys = key_set.tx_hk, key_set.rx_hk, key_set.tx_rk, key_set.rx_rk
        self.store.manage(cast(TxQueue, Mock()), (KeyDBMgmt.MIGRATE_CONTACT,
                                                self.work_profile, self.cypherpunks_profile, self.alice))
        self.assertIs(self.store._get_keyset(self.alice, self.cypherpunks_profile), key_set)
        self.assertFalse(self.store.has_keyset(self.alice, self.work_profile))
        self.assertTrue(self.store.has_keyset(self.bob, self.work_profile))
        self.assertEqual((key_set.tx_hk, key_set.rx_hk, key_set.tx_rk, key_set.rx_rk), original_keys)
        restored = KeyStore(self.master_key, self.settings, self.profiles, self.database)
        self.assertTrue(restored.has_keyset(self.alice, self.cypherpunks_profile))
        self.assertFalse(restored.has_keyset(self.alice, self.work_profile))

    def test_migration_rejects_invalid_destinations_collisions_and_full_partitions(self) -> None:
        """Reject unsafe moves before changing keyset ownership or writing storage."""
        self.add_keyset(self.alice)
        for target in (self.work_profile, nick_to_profile_pub_key('Unknown')):
            with self.subTest(target=target), self.assertRaisesRegex(ValidationError, 'different known profile'):
                self.store.migrate_contact(self.work_profile, target, self.alice)
        self.add_keyset(self.alice, self.cypherpunks_profile)
        with self.assertRaisesRegex(ValidationError, 'already contains'):
            self.store.migrate_contact(self.work_profile, self.cypherpunks_profile, self.alice)
        self.store.remove_keyset(self.alice, self.cypherpunks_profile)
        self.add_keyset(self.bob, self.cypherpunks_profile)
        self.add_keyset(nick_to_contact_pub_key('Charlie'), self.cypherpunks_profile)
        source_snapshot  = self.store._get_keyset(self.alice, self.work_profile).serialize()
        target_snapshots = [key_set.serialize() for key_set in self.store.get_keysets_for_profile(self.cypherpunks_profile)]
        stores   = len(self.database.store_calls)
        with self.assertRaisesRegex(ValidationError, 'no room'):
            self.store.migrate_contact(self.work_profile, self.cypherpunks_profile, self.alice)
        self.assertEqual(self.store._get_keyset(self.alice, self.work_profile).serialize(), source_snapshot)
        self.assertEqual([key_set.serialize() for key_set in self.store.get_keysets_for_profile(self.cypherpunks_profile)],
                         target_snapshots)
        self.assertEqual(len(self.database.store_calls), stores)

    def test_migration_failed_write_restores_live_keyset_and_original_index(self) -> None:
        """Keep migration retryable after storage or serialization rejects the new layout."""
        self.add_keyset(self.alice)
        key_set  = self.store._get_keyset(self.alice, self.work_profile)
        original = key_set.serialize()
        for failure in (OSError('disk full'), ValidationError('invalid snapshot')):
            with self.subTest(failure=failure), patch.object(self.database, 'store_database', side_effect=failure):
                with self.assertRaises(type(failure)):
                    self.store.migrate_contact(self.work_profile, self.cypherpunks_profile, self.alice)
            self.assertIs(self.store._get_keyset(self.alice, self.work_profile), key_set)
            self.assertEqual(key_set.onion_pub_key_profile, self.work_profile)
            self.assertFalse(self.store.has_keyset(self.alice, self.cypherpunks_profile))
            self.assertEqual(key_set.serialize(), original)

    def test_round_trip_preserves_keysets_and_zero_key_psk_placeholders(self) -> None:
        """Restore both active keys and pending PSK placeholders from padded storage."""
        self.add_keyset(self.alice)
        self.store.add_keyset(self.bob,
                              HeaderKeyUser( KeyLength.SYMMETRIC_KEY * b'a'),
                              MessageKeyUser(KeyLength.SYMMETRIC_KEY * b'b'),
                              HeaderKeyContact.generate_zero_key(),
                              MessageKeyContact.generate_zero_key(),
                              self.cypherpunks_profile)

        restored = KeyStore(self.master_key, self.settings, self.profiles, self.database)

        self.assertTrue(restored.has_rx_mk(self.alice, self.work_profile))
        self.assertFalse(restored.has_rx_mk(self.bob, self.cypherpunks_profile))
        self.assertEqual(len(restored.get_keysets_for_profile(self.work_profile)),        1)
        self.assertEqual(len(restored.get_keysets_for_profile(self.cypherpunks_profile)), 1)

        pending = restored._get_keyset(self.bob, self.cypherpunks_profile)
        self.assertEqual(pending.rx_hk.raw_bytes, bytes(KeyLength.SYMMETRIC_KEY))
        self.assertEqual(pending.rx_mk.raw_bytes, bytes(KeyLength.SYMMETRIC_KEY))
        self.assertIsNone(pending.rx_rk)

    def test_profile_updates_validate_input_and_retain_previous_layout_on_failure(self) -> None:
        """Reject malformed/removing snapshots and roll back failed persistence."""
        self.add_keyset(self.alice)
        with self.assertRaisesRegex(ValidationError, 'invalid identities'):
            self.store.update_profiles((self.work_profile, self.work_profile))
        with self.assertRaisesRegex(ValidationError, 'removed profile'):
            self.store.update_profiles((self.cypherpunks_profile,))

        with patch.object(self.database, 'store_database', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.store.update_profiles((self.work_profile, self.cypherpunks_profile, nick_to_profile_pub_key('4Alice')))

        self.assertEqual(self.store._available_profile_ids(), (self.work_profile, self.cypherpunks_profile))

    def test_database_settings_update_and_unknown_profile_serialization_are_explicit(self) -> None:
        """Repad keys from a scalar limit and reject keysets outside current partitions."""
        stores_before = len(self.database.store_calls)
        size_before = len(self.store.serialize())
        self.store._update_database(100)
        self.assertEqual(len(self.database.store_calls), stores_before + 1)
        self.assertEqual(self.settings.max_number_of_contacts, 100)
        self.assertGreater(len(self.store.serialize()), size_before)

        self.add_keyset(self.alice)
        setattr(self.store, '_KeyStore__profile_pub_keys', (self.cypherpunks_profile,))
        with self.assertRaisesRegex(ValidationError, 'unknown profile'):
            self.store.serialize()

    def test_rejects_malformed_unknown_and_overfull_serialized_partitions(self) -> None:
        """Reject malformed records and attempts to exceed a profile's padded capacity."""
        malformed = MemoryDatabase(Path(self.directory.name) / 'malformed-keys')
        malformed.plaintext = b'x'
        Path(malformed.path_to_db).touch()
        with self.assertRaises(ValidationError):
            KeyStore(self.master_key, self.settings, self.profiles, malformed)

        self.add_keyset(self.alice)
        setattr(self.settings, 'max_number_of_contacts', 0)
        with self.assertRaisesRegex(ValidationError, 'exceeds configured capacity'):
            self.store.serialize()

    def test_rejects_invalid_profile_records_duplicate_identities_and_bad_partitions(self) -> None:
        """Validate every padded record's owner and profile partition count during loading."""
        self.add_keyset(self.alice)
        self.assertIsNotNone(self.database.plaintext)
        plaintext           = cast(bytes, self.database.plaintext)
        record_length       = len(plaintext) // 4
        records             = [plaintext[offset:offset + record_length] for offset in range(0, len(plaintext), record_length)]
        work_owner          = records[0][:56]
        malformed_partition = records[:2] + [work_owner + record[56:] for record in records[2:]]
        unknown_owner       = nick_to_profile_pub_key('4Alice').serialize()

        cases = ((bytes([255]) * 56 + plaintext[56:],                'invalid profile address'),
                 (unknown_owner + plaintext[56:],                    'unknown profile'),
                 (records[0] + records[0] + records[2] + records[3], 'duplicate identity'),
                 (b''.join(malformed_partition),                     'incorrectly padded'))

        for serialized, message in cases:
            database = MemoryDatabase(Path(self.directory.name) / f'{message}-keys')
            database.plaintext = serialized
            Path(database.path_to_db).touch()
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                KeyStore(self.master_key, self.settings, self.profiles, database)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Management and Rekeying                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_key_exchange_stages_under_the_contact_database_migration(self) -> None:
        """Pass the shared migration to storage and restore ordinary writes afterward."""
        database = Mock(spec=TFCEncryptedDatabase, path_to_db=str(Path(self.directory.name) / 'exchange-keys'))
        store    = KeyStore(self.master_key, self.settings, self.profiles, database)

        migration = DatabaseRekeying(self.directory.name, ProgramID.RX, 'a' * 32)
        store.begin_key_exchange(migration)
        store.end_key_exchange()

        database.begin_key_exchange.assert_called_once_with(migration)
        database.end_key_exchange.assert_called_once_with()

    def test_manage_dispatches_supported_commands_and_rejects_unknown_ones(self) -> None:
        """Route management commands to their exact key-store operation."""
        queues = SimpleNamespace(key_mgmt_ack=queue.Queue(), key_store_mgmt=queue.Queue())
        tx_queues = cast(TxQueue, cast(object, queues))
        # Deliberately simplified payloads isolate routing from the mocked operations.
        with patch.object(self.store, 'add_keyset') as add_keyset, \
                patch.object(self.store, 'remove_keyset') as remove_keyset, \
                patch.object(self.store, 'change_master_key') as change_master_key, \
                patch.object(self.store, 'update_master_key') as update_master_key, \
                patch.object(self.store, '_update_database') as update_database, \
                patch.object(self.store, 'update_profiles') as update_profiles:
            self.store.manage(tx_queues, cast(KeyStoreMgmt, cast(object, (KeyDBMgmt.INSERT_ROW, 'insert'))))
            self.store.manage(tx_queues, cast(KeyStoreMgmt, cast(object, (KeyDBMgmt.DELETE_ROW, 'delete'))))
            self.store.manage(tx_queues, (KeyDBMgmt.CONFIRM_SYNC,))
            self.store.manage(tx_queues, (KeyDBMgmt.WAIT_FOR_SYNC,))
            self.store.manage(tx_queues, cast(KeyStoreMgmt, cast(object, (KeyDBMgmt.UPDATE_MASTER_KEY, 'master'))))
            self.store.manage(tx_queues, cast(KeyStoreMgmt, cast(object, (KeyDBMgmt.UPDATE_ROW_COUNT,  'settings'))))
            self.store.manage(tx_queues, cast(KeyStoreMgmt, cast(object, (KeyDBMgmt.UPDATE_PROFILES,   'profiles'))))

        add_keyset.assert_called_once_with('insert')
        remove_keyset.assert_called_once_with('delete')
        self.assertEqual(queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.CONFIRM_SYNC,))
        change_master_key.assert_called_once_with(queues)
        update_master_key.assert_called_once_with('master')
        update_database.assert_called_once_with('settings')
        update_profiles.assert_called_once_with('profiles')
        with self.assertRaises(SystemExit):
            self.store.manage(tx_queues, cast(KeyStoreMgmt, cast(object, ('unknown',))))

    def test_rekey_master_key_update_and_sync_command_use_database_boundaries(self) -> None:
        """Delegate rekeying and replace the active master key after synchronization."""
        self.add_keyset(self.alice)
        new_master_key = MasterKeyRekeying(KeyLength.SYMMETRIC_KEY * b'z')
        queues = SimpleNamespace(key_mgmt_ack   = queue.Queue(),
                                 key_store_mgmt = queue.Queue())
        queues.key_store_mgmt.put((KeyDBMgmt.UPDATE_MASTER_KEY, new_master_key))

        with patch.object(self.store, 'serialize', return_value=b'key-database'):
            self.store.rekey_to_temp_db(cast(MasterKey, object()))
        self.store.migrate_to_rekeyed_db()
        self.store.change_master_key(cast(TxQueue, cast(object, queues)))

        self.assertIsNotNone(self.database.rekey_arguments)
        self.assertEqual(cast(tuple[object, bytes], self.database.rekey_arguments)[1], b'key-database')
        self.assertTrue(self.database.migrated)
        self.replace_active_key.assert_called_once_with(new_master_key.raw_bytes)
        self.assertIs(self.database.database_key, self.master_key)

        self.assertEqual(queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.RELEASE_WAIT,))
        self.assertEqual(queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.UPDATE_MASTER_KEY, new_master_key))

        self.assertTrue(is_master_key_update((KeyDBMgmt.UPDATE_MASTER_KEY, new_master_key)))
        self.assertFalse(is_master_key_update(cast(KeyStoreMgmt, cast(object, (KeyDBMgmt.UPDATE_MASTER_KEY,)))))

    def test_master_key_sync_waits_for_a_valid_update_command(self) -> None:
        """Wait for the backend queue and reject a malformed synchronization command."""
        queues      = SimpleNamespace(key_mgmt_ack=queue.Queue(), key_store_mgmt=queue.Queue())
        tx_queues   = cast(TxQueue, cast(object, queues))
        replacement = MasterKeyRekeying(KeyLength.SYMMETRIC_KEY * b'z')

        with patch('src.database.db_keys.time.sleep', side_effect=lambda _: queues.key_store_mgmt.put(
                (KeyDBMgmt.UPDATE_MASTER_KEY, replacement))):
            self.store.change_master_key(tx_queues)
        self.assertEqual(queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.RELEASE_WAIT,))

        queues.key_store_mgmt.put((KeyDBMgmt.CONFIRM_SYNC,))
        with patch('src.database.db_keys.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.change_master_key(tx_queues)
