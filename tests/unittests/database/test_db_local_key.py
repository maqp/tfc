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

import os
import queue

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.keys.key_set import LocalKeySet
from src.common.crypto.keys.keys_symmetric import HeaderKeyLocal, LocalKeyProtectionKey, MasterKeyRekeying, MessageKeyLocal
from src.common.crypto.pt_ct import CommandAssemblyPacketPT, CommandHeaderPT, PassthroughFilePT
from src.common.entities.assembly_packet import CommandAssemblyPacket
from src.common.entities.confirm_code import ConfirmationCode
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, FieldLength, KeyDBMgmt, KeyLength, LocalKeyDBMgmt, ProgramID
from src.common.types_compound import LocalKeyDBUpsertLocalKeysetTuple, LocalKeyMgmt
from src.common.types_custom import BoolReplaceDB
from src.common.utils.encoding import int_to_bytes
from src.database.db_local_key import LocalKeyDB
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from tests.utils import TFCTestCase


class MemoryDatabase:
    """Keep local-key plaintext and database maintenance calls in memory."""

    def __init__(self, path: Path) -> None:
        """Create an absent database at ``path``."""
        self.migrated         = False
        self.path_to_db       = str(path)
        self.path_to_temp_db  = f'{path}_temp'
        self.path_to_rekey_db = f'{path}.temp'
        self.store_calls     : list[BoolReplaceDB]     = []
        self.plaintext       : O[bytes]                = None
        self.rekey_arguments : O[tuple[object, bytes]] = None
        self.database_key    : O[object]               = None

    def store_database(self, plaintext: bytes, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Store plaintext and make the database path present."""
        self.plaintext = plaintext
        self.store_calls.append(replace)
        Path(self.path_to_db).touch()

    def load_database(self) -> bytes:
        """Return the stored local-key record."""
        return cast(bytes, self.plaintext)

    # Match the database API; this in-memory double does not name migration files.
    # noinspection PyUnusedParameter
    def rekey_to_temp_db(self,
                         master_key   : object,
                         plaintext    : bytes,
                         *,
                         migration_id : O[str] = None,
                         ) -> None:
        """Record a rekey operation."""
        self.rekey_arguments = master_key, plaintext

    def migrate_to_rekeyed_db(self) -> None:
        """Record migration to a rekeyed database."""
        self.migrated = True

    def set_database_key(self, master_key: object) -> None:
        """Record the master-key provider installed after synchronization."""
        self.database_key = master_key


class TestLocalKeyDB(TFCTestCase):
    """Test local key storage, use, replacement, and command encryption."""

    def setUp(self) -> None:
        """Create a local-key database with isolated in-memory storage."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = MemoryDatabase(Path(self.directory.name) / 'local-key')
        self.replace_active_key = Mock()
        self.master_key = cast(MasterKey, cast(object, SimpleNamespace(replace_active_key=self.replace_active_key)))
        self.settings   = cast(Settings,  cast(object, SimpleNamespace(program_id=ProgramID.TX)))
        with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=self.database):
            self.store = LocalKeyDB(self.master_key, self.settings)

    def add_keyset(self) -> None:
        """Install deterministic key material through the public insertion path."""
        self.store.add_local_keyset(HeaderKeyLocal(KeyLength.SYMMETRIC_KEY * b'a'),
                                    MessageKeyLocal(KeyLength.SYMMETRIC_KEY * b'b'),
                                    LKPKHash(FieldLength.LKPK_HASH * b'h'))

    def local_key_set(self) -> LocalKeySet:
        """Return the active local keyset installed through the public API."""
        key_set: LocalKeySet = getattr(self.store, '_LocalKeyDB__local_key_set')
        self.assertIsNotNone(key_set)
        return key_set

    def test_add_load_remove_and_persist_a_local_keyset(self) -> None:
        """Store a fixed-size record, reload it, and remove its database file."""
        self.add_keyset()
        with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=self.database):
            restored = LocalKeyDB(self.master_key, self.settings)

        self.assertTrue(self.store.has_keyset)
        self.assertIsNotNone(self.database.plaintext)
        self.assertEqual(len(cast(bytes, self.database.plaintext)),
                         2 * KeyLength.SYMMETRIC_KEY + FieldLength.ENCODED_INTEGER + FieldLength.LKPK_HASH)
        self.assertEqual(restored.lkpk_hash, self.store.lkpk_hash)

        self.add_keyset()
        self.assertEqual(len(self.database.store_calls), 2)

        self.store.remove_keyset()
        self.assertFalse(self.store.has_keyset)
        self.assertFalse(Path(self.database.path_to_db).exists())

        self.store.remove_keyset()
        self.assertFalse(self.store.has_keyset)

        self.add_keyset()
        Path(self.database.path_to_db).unlink()
        self.store.remove_keyset()
        self.assertFalse(self.store.has_keyset)

    def test_interrupted_first_write_promotes_only_authenticated_fixed_size_records(self) -> None:
        """Recover a valid temporary record and leave invalid or missing records alone."""
        self.add_keyset()
        plaintext = self.database.plaintext

        for result in (FileNotFoundError(), ValueError(), b'short', b'valid', b'forged'):
            with self.subTest(result=result):
                database = Mock(path_to_db=self.database.path_to_db,
                                path_to_temp_db=self.database.path_to_temp_db,
                                max_bytes=5)
                database.load_database.return_value = plaintext
                database.validate_database.return_value = plaintext if result == b'valid' else None
                if isinstance(result, Exception):
                    database.read_database_file.side_effect = result
                else:
                    database.read_database_file.return_value = result

                # os.path exposes platform-specific functions at runtime.
                # noinspection PyUnresolvedReferences
                with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=database), \
                        patch.object(os.path, 'isfile', side_effect=[False, True, result == b'valid']):
                    restored = LocalKeyDB(self.master_key, self.settings)

                self.assertEqual(restored.has_keyset, result == b'valid')
                if result == b'valid':
                    database.replace_database.assert_called_once_with()
                    self.assertEqual(restored.lkpk_hash, self.store.lkpk_hash)
                else:
                    database.replace_database.assert_not_called()

    def test_rejects_empty_or_malformed_local_key_storage(self) -> None:
        """Require a loaded keyset and an exactly sized serialized record."""
        with patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.store_keys()
        self.database.plaintext = b'bad'
        Path(self.database.path_to_db).touch()
        with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=self.database), \
                patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                LocalKeyDB(self.master_key, self.settings)
            packet = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
            with self.assertRaises(RuntimeError):
                self.store.encrypt_and_sign_command(packet)
            with self.assertRaises(RuntimeError):
                self.store.auth_and_decrypt_header(Mock())
            with self.assertRaises(RuntimeError):
                self.store.mark_local_key_as_delivered()

    def test_pending_local_key_is_encrypted_then_promoted_or_discarded(self) -> None:
        """Keep newly generated material pending until delivery is confirmed."""
        local_key_protection_key = LocalKeyProtectionKey(KeyLength.SYMMETRIC_KEY * b'k')

        confirmation = ConfirmationCode(FieldLength.CONFIRM_CODE * b'c')
        encrypted    = self.store.new_local_key(local_key_protection_key, confirmation)
        exported     = local_key_protection_key.auth_and_decrypt(encrypted)

        self.assertEqual(exported.pt_bytes[-FieldLength.CONFIRM_CODE:], confirmation.raw_bytes)
        self.assertFalse(self.store.has_keyset)
        self.store.discard_pending_local_key()
        with patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.mark_local_key_as_delivered()

        self.store.new_local_key(local_key_protection_key, confirmation)
        self.store.mark_local_key_as_delivered()
        self.assertTrue(self.store.has_keyset)
        self.store.discard_pending_local_key()
        self.assertTrue(self.store.has_keyset)

        with patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.new_local_key(cast(LocalKeyProtectionKey, object()), confirmation)
            with self.assertRaises(RuntimeError):
                self.store.new_local_key(local_key_protection_key, cast(ConfirmationCode, object()))

    def test_command_crypto_ratchets_keys_and_converts_header_offset(self) -> None:
        """Use the local ratchet for commands and persist each ratchet advance."""
        self.add_keyset()

        key_set = self.local_key_set()

        header_key, ratchet, next_ratchet = Mock(), Mock(), Mock()
        ratchet.ratchet_plaintext         = Mock(pt_bytes=int_to_bytes(9))
        ratchet.next_key.return_value     = next_ratchet
        next_ratchet.ratchet_state.value  = 6

        next_ratchet.catch_up_and_decrypt.return_value = (Mock(pt_bytes=AsmPacket.C_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)), next_ratchet)
        header_key.auth_and_decrypt.return_value       = Mock(pt_bytes=int_to_bytes(10))
        key_set.header_key, key_set.ratchet_key        = header_key, ratchet

        packet = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))

        header_ciphertext = Mock()
        packet_ciphertext = Mock()

        with patch.object(self.store, 'store_keys') as store_keys:
            encrypted_header, encrypted_packet = self.store.encrypt_and_sign_command(packet)
            offset    = self.store.auth_and_decrypt_header(header_ciphertext)
            decrypted = self.store.auth_and_decrypt_packet(packet_ciphertext, offset)

        self.assertEqual(encrypted_header, header_key.encrypt_and_sign.return_value)
        self.assertEqual(encrypted_packet, ratchet.encrypt_and_sign.return_value)

        encrypted_plaintext = ratchet.encrypt_and_sign.call_args.args[0]
        header_plaintext    = header_key.encrypt_and_sign.call_args.args[0]

        self.assertIs(type(encrypted_plaintext), CommandAssemblyPacketPT)
        self.assertIs(type(header_plaintext),    CommandHeaderPT)
        self.assertEqual(encrypted_plaintext.pt_bytes, packet.raw_bytes)
        self.assertEqual(header_plaintext.pt_bytes, ratchet.ratchet_plaintext.pt_bytes)

        ratchet.next_key                 .assert_called_once_with()
        header_key.auth_and_decrypt      .assert_called_once_with(header_ciphertext)
        next_ratchet.catch_up_and_decrypt.assert_called_once_with(packet_ciphertext, offset=4)

        self.assertIs(key_set.ratchet_key, next_ratchet)
        self.assertEqual(offset, 4)
        self.assertEqual(decrypted, packet)
        self.assertEqual(store_keys.call_count, 2)

    def test_passthrough_file_persists_the_next_ratchet_key_at_both_ends(self) -> None:
        """Persist matching successor keys when the sender encrypts a file and the receiver decrypts it."""
        self.add_keyset()
        initial_record    = self.database.load_database()
        receiver_database = MemoryDatabase(Path(self.directory.name) / 'receiver-local-key')
        receiver_database.store_database(initial_record)
        with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=receiver_database):
            receiver = LocalKeyDB(self.master_key, self.settings)

        plaintext = PassthroughFilePT(b'file.txt\x00file contents')

        header, ciphertext = self.store.encrypt_passthrough_file(plaintext)
        offset    = receiver.auth_and_decrypt_header(header)
        decrypted = receiver.decrypt_passthrough_file(ciphertext, offset)

        self.assertEqual(offset, 0)
        self.assertEqual(decrypted.pt_bytes, plaintext.pt_bytes)
        self.assertEqual(len(self.database.store_calls), 2)
        self.assertEqual(len(receiver_database.store_calls), 2)
        self.assertNotEqual(self.database.load_database(), initial_record)
        self.assertEqual(receiver_database.load_database(), self.database.load_database())

        with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=receiver_database):
            restored_receiver = LocalKeyDB(self.master_key, self.settings)
        next_header, _ = self.store.encrypt_passthrough_file(plaintext)
        self.assertEqual(restored_receiver.auth_and_decrypt_header(next_header), 0)

    def test_crypto_errors_and_management_dispatch_are_explicit(self) -> None:
        """Reject invalid crypto inputs and dispatch each local-key management signal."""
        self.add_keyset()
        key_set            = self.local_key_set()
        key_set.header_key = Mock(auth_and_decrypt=Mock(return_value=Mock(pt_bytes=b'bad')))

        with patch('src.database.db_local_key.bytes_to_int', side_effect=ValueError):
            self.assert_se('Failed to convert harac bytes to int.', self.store.auth_and_decrypt_header, Mock())
        with patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.encrypt_and_sign_command(cast(CommandAssemblyPacket, object()))

        queues = cast(TxQueue, cast(object, SimpleNamespace(local_key_mgmt=queue.Queue(), key_mgmt_ack=queue.Queue())))
        # Deliberately simplified payloads isolate routing from the mocked operations.
        with patch.object(self.store, 'add_local_keyset') as add_local_keyset, \
                patch.object(self.store, 'remove_keyset') as remove_keyset, \
                patch.object(self.store, 'change_master_key') as change_master_key, \
                patch.object(self.store, 'update_master_key') as update_master_key:
            self.store.manage(queues, cast(LocalKeyMgmt, cast(object, (LocalKeyDBMgmt.INSERT_ROW, 'keyset'))))
            self.store.manage(queues, (LocalKeyDBMgmt.DELETE_ROW,))
            self.store.manage(queues, (LocalKeyDBMgmt.WAIT_FOR_SYNC,))
            self.store.manage(queues, cast(LocalKeyMgmt, cast(object, (LocalKeyDBMgmt.UPDATE_MASTER_KEY, 'master'))))

        add_local_keyset .assert_called_once_with('keyset')
        remove_keyset    .assert_called_once_with()
        change_master_key.assert_called_once_with(queues)
        update_master_key.assert_called_once_with('master')

        with patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.manage(queues, cast(LocalKeyMgmt, cast(object, ('unknown',))))

    def test_export_rekey_and_master_key_sync_use_database_boundaries(self) -> None:
        """Export local material and rekey only after receiving a valid replacement."""
        self.add_keyset()

        queues = cast(TxQueue, cast(object, SimpleNamespace(local_key_mgmt=queue.Queue(), key_mgmt_ack=queue.Queue())))
        self.store.export_local_keyset_to_sender_process(queues)

        exported = cast(LocalKeyDBUpsertLocalKeysetTuple, queues.local_key_mgmt.get_nowait())
        self.assertEqual(exported[0], LocalKeyDBMgmt.INSERT_ROW)
        self.assertIs(type(exported[1]), HeaderKeyLocal)
        self.assertIs(type(exported[2]), MessageKeyLocal)
        self.assertIs(type(exported[3]), LKPKHash)

        key_set = self.local_key_set()
        self.assertEqual(exported[1].raw_bytes, key_set.header_key.raw_bytes)
        self.assertEqual(exported[2].raw_bytes, key_set.ratchet_key.raw_bytes)
        self.assertEqual(exported[3], self.store.lkpk_hash)

        replacement = MasterKeyRekeying(KeyLength.SYMMETRIC_KEY * b'z')
        self.store.rekey_to_temp_db(cast(MasterKey, object()))
        self.store.migrate_to_rekeyed_db()
        queues.local_key_mgmt.put((LocalKeyDBMgmt.UPDATE_MASTER_KEY, replacement))
        self.store.change_master_key(queues)

        rekey_arguments = self.database.rekey_arguments
        self.assertIsNotNone(rekey_arguments)

        rekey_arguments = cast(tuple[object, bytes], rekey_arguments)
        self.assertEqual(rekey_arguments[1], self.database.plaintext)
        self.store.rekey_to_temp_db(cast(MasterKey, object()), b'explicit local-key plaintext')

        rekey_arguments = cast(tuple[object, bytes], self.database.rekey_arguments)
        self.assertEqual(rekey_arguments[1], b'explicit local-key plaintext')
        self.assertTrue(self.database.migrated)
        self.replace_active_key.assert_called_once_with(replacement.raw_bytes)
        self.assertIs(self.database.database_key, self.master_key)
        self.assertEqual(queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.RELEASE_WAIT,))
        self.assertEqual(queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.UPDATE_MASTER_KEY, replacement))
        self.assertTrue(LocalKeyDB.is_local_master_key_update((LocalKeyDBMgmt.UPDATE_MASTER_KEY, replacement)))
        self.assertFalse(LocalKeyDB.is_local_master_key_update(
            cast(LocalKeyMgmt, cast(object, (LocalKeyDBMgmt.UPDATE_MASTER_KEY,)))))

        waiting_queues      = cast(TxQueue, cast(object, SimpleNamespace(local_key_mgmt=queue.Queue(), key_mgmt_ack=queue.Queue())))
        delayed_replacement = MasterKeyRekeying(KeyLength.SYMMETRIC_KEY * b'y')

        with patch('src.database.db_local_key.time.sleep', side_effect=lambda _: waiting_queues.local_key_mgmt.put(
                (LocalKeyDBMgmt.UPDATE_MASTER_KEY, delayed_replacement))):
            self.store.change_master_key(waiting_queues)
        self.assertEqual(waiting_queues.key_mgmt_ack.get_nowait(), (KeyDBMgmt.RELEASE_WAIT,))

        invalid_queues = cast(TxQueue, cast(object, SimpleNamespace(local_key_mgmt=queue.Queue(), key_mgmt_ack=queue.Queue())))
        invalid_queues.local_key_mgmt.put((LocalKeyDBMgmt.WAIT_FOR_SYNC,))
        with patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.change_master_key(invalid_queues)

    def test_local_key_constructor_failure_and_malformed_header_are_reported(self) -> None:
        """Reject a missing pending key and translate malformed ratchet counters."""
        local_key_protection_key = LocalKeyProtectionKey(KeyLength.SYMMETRIC_KEY * b'k')

        confirmation = ConfirmationCode(FieldLength.CONFIRM_CODE * b'c')
        with patch('src.database.db_local_key.LocalKeySet', return_value=None), \
                patch('src.database.db_local_key.CriticalError', side_effect=RuntimeError) as critical_error:
            with self.assertRaises(RuntimeError):
                self.store.new_local_key(local_key_protection_key, confirmation)
        critical_error.assert_called_once_with('The pending local key is missing.')

    def test_malformed_decrypted_header_is_reported_as_soft_error(self) -> None:
        """Convert a malformed authenticated counter into the documented soft failure."""
        self.add_keyset()
        key_set = self.local_key_set()
        key_set.header_key = Mock(auth_and_decrypt=Mock(return_value=Mock(pt_bytes=b'bad')))

        self.assert_se('Failed to convert harac bytes to int.', self.store.auth_and_decrypt_header, Mock())
