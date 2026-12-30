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
import unittest

from contextlib import nullcontext
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, mock_open, patch

from src.common.crypto.algorithms.padding import byte_padding
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.assembly_packet import AssemblyPacket
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.message_revision import MessageRevision
from src.common.entities.payload import MessagePayload
from src.common.entities.window_name import WindowName
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import (
    AsmPacket,
    CompoundFieldLength,
    CryptoVarLength,
    FieldLength,
    KeyLength,
    MessageFlags,
    MessageHeader,
    Origin,
    ProgramID,
    SpecialHandle,
    TrafficMaskingData,
    WindowType,
)
from src.common.types_custom import BoolExportLog, BoolIsWhisperedMessage, BoolRekeyDB, BytesMessage, BytesMessageID, BytesMsgDeleteAt, BytesMsgTimestamp, IntMsgToLoad
from src.common.utils.encoding import int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_logs import MessageLog, MessageLogDict
from src.database.db_masterkey import MasterKey
from src.gui.receiver.backend_and_state.window_state import Message, SystemMessage
from tests.factories import create_contact


def unchecked(value: object) -> Any:
    """Return a deliberate test double without static narrowing."""
    return value


class FakeMasterKey:
    """Provide length-faithful reversible encryption for flat-file tests."""

    @staticmethod
    def encrypt_and_sign(plaintext: bytes, **_kwargs: object) -> bytes:
        """Add nonce and tag lengths used by a real encrypted log record."""
        return b'n' * KeyLength.XCHACHA20_NONCE + plaintext + b't' * CryptoVarLength.POLY1305_TAG

    @staticmethod
    def auth_and_decrypt(ciphertext: bytes, **_kwargs: object) -> bytes:
        """Remove the test nonce and tag."""
        return ciphertext[KeyLength.XCHACHA20_NONCE:-CryptoVarLength.POLY1305_TAG]


class _CriticalError(Exception):
    """Replace production's process-exiting critical error in recovery tests."""


def profile(seed: int) -> OnionPublicKeyProfile:
    """Create a stable profile identity from a test seed."""
    return OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(bytes([seed]) * 32))


def contact(seed: int) -> OnionPublicKeyContact:
    """Create a stable remote-contact identity from a test seed."""
    key = OnionServicePrivateKey(bytes([seed]) * 32)
    return OnionPublicKeyContact(key.onion_pub_key.ed_25519_pub_key)


class TestMessageLog(unittest.TestCase):
    """Test flat-file storage, profile scope, and log-message reconstruction."""

    def setUp(self) -> None:
        """Create a message log in an isolated working directory."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        working_directory = patch('src.database.db_logs.get_working_dir', return_value=self.directory.name)
        working_directory.start()
        self.addCleanup(working_directory.stop)
        os.makedirs(os.path.join(self.directory.name, 'user_data'))
        user_data_directory = patch('src.database.db_logs.ensure_dir')
        user_data_directory.start()
        self.addCleanup(user_data_directory.stop)
        settings = SimpleNamespace(db_prefix='unit', program_id=ProgramID.RX, program_name='TFC')
        self.message_log = MessageLog(unchecked(FakeMasterKey()), unchecked(settings))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Flat-File Database Storage                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initialization_append_iteration_and_record_length(self) -> None:
        """Create an empty database and append profile-bound fixed-size records."""
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        owner, remote = profile(1), contact(2)

        self.assertEqual(self.message_log.database_name, 'unit_message_log')
        self.assertEqual(list(self.message_log), [])
        reopened = MessageLog(self.message_log.master_key, self.message_log.settings)
        self.assertEqual(list(reopened), [])
        MessageLog.write_log_entry(packet, owner, remote, self.message_log, Origin.USER, datetime(2026, 1, 2, 3, 4, 5))

        entries = list(self.message_log)
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0].startswith(owner.public_bytes_raw + remote.public_bytes_raw))
        self.assertEqual(len(entries[0]), CompoundFieldLength.LOG_ENTRY)
        self.assertEqual(self.message_log.ciphertext_length, CompoundFieldLength.ENC_LOG_ENTRY)

    def test_rejects_bad_record_sizes_and_recovers_or_discards_temp_files(self) -> None:
        """Require fixed ciphertext records and promote only verifiable temp databases."""
        with patch('src.database.db_logs.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.message_log.insert_log_entry(b'invalid')

        self.message_log._write_file(self.message_log.path_to_temp_db, b'broken')
        with patch('src.database.db_logs.CriticalError', _CriticalError):
            self.message_log.check_for_temp_database()
        self.assertFalse(os.path.exists(self.message_log.path_to_temp_db))

        plaintext = b'x' * CompoundFieldLength.LOG_ENTRY
        self.message_log._store_entries(self.message_log.path_to_temp_db, [plaintext], self.message_log.master_key)
        self.message_log.check_for_temp_database()
        self.assertEqual(list(self.message_log), [plaintext])

        self.message_log._write_file(self.message_log.path_to_db, b'partial')
        with patch('src.database.db_logs.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                list(self.message_log._iter_ciphertext_entries(self.message_log.path_to_db))

    def test_write_log_entry_validates_profile_contact_boundaries(self) -> None:
        """Reject untyped identities before serializing a log record."""
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        with patch('src.database.db_logs.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                MessageLog.write_log_entry(packet, object(), contact(3), self.message_log, Origin.USER)  # type: ignore[arg-type]
            with self.assertRaises(RuntimeError):
                MessageLog.write_log_entry(packet, profile(3), object(), self.message_log, Origin.USER)  # type: ignore[arg-type]

    def test_write_log_entry_rejects_packet_with_incorrect_serialized_length(self) -> None:
        """Reject packets that cannot form a fixed-size encrypted record."""
        packet = unchecked(SimpleNamespace(raw_bytes=b'x' * (CompoundFieldLength.ASSEMBLY_PACKET_PT + 1)))

        with patch('src.database.db_logs.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                MessageLog.write_log_entry(packet, profile(3), contact(4), self.message_log, Origin.USER)

    def test_file_verification_and_existence_checks_reject_missing_and_tampered_files(self) -> None:
        """Accept complete authenticated records and reject unavailable or corrupt databases."""
        plaintext = b'x' * CompoundFieldLength.LOG_ENTRY
        self.message_log._store_entries(self.message_log.path_to_temp_db, [plaintext], self.message_log.master_key)

        self.assertTrue(self.message_log.verify_file(self.message_log.path_to_temp_db))
        self.assertFalse(self.message_log.verify_file(f'{self.directory.name}/missing'))
        self.message_log._write_file(self.message_log.path_to_temp_db, b'partial')
        with patch('src.database.db_logs.CriticalError', _CriticalError):
            self.assertFalse(self.message_log.verify_file(self.message_log.path_to_temp_db))
        os.remove(self.message_log.path_to_db)
        with self.assertRaisesRegex(SoftError, 'No log database available'):
            MessageLog.check_log_file_exists(self.message_log.path_to_db)

    def test_real_encrypted_log_recovery_rejects_a_corrupt_record_between_valid_records(self) -> None:
        """Verify every pending entry before replacing the active log, preserving entry order."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        log = MessageLog(master_key, self.message_log.settings)
        original = [byte * CompoundFieldLength.LOG_ENTRY for byte in (b'a', b'b', b'c')]
        pending = [byte * CompoundFieldLength.LOG_ENTRY for byte in (b'd', b'e', b'f')]
        for entry in original:
            log.insert_log_entry(entry)
        self.assertEqual(list(log), original)

        log._store_entries(log.path_to_temp_db, pending, master_key)
        path = Path(log.path_to_temp_db)
        damaged = bytearray(path.read_bytes())
        damaged[2 * log.ciphertext_length - 1] ^= 1
        path.write_bytes(damaged)
        self.assertFalse(log.verify_file(str(path)))

        restored = MessageLog(master_key, log.settings)
        self.assertEqual(list(restored), original)
        self.assertFalse(path.exists())

        restored._store_entries(restored.path_to_temp_db, pending, master_key)
        self.assertEqual(list(MessageLog(master_key, log.settings)), pending)
        self.assertFalse(path.exists())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Message Self-Destruction                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_write_log_entry_preserves_queued_timestamp_and_deletion_deadline(self) -> None:
        """Store delivery metadata verbatim without generating another timestamp."""
        packet    = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        owner     = profile(1)
        remote    = contact(2)
        timestamp = BytesMsgTimestamp(b'\x78\x56\x34\x12')
        for origin, seconds in ((Origin.USER, 2 ** 64 - 1), (Origin.CONTACT, 0)):
            with self.subTest(origin=origin, seconds=seconds):
                deadline = BytesMsgDeleteAt(int_to_bytes(seconds))
                with patch('src.database.db_logs.time.time', side_effect=AssertionError('Timestamp regenerated')):
                    MessageLog.write_log_entry(packet, owner, remote, self.message_log, origin,
                                               timestamp=datetime(2026, 1, 1),
                                               timestamp_bytes=timestamp, delete_at=deadline)
                entry = list(self.message_log)[-1]
                self.assertEqual(entry, owner.public_bytes_raw + remote.public_bytes_raw
                                 + timestamp + deadline + origin.value + packet.raw_bytes)
                self.assertEqual(MessageLog.get_delete_at(entry), seconds)

    def test_pruning_reloads_deadlines_and_preserves_survivor_ciphertext_and_order(self) -> None:
        """Remove due records across profiles and origins without reencrypting survivors."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        log = MessageLog(master_key, self.message_log.settings)
        deadlines = (0, 1010, 999, 1000, 1020, 1010, 0)
        for index, seconds in enumerate(deadlines):
            deadline = BytesMsgDeleteAt(int_to_bytes(seconds))
            payload  = MessagePayload.from_bytes(BytesMessage(bytes(9) + bytes(MessageHeader.PRIVATE_MESSAGE)
                                                             + deadline + f'entry {index}'.encode()))
            for packet in payload:
                MessageLog.write_log_entry(packet, profile(1 + index % 2), contact(3 + index % 2), log,
                                           Origin.USER if index % 2 else Origin.CONTACT,
                                           timestamp_bytes=BytesMsgTimestamp(bytes(4)), delete_at=deadline)

        path       = Path(log.path_to_db)
        ciphertext = path.read_bytes()
        records    = [ciphertext[offset:offset + log.ciphertext_length]
                      for offset in range(0, len(ciphertext), log.ciphertext_length)]
        self.assertEqual(len(records), len(deadlines))
        schedule = ((1000, [0, 1, 4, 5, 6]),
                    (1009, [0, 1, 4, 5, 6]),
                    (1010, [0, 4, 6]),
                    (1020, [0, 6]),
                    (2000, [0, 6]))
        with patch.object(master_key, 'encrypt_and_sign', wraps=master_key.encrypt_and_sign) as encrypt:
            for now, survivors in schedule:
                with self.subTest(now=now), patch('src.database.db_logs.time.time', return_value=now):
                    with patch.object(log, '_iter_ciphertext_entries', wraps=log._iter_ciphertext_entries) as scan:
                        log.prune_expired_entries()
                        if now in (1009, 2000):
                            scan.assert_not_called()
                        else:
                            scan.assert_called_with(log.path_to_db)
                    self.assertEqual(path.read_bytes(), b''.join(records[index] for index in survivors))
                    self.assertFalse(Path(log.path_to_prune_db).exists())
            encrypt.assert_not_called()

    def test_empty_and_untimed_logs_are_scanned_once_without_rewriting(self) -> None:
        """Cache the absence of deadlines while retaining records with an OFF timer."""
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        for populated in (False, True):
            with self.subTest(populated=populated):
                if populated:
                    MessageLog.write_log_entry(packet, profile(1), contact(2), self.message_log, Origin.CONTACT)
                log = MessageLog(self.message_log.master_key, self.message_log.settings)
                original = Path(log.path_to_db).read_bytes()
                with patch('src.database.db_logs.os.replace') as replace, \
                        patch.object(MessageLog, '_iter_ciphertext_entries', wraps=log._iter_ciphertext_entries) as scan:
                    with patch('src.database.db_logs.time.time', return_value=1000):
                        log.prune_expired_entries()
                    scan.assert_called_once_with(log.path_to_db)
                    scan.reset_mock()
                    with patch('src.database.db_logs.time.time', return_value=2000):
                        log.prune_expired_entries()
                    scan.assert_not_called()
                    replace.assert_not_called()
                self.assertEqual(Path(log.path_to_db).read_bytes(), original)
                self.assertFalse(Path(log.path_to_prune_db).exists())

    def test_new_records_advance_cached_deadline_only_when_they_expire_earlier(self) -> None:
        """Schedule the first timed append and retain later, equal, and untimed entries."""
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        with patch('src.database.db_logs.time.time', return_value=1000):
            self.message_log.prune_expired_entries()
        for seconds in (1200, 0, 1100, 1300, 1100):
            MessageLog.write_log_entry(packet, profile(1), contact(2), self.message_log, Origin.USER,
                                       timestamp_bytes=BytesMsgTimestamp(bytes(4)),
                                       delete_at=BytesMsgDeleteAt(int_to_bytes(seconds)))

        path     = Path(self.message_log.path_to_db)
        original = path.read_bytes()
        with patch('src.database.db_logs.time.time', return_value=1099), \
                patch.object(self.message_log, '_iter_ciphertext_entries',
                             wraps=self.message_log._iter_ciphertext_entries) as scan:
            self.message_log.prune_expired_entries()
            scan.assert_not_called()
        self.assertEqual(path.read_bytes(), original)
        with patch('src.database.db_logs.time.time', return_value=1100):
            self.message_log.prune_expired_entries()
        self.assertEqual([MessageLog.get_delete_at(entry) for entry in self.message_log], [1200, 0, 1300])

    def test_failed_prune_keeps_active_log_and_remains_retryable(self) -> None:
        """Keep the original database when flushing or replacing its rewrite fails."""
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        for seconds in (1100, 1000):
            MessageLog.write_log_entry(packet, profile(1), contact(2), self.message_log, Origin.USER,
                                       timestamp_bytes=BytesMsgTimestamp(bytes(4)),
                                       delete_at=BytesMsgDeleteAt(int_to_bytes(seconds)))
        entries  = list(self.message_log)
        path     = Path(self.message_log.path_to_db)
        original = path.read_bytes()
        for operation in ('fsync', 'replace'):
            with self.subTest(operation=operation):
                self.message_log._write_file(str(path), original)
                self.message_log.refresh_deletion_deadline()
                failure = OSError(f'Cannot {operation} log')
                with patch('src.database.db_logs.time.time', return_value=1000), \
                        patch.object(os, operation, side_effect=failure):
                    with self.assertRaises(OSError) as raised:
                        self.message_log.prune_expired_entries()
                self.assertIs(raised.exception, failure)
                self.assertEqual(path.read_bytes(), original)
                self.assertTrue(Path(self.message_log.path_to_prune_db).exists())

                reopened = MessageLog(self.message_log.master_key, self.message_log.settings)
                self.assertEqual(list(reopened), entries)
                self.assertEqual(path.read_bytes(), original)
                with patch('src.database.db_logs.time.time', return_value=1000):
                    self.message_log.prune_expired_entries()
                self.assertEqual(list(self.message_log), entries[:1])
                self.assertFalse(Path(self.message_log.path_to_prune_db).exists())

    def test_prune_authentication_failure_never_promotes_partial_survivors(self) -> None:
        """Authenticate every record before replacing the active encrypted log."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        log    = MessageLog(master_key, self.message_log.settings)
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        for seconds in (1100, 1000, 1200):
            MessageLog.write_log_entry(packet, profile(1), contact(2), log, Origin.USER,
                                       timestamp_bytes=BytesMsgTimestamp(bytes(4)),
                                       delete_at=BytesMsgDeleteAt(int_to_bytes(seconds)))
        log.refresh_deletion_deadline()
        path  = Path(log.path_to_db)
        valid = path.read_bytes()
        damaged = bytearray(valid)
        damaged[-1] ^= 1
        path.write_bytes(damaged)

        with patch('src.database.db_logs.time.time', return_value=1000):
            with self.assertRaises(SystemExit) as raised:
                log.prune_expired_entries()
        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(path.read_bytes(), bytes(damaged))
        self.assertEqual(Path(log.path_to_prune_db).read_bytes(), valid[:log.ciphertext_length])
        reopened = MessageLog(master_key, log.settings)
        self.assertEqual(Path(reopened.path_to_db).read_bytes(), bytes(damaged))

        path.write_bytes(valid)
        with patch('src.database.db_logs.time.time', return_value=1000):
            log.prune_expired_entries()
        self.assertEqual(path.read_bytes(), valid[:log.ciphertext_length] + valid[2 * log.ciphertext_length:])
        self.assertFalse(Path(log.path_to_prune_db).exists())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Message Deletion                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_private_deletion_removes_all_fragments_and_revisions_within_author_scope(self) -> None:
        """Remove one author's revisions while retaining other identities and messages."""
        owner, remote = profile(1), contact(2)
        message_id = BytesMessageID(b'i' * FieldLength.MESSAGE_ID)
        long_text = b''.join(hashlib.sha256(index.to_bytes(2)).digest() for index in range(32))
        original = bytes([0]) + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8) + long_text
        revision = bytes([MessageFlags.EDIT_MESSAGE]) + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Edited'
        unrelated_id = bytes([0]) + b'j' * FieldLength.MESSAGE_ID + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Other'
        group_message = bytes([0]) + message_id + MessageHeader.GROUP_MESSAGE + bytes(8) + b'g' * FieldLength.GROUP_ID
        cases = ((owner, remote, Origin.USER, original, True),
                 (owner, remote, Origin.USER, revision, True),
                 (profile(3), remote, Origin.USER, original, False),
                 (owner, contact(4), Origin.USER, original, False),
                 (owner, remote, Origin.CONTACT, original, False),
                 (owner, remote, Origin.USER, unrelated_id, False),
                 (owner, remote, Origin.USER, group_message, False))
        retained: list[bytes] = []
        for stored_owner, stored_remote, origin, message, remove in cases:
            packets = list(MessagePayload.from_bytes(BytesMessage(message)))
            if message == original:
                self.assertGreater(len(packets), 1)
            for assembly in packets:
                MessageLog.write_log_entry(assembly, stored_owner, stored_remote, self.message_log, origin,
                                           timestamp_bytes=BytesMsgTimestamp(bytes(4)),
                                           delete_at=BytesMsgDeleteAt(int_to_bytes(500)))
                if not remove:
                    retained.append(list(self.message_log)[-1])

        self.message_log.remove_message_logs(owner, remote, Origin.USER, message_id, MessageHeader.PRIVATE_MESSAGE)

        self.assertEqual(list(self.message_log), retained)
        self.assertEqual(list(MessageLog(self.message_log.master_key, self.message_log.settings)), retained)
        self.assertEqual(self.message_log._next_delete_at, 500)
        self.assertFalse(Path(self.message_log.path_to_temp_db).exists())

    def test_group_deletion_limits_incoming_author_and_removes_all_outgoing_copies(self) -> None:
        """Keep other groups and remove fanout copies only for outgoing deletions."""
        owner, remote = profile(1), contact(2)
        message_id = BytesMessageID(b'i' * FieldLength.MESSAGE_ID)
        group_id = b'g' * FieldLength.GROUP_ID
        for origin in (Origin.USER, Origin.CONTACT):
            with self.subTest(origin=origin):
                self.message_log._store_entries(self.message_log.path_to_db, [], self.message_log.master_key)
                retained: list[bytes] = []
                for sender, group in ((remote, group_id), (contact(3), group_id), (remote, b'h' * FieldLength.GROUP_ID)):
                    message = BytesMessage(bytes([0]) + message_id + MessageHeader.GROUP_MESSAGE + bytes(8)
                                           + group + b'Message')
                    for assembly in MessagePayload.from_bytes(message):
                        MessageLog.write_log_entry(assembly, owner, sender, self.message_log, origin)
                        if group != group_id or (origin == Origin.CONTACT and sender != remote):
                            retained.append(list(self.message_log)[-1])

                self.message_log.remove_message_logs(owner, remote, origin, message_id,
                                                     MessageHeader.GROUP_MESSAGE, group_id)

                self.assertEqual(list(self.message_log), retained)

    def test_deletion_retains_malformed_and_incomplete_packets_and_recovers_assembly(self) -> None:
        """Retain invalid records while deleting a complete message after discarded fragments."""
        owner, remote = profile(1), contact(2)
        message_id = BytesMessageID(b'i' * FieldLength.MESSAGE_ID)
        message = BytesMessage(bytes([0]) + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Delete')
        valid_packet = next(iter(MessagePayload.from_bytes(message))).raw_bytes
        long_message = BytesMessage(bytes([0]) + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8)
                                    + b''.join(hashlib.sha256(index.to_bytes(2)).digest() for index in range(32)))
        first_packet = next(iter(MessagePayload.from_bytes(long_message))).raw_bytes
        packets = (first_packet,
                   AsmPacket.M_C_HEADER + bytes(CryptoVarLength.PADDING),
                   b'?' + bytes(CryptoVarLength.PADDING),
                   AsmPacket.M_S_HEADER + byte_padding(b'not compressed'),
                   valid_packet,
                   first_packet)
        prefix = owner.public_bytes_raw + remote.public_bytes_raw
        for assembly in packets:
            self.message_log.insert_log_entry(prefix + bytes(FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                                              + Origin.USER + assembly)
        entries = list(self.message_log)

        with patch('src.common.entities.assembly_packet.CriticalError', _CriticalError), \
                patch('src.database.db_logs.CriticalError', _CriticalError):
            self.message_log.remove_message_logs(owner, remote, Origin.USER, message_id, MessageHeader.PRIVATE_MESSAGE)

        self.assertEqual(list(self.message_log), entries[:4] + entries[5:])

    def test_deletion_without_matches_preserves_file_and_empty_rewrite_is_recoverable(self) -> None:
        """Avoid rewriting on a miss and persist an authenticated empty log after the last deletion."""
        owner, remote = profile(1), contact(2)
        message_id = BytesMessageID(b'i' * FieldLength.MESSAGE_ID)
        message = BytesMessage(bytes([0]) + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Delete')
        for assembly in MessagePayload.from_bytes(message):
            MessageLog.write_log_entry(assembly, owner, remote, self.message_log, Origin.USER)
        path = Path(self.message_log.path_to_db)
        original = path.read_bytes()

        with patch.object(self.message_log, '_store_entries', wraps=self.message_log._store_entries) as store:
            self.message_log.remove_message_logs(owner, remote, Origin.USER,
                                                 BytesMessageID(b'j' * FieldLength.MESSAGE_ID), MessageHeader.PRIVATE_MESSAGE)
        store.assert_not_called()
        self.assertEqual(path.read_bytes(), original)

        self.message_log.remove_message_logs(owner, remote, Origin.USER, message_id, MessageHeader.PRIVATE_MESSAGE)

        self.assertEqual(list(self.message_log), [])
        self.assertEqual(path.stat().st_size, self.message_log.ciphertext_length)
        self.assertEqual(list(MessageLog(self.message_log.master_key, self.message_log.settings)), [])
        self.assertEqual(self.message_log._next_delete_at, 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Contact Log Migration                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_same_identity_and_empty_log_moves_do_not_rewrite_database(self) -> None:
        """Avoid replacing the database when neither the identity nor any stored record changes."""
        owner, destination, remote = profile(21), profile(22), contact(23)
        path = Path(self.message_log.path_to_db)

        with patch.object(self.message_log, '_store_entries', wraps=self.message_log._store_entries) as store:
            self.message_log.move_contact_logs(owner, remote, destination, remote)
            packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
            MessageLog.write_log_entry(packet, owner, remote, self.message_log, Origin.USER)
            original = path.read_bytes()
            self.message_log.move_contact_logs(owner, remote, owner, remote)

        store.assert_not_called()
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(Path(self.message_log.path_to_temp_db).exists())

    def test_profile_migration_retains_encrypted_private_history_and_original_group_records(self) -> None:
        """Reload short and interleaved long messages under the new profile without moving groups."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        log = MessageLog(master_key, self.message_log.settings)
        owner, destination = profile(21), profile(22)
        peer = create_contact(profile_pub_key=owner)
        remote = peer.onion_pub_key
        timestamp = datetime(2026, 2, 3, 12)
        group = GroupID(b'g' * FieldLength.GROUP_ID)
        group_payload = MessagePayload.from_bytes(BytesMessage(bytes(9) + MessageHeader.GROUP_MESSAGE + bytes(8)
                                                               + group.raw_bytes + b'i' * FieldLength.GROUP_MSG_ID
                                                               + b'Group before migration'))
        for packet in group_payload:
            MessageLog.write_log_entry(packet, owner, remote, log, Origin.USER, timestamp)

        long_text     = ' '.join(hashlib.sha256(index.to_bytes(2)).hexdigest() for index in range(64))
        sent_text     = 'Sent before migration: ' + long_text
        received_text = 'Received before migration: ' + long_text[::-1]

        sent_message     = BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + sent_text.encode())
        received_message = BytesMessage(b'\x02' + bytes(8) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + received_text.encode())
        sent     = list(MessagePayload.from_bytes(sent_message))
        received = list(MessagePayload.from_bytes(received_message))
        self.assertGreater(len(sent), 2)
        self.assertGreater(len(received), 2)
        moving_start = len(list(log))

        # Opposite directions may interleave while each message is still incomplete.
        for index in range(max(len(sent), len(received))):
            for packets, origin in ((sent, Origin.USER), (received, Origin.CONTACT)):
                if index < len(packets):
                    MessageLog.write_log_entry(packets[index], owner, remote, log, origin, timestamp)
        short = MessagePayload.from_bytes(BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Short message'))
        for packet in short:
            MessageLog.write_log_entry(packet, owner, remote, log, Origin.CONTACT, timestamp + timedelta(seconds=1))
        moving_end = len(list(log))

        for packet in group_payload:
            MessageLog.write_log_entry(packet, owner, remote, log, Origin.CONTACT, timestamp + timedelta(seconds=2))
        existing = MessagePayload.from_bytes(BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Existing destination message'))
        for packet in existing:
            MessageLog.write_log_entry(packet, destination, remote, log, Origin.USER, timestamp + timedelta(seconds=3))
            MessageLog.write_log_entry(packet, owner, contact(24), log, Origin.USER, timestamp + timedelta(seconds=3))
        original = list(log)

        log.move_contact_logs(owner, remote, destination, remote)

        moved = MessageLog(master_key, log.settings)
        expected = original.copy()
        prefix_length = 2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        for index in range(moving_start, moving_end):
            expected[index] = destination.public_bytes_raw + remote.public_bytes_raw + original[index][prefix_length:]
        self.assertEqual(list(moved), expected)
        self.assertNotIn(b'Short message', Path(moved.path_to_db).read_bytes())

        peer.set_migration(destination, ConfirmationCodeMigration.from_hex('0ab'))
        peer.complete_migration()
        contacts = Mock(spec=ContactList)

        def destination_contact(address: OnionPublicKeyContact, owner_profile: OnionPublicKeyProfile) -> Contact:
            """Resolve the stored contact after its profile has migrated."""
            if address == peer.onion_pub_key and owner_profile == peer.profile_pub_key:
                return peer
            raise KeyError((owner_profile, address))

        contacts.get_contact_by_pub_key.side_effect = destination_contact
        selection = MessageLogSelection(destination, remote, None, WindowName('Alice'))
        messages, _ = moved.collect_logs(contacts, selection)
        loaded: dict[str, tuple[bool, bool]] = {}
        for message in messages.values():
            if not isinstance(message, Message):
                self.fail('A private log contained a system message.')
            loaded[message.msg_content] = (message.is_from_user, message.is_whispered)
        self.assertEqual(loaded,
                         {sent_text: (True, False), received_text: (False, True),
                          'Short message': (False, False), 'Existing destination message': (True, False)})

        ciphertext = Path(moved.path_to_db).read_bytes()
        moved.move_contact_logs(owner, remote, destination, remote)
        self.assertEqual(Path(moved.path_to_db).read_bytes(), ciphertext)
        self.assertEqual(list(moved), expected)
        self.assertFalse(Path(moved.path_to_temp_db).exists())

    def test_address_replacement_retains_private_and_group_history_in_owning_profile(self) -> None:
        """Reload both history types after account replacement without changing other conversations."""
        owner, other_owner = profile(21), profile(22)
        peer = create_contact(profile_pub_key=owner)
        old_address, new_address = peer.onion_pub_key, contact(23)
        group = GroupID(b'g' * FieldLength.GROUP_ID)
        timestamp = datetime(2026, 2, 3, 12)
        payloads = ((bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Sent before address change', Origin.USER),
                    (b'\x02' + bytes(8) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Received before address change', Origin.CONTACT),
                    (bytes(9) + MessageHeader.GROUP_MESSAGE + bytes(8) + group.raw_bytes
                     + b'i' * FieldLength.GROUP_MSG_ID + b'Group before address change', Origin.USER))
        for index, (message_bytes, origin) in enumerate(payloads):
            for packet in MessagePayload.from_bytes(BytesMessage(message_bytes)):
                MessageLog.write_log_entry(packet, owner, old_address, self.message_log, origin,
                                           timestamp + timedelta(seconds=index))
        moving_end = len(list(self.message_log))
        unrelated = MessagePayload.from_bytes(BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Unrelated message'))
        for packet in unrelated:
            MessageLog.write_log_entry(packet, other_owner, old_address, self.message_log, Origin.USER, timestamp)
            MessageLog.write_log_entry(packet, owner, contact(24), self.message_log, Origin.USER, timestamp)
        original = list(self.message_log)

        self.message_log.move_contact_logs(owner, old_address, owner, new_address)

        moved = MessageLog(self.message_log.master_key, self.message_log.settings)
        expected = original.copy()
        prefix_length = 2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        for index in range(moving_end):
            expected[index] = owner.public_bytes_raw + new_address.public_bytes_raw + original[index][prefix_length:]
        self.assertEqual(list(moved), expected)
        peer.change_address(new_address)
        contacts = Mock(spec=ContactList)

        def replacement_contact(address: OnionPublicKeyContact, owner_profile: OnionPublicKeyProfile) -> Contact:
            """Resolve only the installed account in its unchanged owning profile."""
            if address == peer.onion_pub_key and owner_profile == peer.profile_pub_key:
                return peer
            raise KeyError((owner_profile, address))

        contacts.get_contact_by_pub_key.side_effect = replacement_contact
        private_selection = MessageLogSelection(owner, new_address, None, WindowName('Alice'))
        group_selection   = MessageLogSelection(owner, None, group, WindowName('Team'))
        messages, _ = moved.collect_logs(contacts, private_selection)
        loaded: list[tuple[str, bool, bool]] = []
        for message in messages.values():
            if not isinstance(message, Message):
                self.fail('A private log contained a system message.')
            loaded.append((message.msg_content, message.is_from_user, message.is_whispered))
        self.assertEqual(loaded,
                         [('Sent before address change', True, False), ('Received before address change', False, True)])
        group_messages, _ = moved.collect_logs(contacts, group_selection)
        self.assertEqual([message.msg_content for message in group_messages.values()], ['Group before address change'])
        with patch.object(moved, '_store_entries', wraps=moved._store_entries) as store:
            moved.move_contact_logs(owner, old_address, owner, new_address)
        store.assert_not_called()
        self.assertEqual(list(moved), expected)

    def test_invalid_cancelled_and_incomplete_records_remain_while_later_private_messages_move(self) -> None:
        """Recover after discarded payloads without moving their fragments or losing subsequent messages."""
        owner, destination, remote = profile(21), profile(22), contact(23)
        prefix = owner.public_bytes_raw + remote.public_bytes_raw
        long_message = BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8)
                                    + b''.join(hashlib.sha256(index.to_bytes(2)).digest() for index in range(32)))
        recovered_message = BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Recovered message')
        first_packet = next(iter(MessagePayload.from_bytes(long_message))).raw_bytes
        valid_packet = next(iter(MessagePayload.from_bytes(recovered_message))).raw_bytes
        raw_packets = [first_packet,
                       AsmPacket.M_C_HEADER + bytes(CryptoVarLength.PADDING),
                       valid_packet,
                       first_packet,
                       AsmPacket.P_N_HEADER + bytes(CryptoVarLength.PADDING),
                       valid_packet,
                       b'?' + bytes(CryptoVarLength.PADDING),
                       AsmPacket.M_S_HEADER + byte_padding(b'not a compressed message'),
                       valid_packet,
                       first_packet]
        for packet in raw_packets:
            self.message_log.insert_log_entry(prefix + bytes(FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER) + Origin.USER + packet)
        original = list(self.message_log)

        with patch('src.database.db_logs.CriticalError', _CriticalError), \
                patch('src.common.entities.assembly_packet.CriticalError', _CriticalError):
            self.message_log.move_contact_logs(owner, remote, destination, remote)

        expected = original.copy()
        prefix_length = len(prefix)
        for index in (2, 5, 8):
            expected[index] = destination.public_bytes_raw + remote.public_bytes_raw + original[index][prefix_length:]
        self.assertEqual(list(self.message_log), expected)
        self.assertEqual(len(expected), len(original))

    def test_group_only_log_keeps_original_profile_without_replacing_database(self) -> None:
        """Retain a group record in its original profile when there is no private history to move."""
        owner, destination, remote = profile(21), profile(22), contact(23)
        message = BytesMessage(bytes(9) + MessageHeader.GROUP_MESSAGE + bytes(8) + b'g' * FieldLength.GROUP_ID
                               + b'i' * FieldLength.GROUP_MSG_ID + b'Group stays here')
        for packet in MessagePayload.from_bytes(message):
            MessageLog.write_log_entry(packet, owner, remote, self.message_log, Origin.CONTACT)
        original = Path(self.message_log.path_to_db).read_bytes()

        with patch.object(self.message_log, '_store_entries', wraps=self.message_log._store_entries) as store:
            self.message_log.move_contact_logs(owner, remote, destination, remote)

        store.assert_not_called()
        self.assertEqual(Path(self.message_log.path_to_db).read_bytes(), original)
        self.assertFalse(Path(self.message_log.path_to_temp_db).exists())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Selection and Reconstruction                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_log_selection_helpers_preserve_profile_scope_and_message_limits(self) -> None:
        """Parse log selectors and retain only the newest requested messages."""
        owner, remote = profile(4), contact(5)
        group = GroupID(b'g' * FieldLength.GROUP_ID)
        self.assertEqual(MessageLog.parse_log_selector(owner.public_bytes_raw + remote.public_bytes_raw),
                         (owner.public_bytes_raw + remote.public_bytes_raw, True))
        self.assertEqual(MessageLog.parse_log_selector(owner.public_bytes_raw + group.raw_bytes),
                         (owner.public_bytes_raw + group.raw_bytes, False))
        self.assertEqual(MessageLog.parse_log_selector(remote.public_bytes_raw), (remote.public_bytes_raw, True))
        self.assertEqual(MessageLog.parse_log_selector(group.raw_bytes), (group.raw_bytes, False))
        self.assertEqual(MessageLog.parse_log_selector(remote.onion_address.encode()),
                         (remote.public_bytes_raw, True))
        with self.assertRaisesRegex(SoftError, 'Invalid log selector'):
            MessageLog.parse_log_selector(b'bad')

        invalid_address = b'x' * FieldLength.ONION_ADDRESS
        with patch.object(OnionPublicKeyContact, 'from_onion_address_bytes', side_effect=ValidationError('bad')):
            with self.assertRaisesRegex(SoftError, 'Invalid address selector'):
                MessageLog.parse_log_selector(invalid_address)

        first = datetime(2026, 1, 1)
        messages = unchecked({first + timedelta(seconds=index): object() for index in range(3)})
        self.assertIs(MessageLog.limit_message_log(messages, IntMsgToLoad(0)), messages)
        self.assertEqual(list(MessageLog.limit_message_log(messages, IntMsgToLoad(2))), list(messages)[-2:])

    def test_completed_message_and_payload_helpers_handle_contacts_and_groups(self) -> None:
        """Build display messages only for the selected recipient and group ID."""
        timestamp         = datetime(2026, 2, 3)
        remote            = unchecked(SimpleNamespace(nick=SimpleNamespace(value='Alice')))
        contact_selection = unchecked(SimpleNamespace(window_type=WindowType.CONTACT, group_id=None))
        private_payload = Mock(assemble_message_packet=Mock(return_value=bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'hello'))
        messages = unchecked({})
        self.assertEqual(MessageLog.add_complete_message_to_message_list(contact_selection, remote, timestamp, b'', messages,
                                                                          private_payload, Origin.CONTACT, stored_delete_at=0), b'')
        self.assertEqual(messages[timestamp].msg_content, 'hello')

        group           = GroupID(b'g' * FieldLength.GROUP_ID)
        group_selection = unchecked(SimpleNamespace(window_type=WindowType.GROUP, group_id=group))

        group_payload = Mock(assemble_message_packet=Mock(return_value=(b'\x02' + bytes(8)
                                                                        + MessageHeader.GROUP_MESSAGE + bytes(8)
                                                                        + group.raw_bytes
                                                                        + b'i' * FieldLength.GROUP_MSG_ID
                                                                        + b'group hello')))

        self.assertEqual(MessageLog.add_complete_message_to_message_list(group_selection,
                                                                         remote,
                                                                         timestamp,
                                                                         b'',
                                                                         messages,
                                                                         group_payload,
                                                                         Origin.USER, stored_delete_at=0),
                         b'i' * FieldLength.GROUP_MSG_ID)

        duplicate = Mock(assemble_message_packet=Mock(return_value=(bytes(9)
                                                                    + MessageHeader.GROUP_MESSAGE + bytes(8)
                                                                    + group.raw_bytes
                                                                    + b'i' * FieldLength.GROUP_MSG_ID
                                                                    + b'duplicate')))

        self.assertEqual(MessageLog.add_complete_message_to_message_list(group_selection,
                                                                         remote,
                                                                         timestamp,
                                                                         b'i' * FieldLength.GROUP_MSG_ID,
                                                                         messages,
                                                                         duplicate,
                                                                         Origin.USER, stored_delete_at=0),
                         b'i' * FieldLength.GROUP_MSG_ID)

        contact_group_message = Mock(assemble_message_packet=Mock(return_value=(bytes(9)
                                                                                + MessageHeader.GROUP_MESSAGE + bytes(8)
                                                                                + group.raw_bytes
                                                                                + b'j' * FieldLength.GROUP_MSG_ID
                                                                                + b'from contact')))

        self.assertEqual(MessageLog.add_complete_message_to_message_list(group_selection,
                                                                         remote,
                                                                         timestamp,
                                                                         b'previous',
                                                                         messages,
                                                                         contact_group_message,
                                                                         Origin.CONTACT, stored_delete_at=0),
                         b'previous')

        self.assertEqual(MessageLog.add_complete_message_to_message_list(group_selection,
                                                                         remote,
                                                                         timestamp,
                                                                         b'prior',
                                                                         messages,
                                                                         private_payload,
                                                                         Origin.USER, stored_delete_at=0),
                         b'prior')

        mismatched = Mock(assemble_message_packet=Mock(return_value=bytes(9)
                                                                    + MessageHeader.GROUP_MESSAGE + bytes(8)
                                                                    + b'x' * FieldLength.GROUP_ID
                                                                    + b'i' * FieldLength.GROUP_MSG_ID))

        self.assertEqual(MessageLog.add_complete_message_to_message_list(group_selection,
                                                                         remote,
                                                                         timestamp,
                                                                         b'prior',
                                                                         messages,
                                                                         mismatched,
                                                                         Origin.USER, stored_delete_at=0),
                         b'prior')

        payloads = unchecked({})
        entries  = unchecked({})
        uid      = unchecked(object())
        self.assertIs(MessageLog.get_message_payload(payloads, uid, Origin.USER),
                      MessageLog.get_message_payload(payloads, uid, Origin.USER))
        self.assertIs(MessageLog.get_payload_log_entries(entries, uid, Origin.CONTACT),
                      MessageLog.get_payload_log_entries(entries, uid, Origin.CONTACT))

    def test_history_preserves_deadlines_and_omits_messages_due_at_load_time(self) -> None:
        """Respect original private/group deadlines in both directions during reload."""
        peer      = create_contact()
        timestamp = datetime(2026, 2, 3)
        now       = int(timestamp.timestamp()) + 30
        group_id  = GroupID(b'GRP1')
        msg_id    = b'i' * FieldLength.GROUP_MSG_ID
        selections = (MessageLogSelection.for_contact(peer),
                      MessageLogSelection(peer.profile_pub_key, None, group_id, WindowName('Friends')))

        for selection in selections:
            for origin in (Origin.USER, Origin.CONTACT):
                for deadline in (0, now - 1, now, now + 1):
                    with self.subTest(window=selection.window_type, origin=origin, deadline=deadline):
                        header = bytes(MessageHeader.PRIVATE_MESSAGE)
                        extra  = b''
                        if selection.window_type == WindowType.GROUP:
                            header = bytes(MessageHeader.GROUP_MESSAGE)
                            extra  = group_id.raw_bytes + msg_id
                        payload = MessagePayload.from_bytes(
                            BytesMessage(b'\x02' + bytes(8) + header + int_to_bytes(deadline) + extra + b'original text'))
                        messages: MessageLogDict = {}
                        with patch('src.database.db_logs.time.time', return_value=now):
                            last_id = MessageLog.add_complete_message_to_message_list(
                                selection, peer, timestamp, b'previous', messages, payload, origin, stored_delete_at=deadline)

                        if deadline and deadline <= now:
                            self.assertEqual(messages, {})
                            self.assertEqual(last_id, b'previous')
                        else:
                            message = messages[timestamp]
                            self.assertIsInstance(message, Message)
                            assert isinstance(message, Message)
                            self.assertEqual(message.delete_at, deadline)
                            self.assertEqual(message.timestamp, timestamp)
                            self.assertEqual(message.msg_content, 'original text')
                            self.assertEqual(message.is_from_user, origin == Origin.USER)
                            self.assertTrue(message.is_whispered)
                            expected_id = msg_id if selection.window_type == WindowType.GROUP and origin == Origin.USER else b'previous'
                            self.assertEqual(last_id, expected_id)

    def test_logged_messages_reject_missing_or_reserved_flags(self) -> None:
        """Reject malformed flag fields before adding a reconstructed row."""
        peer      = create_contact()
        selection = MessageLogSelection.for_contact(peer)
        timestamp = datetime(2026, 2, 3)
        invalid   = (b'', b'\x04' + bytes(8) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'text')

        for raw_message in invalid:
            with self.subTest(raw_message=raw_message):
                payload = MessagePayload.from_bytes(BytesMessage(raw_message))

                messages: MessageLogDict = {}
                with self.assertRaises(SoftError) as raised:
                    MessageLog.add_complete_message_to_message_list(
                        selection, peer, timestamp, b'previous', messages, payload, Origin.CONTACT, stored_delete_at=0)

                self.assertEqual(raised.exception.message, 'Error: Logged message had unsupported flags.')
                self.assertFalse(raised.exception.output)
                self.assertEqual(messages, {})

    def test_logged_messages_reject_truncated_message_ids(self) -> None:
        """Require the complete identity before reconstructing logged content."""
        peer      = create_contact()
        selection = MessageLogSelection.for_contact(peer)
        timestamp = datetime(2026, 2, 3)

        for size in range(FieldLength.MESSAGE_ID):
            with self.subTest(size=size):
                payload = MessagePayload.from_bytes(BytesMessage(b'\x00' + b'I' * size))

                messages: MessageLogDict = {}
                with self.assertRaises(SoftError) as raised:
                    MessageLog.add_complete_message_to_message_list(
                        selection, peer, timestamp, b'previous', messages, payload, Origin.CONTACT, stored_delete_at=0)

                self.assertEqual(raised.exception.message, 'Error: Logged message had an invalid message ID.')
                self.assertFalse(raised.exception.output)
                self.assertEqual(messages, {})

    def test_logged_messages_reject_truncated_deletion_deadlines(self) -> None:
        """Reject every incomplete deadline rather than loading an untimed row."""
        peer      = create_contact()
        selection = MessageLogSelection.for_contact(peer)
        timestamp = datetime(2026, 2, 3)

        for size in range(FieldLength.ENCODED_INTEGER):
            with self.subTest(size=size):
                raw_message = BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + b'\x01' * size)
                payload     = MessagePayload.from_bytes(raw_message)

                messages: MessageLogDict = {}
                with self.assertRaises(SoftError) as raised:
                    MessageLog.add_complete_message_to_message_list(
                        selection, peer, timestamp, b'previous', messages, payload, Origin.CONTACT, stored_delete_at=0)

                self.assertEqual(raised.exception.message, 'Error: Logged message had an invalid deletion deadline.')
                self.assertFalse(raised.exception.output)
                self.assertEqual(messages, {})

    def test_logged_edit_skips_system_and_unmatched_rows_and_updates_only_first_original(self) -> None:
        """Apply an authenticated edit in place while preserving unrelated log rows."""
        peer       = create_contact()
        selection  = MessageLogSelection.for_contact(peer)
        timestamp  = datetime(2026, 2, 3)
        message_id = BytesMessageID(b'EDIT0001')
        whisper    = BoolIsWhisperedMessage(False)

        system    = SystemMessage(timestamp, 'system notice')
        unmatched = Message(timestamp, peer, Origin.CONTACT, 'unrelated', whisper, False,
                            message_id=BytesMessageID(b'OTHER001'))
        original  = Message(timestamp, peer, Origin.CONTACT, 'original', whisper, False, message_id=message_id)
        duplicate = Message(timestamp, peer, Origin.CONTACT, 'duplicate', whisper, False, message_id=message_id)

        messages: MessageLogDict = {timestamp: system,
                                    timestamp + timedelta(microseconds=1): unmatched,
                                    timestamp + timedelta(microseconds=2): original,
                                    timestamp + timedelta(microseconds=3): duplicate}
        original_keys = list(messages)
        edited_at     = timestamp + timedelta(seconds=1)
        payload       = MessagePayload.from_bytes(BytesMessage(
            bytes([MessageFlags.EDIT_MESSAGE]) + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'edited'))

        group_msg_id = MessageLog.add_complete_message_to_message_list(
            selection, peer, edited_at, b'previous', messages, payload, Origin.CONTACT, stored_delete_at=0)

        self.assertEqual(group_msg_id, b'previous')
        self.assertEqual(list(messages), original_keys)
        self.assertEqual(original.msg_content, 'edited')
        self.assertEqual(original.timestamp, timestamp)
        self.assertEqual(original.message_id, message_id)
        self.assertEqual(original.revisions,
                         (MessageRevision(timestamp, 'original'), MessageRevision(edited_at, 'edited')))
        self.assertEqual(system.msg_content, 'system notice')
        self.assertEqual(unmatched.msg_content, 'unrelated')
        self.assertEqual(duplicate.msg_content, 'duplicate')
        self.assertEqual(duplicate.revisions, ())

    def test_logged_edit_without_original_does_not_create_a_message(self) -> None:
        """Ignore edits whose authenticated original is absent from the selected log."""
        peer      = create_contact()
        selection = MessageLogSelection.for_contact(peer)
        timestamp = datetime(2026, 2, 3)
        payload   = MessagePayload.from_bytes(BytesMessage(
            bytes([MessageFlags.EDIT_MESSAGE]) + b'EDIT0001' + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'edited'))

        for has_message in (False, True):
            with self.subTest(has_message=has_message):
                unrelated = Message(timestamp, peer, Origin.CONTACT, 'unrelated', BoolIsWhisperedMessage(False),
                                    False, message_id=BytesMessageID(b'OTHER001'))

                messages: MessageLogDict = {}
                if has_message:
                    messages[timestamp] = unrelated
                group_msg_id = MessageLog.add_complete_message_to_message_list(
                    selection, peer, timestamp, b'previous', messages, payload, Origin.CONTACT, stored_delete_at=0)

                self.assertEqual(group_msg_id, b'previous')
                self.assertEqual(messages, {timestamp: unrelated} if has_message else {})
                self.assertEqual(unrelated.msg_content, 'unrelated')
                self.assertEqual(unrelated.revisions, ())

    def test_encrypted_log_replays_edits_before_limiting_original_message_rows(self) -> None:
        """Reload revision history from disk without promoting edits to new log rows."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)
        log = MessageLog(master_key, self.message_log.settings)

        peer      = create_contact()
        contacts  = Mock(spec=ContactList)
        selection = MessageLogSelection.for_contact(peer)
        timestamp = datetime(2026, 2, 3, 12)

        contacts.get_contact_by_pub_key.return_value = peer

        records = (
            (b'\x00', b'EDIT0001', 'original', timestamp),
            (b'\x00', b'OTHER001', 'newer original', timestamp + timedelta(seconds=1)),
            (b'\x01', b'EDIT0001', 'first edit', timestamp + timedelta(seconds=2)),
            (b'\x01', b'EDIT0001', 'second edit', timestamp + timedelta(seconds=3)),
        )
        for flags, message_id, content, stored_at in records:
            payload = MessagePayload.from_bytes(BytesMessage(
                flags + message_id + MessageHeader.PRIVATE_MESSAGE + bytes(8) + content.encode()))
            for packet in payload:
                MessageLog.write_log_entry(packet, peer.profile_pub_key, peer.onion_pub_key,
                                           log, Origin.CONTACT, stored_at)

        reloaded        = MessageLog(master_key, log.settings)
        messages, start = reloaded.collect_logs(contacts, selection)
        self.assertEqual(start, timestamp)
        self.assertEqual(list(messages), [timestamp, timestamp + timedelta(seconds=1)])
        original = messages[timestamp]
        self.assertIsInstance(original, Message)
        assert isinstance(original, Message)
        self.assertEqual(original.msg_content, 'second edit')
        self.assertEqual(original.message_id, b'EDIT0001')
        self.assertEqual(original.revisions,
                         (MessageRevision(timestamp, 'original'),
                          MessageRevision(timestamp + timedelta(seconds=2), 'first edit'),
                          MessageRevision(timestamp + timedelta(seconds=3), 'second edit')))

        limited, start = reloaded.collect_logs(contacts, selection, IntMsgToLoad(1))
        self.assertEqual(start, timestamp)
        self.assertEqual(list(limited), [timestamp + timedelta(seconds=1)])
        self.assertEqual(limited[timestamp + timedelta(seconds=1)].msg_content, 'newer original')
        since = int((timestamp + timedelta(seconds=1)).timestamp())
        dated, start = reloaded.collect_logs(contacts, selection, since=since)
        self.assertEqual(start, timestamp + timedelta(seconds=1))
        self.assertEqual([message.msg_content for message in dated.values()], ['newer original'])
        dated, start = reloaded.collect_logs(contacts, selection, since=since - 1)
        self.assertEqual(start, timestamp)
        self.assertEqual([message.msg_content for message in dated.values()], ['second edit', 'newer original'])
        self.assertNotIn(b'second edit', Path(reloaded.path_to_db).read_bytes())

    def test_completed_messages_with_the_same_timestamp_are_retained(self) -> None:
        """Loading a quick reply must not replace the preceding stored message."""
        timestamp = datetime(2026, 2, 3)
        remote = unchecked(SimpleNamespace(nick=SimpleNamespace(value='Alice')))
        group = GroupID(b'g' * FieldLength.GROUP_ID)
        for window_type in (WindowType.CONTACT, WindowType.GROUP):
            with self.subTest(window_type=window_type):
                selection = unchecked(SimpleNamespace(window_type=window_type, group_id=group))
                messages = unchecked({})
                for index, origin in enumerate((Origin.CONTACT, Origin.USER, Origin.CONTACT)):
                    header = (MessageHeader.PRIVATE_MESSAGE + bytes(8) if window_type == WindowType.CONTACT
                              else MessageHeader.GROUP_MESSAGE + bytes(8) + group.raw_bytes
                              + bytes([index]) * FieldLength.GROUP_MSG_ID)
                    payload = Mock(assemble_message_packet=Mock(return_value=bytes(9) + header
                                                               + f'message {index}'.encode()))
                    MessageLog.add_complete_message_to_message_list(selection, remote, timestamp,
                                                                    b'', messages, payload, origin, stored_delete_at=0)
                self.assertEqual([message.msg_content for message in messages.values()],
                                 ['message 0', 'message 1', 'message 2'])
                self.assertTrue(all(message.timestamp == timestamp for message in messages.values()))

    def test_collect_logs_filters_duplicate_contact_identities_by_profile(self) -> None:
        """Read only records belonging to the exact selected profile/contact pair."""
        owner_a, owner_b, remote = profile(6), profile(7), contact(8)

        packet = AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)

        for owner in (owner_a, owner_b):
            self.message_log.insert_log_entry(owner.public_bytes_raw
                                              + remote.public_bytes_raw
                                              + b'\x00' * (FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                                              + Origin.USER
                                              + packet)

        selection   = MessageLogSelection(owner_a, remote, None, WindowName('Alice'))
        accumulator = unchecked(SimpleNamespace(add_assembly_packet=Mock(), is_complete=True, clear_assembly_packets=Mock()))
        contacts    = unchecked(SimpleNamespace(get_contact_by_pub_key=lambda *_args: object()))

        def add_message(_selection       : MessageLogSelection,
                        _contact         : Contact,
                        timestamp        : datetime,
                        group_id         : bytes,
                        output           : dict[datetime, object],
                        _payload         : MessagePayload,
                        _origin          : Origin,
                        *,
                        stored_delete_at : int,
                        ) -> bytes:
            """Record the selected timestamp without reconstructing a message."""
            self.assertEqual(stored_delete_at, 0)
            output[timestamp] = object()
            return group_id

        with patch.object(MessageLog, 'get_message_payload', return_value=accumulator), \
                patch.object(MessageLog, 'add_complete_message_to_message_list', side_effect=add_message):
            logs, start = self.message_log.collect_logs(contacts, selection)

        self.assertEqual(len(logs), 1)
        self.assertIsNotNone(start)

    def test_collect_logs_discards_unknown_incomplete_and_invalid_payloads(self) -> None:
        """Skip unusable records without allowing one bad packet to stop recovery."""
        owner, remote = profile(9), contact(10)
        packet = AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)
        entry  = (owner.public_bytes_raw
                  + remote.public_bytes_raw
                  + b'\x00' * (FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                  + Origin.CONTACT
                  + packet)

        selection  = MessageLogSelection(owner, remote, None, WindowName('Alice'))
        incomplete = unchecked(SimpleNamespace(add_assembly_packet=Mock(), is_complete=False, clear_assembly_packets=Mock()))
        rejected   = unchecked(SimpleNamespace(add_assembly_packet=Mock(side_effect=SoftError('bad')), is_complete=True, clear_assembly_packets=Mock()))
        contacts   = unchecked(SimpleNamespace(get_contact_by_pub_key=Mock(side_effect=[KeyError, object(), object()])))

        with patch.object(MessageLog, '__iter__', return_value=iter([entry, entry, entry])), \
                patch.object(MessageLog, 'get_message_payload', side_effect=[incomplete, rejected]):
            logs, start = self.message_log.collect_logs(contacts, selection)

        self.assertEqual(logs, {})
        self.assertIsNone(start)
        self.assertFalse(incomplete.clear_assembly_packets.called)
        self.assertFalse(rejected.clear_assembly_packets.called)

    def test_collect_logs_skips_foreign_group_records_and_clears_completed_errors(self) -> None:
        """Keep group history profile-scoped and clear a completed payload after decode failure."""
        owner_a, owner_b, remote = profile(17), profile(18), contact(19)
        packet  = AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)
        entry_a = (owner_a.public_bytes_raw
                   + remote.public_bytes_raw
                   + b'\x00' * (FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                   + Origin.USER
                   + packet)
        entry_b = (owner_b.public_bytes_raw
                   + remote.public_bytes_raw
                   + b'\x00' * (FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                   + Origin.USER
                   + packet)

        selection = MessageLogSelection(owner_a, None, GroupID(b'g' * FieldLength.GROUP_ID), WindowName('Team'))
        payload   = unchecked(SimpleNamespace(add_assembly_packet=Mock(), is_complete=True, clear_assembly_packets=Mock()))
        contacts  = unchecked(SimpleNamespace(get_contact_by_pub_key=Mock(return_value=object())))

        with patch.object(MessageLog, '__iter__', return_value=iter([entry_b, entry_a])), \
                patch.object(MessageLog, 'get_message_payload', return_value=payload), \
                patch.object(MessageLog, 'add_complete_message_to_message_list', side_effect=SoftError('bad')):
            logs, start = self.message_log.collect_logs(contacts, selection)

        self.assertEqual(logs, {})
        self.assertIsNone(start)
        payload.clear_assembly_packets.assert_called_once()

    def test_export_logs_collects_messages_renders_output_and_closes_files(self) -> None:
        """Collect selected logs and preserve output, export metadata and cleanup."""
        selection = unchecked(SimpleNamespace(window_type=WindowType.CONTACT,
                                              window_name=WindowName('Alice'), window_uid=object()))

        contact_list = unchecked(object())
        timestamp    = datetime(2026, 1, 2)

        messages: MessageLogDict = {timestamp: SystemMessage(timestamp, 'ok')}

        stdout       = StringIO()

        with patch.object(self.message_log, 'collect_logs', return_value=(messages, timestamp)) as collect, \
                patch('src.database.db_logs.sys.stdout', stdout):
            result = self.message_log.export_logs(contact_list, selection)
        self.assertIsNone(result)
        collect.assert_called_once_with(contact_list, selection, IntMsgToLoad(0), since=None)
        self.assertIn('Conversation started on 2026-01-02', stdout.getvalue())
        self.assertIn('00:00:00.00 -!- ok', stdout.getvalue())

        handle = mock_open()
        with patch.object(self.message_log, 'collect_logs', return_value=(messages, timestamp)) as collect, \
                patch('src.database.db_logs.ensure_dir') as ensure, patch('builtins.open', handle), \
                patch.object(MessageLog, 'open_export_directory') as open_directory:
            export_path = self.message_log.export_logs(contact_list, selection, IntMsgToLoad(2), BoolExportLog(True))
        self.assertIsInstance(export_path, str)
        assert isinstance(export_path, str)
        collect.assert_called_once_with(contact_list, selection, IntMsgToLoad(2), since=None)
        self.assertIn('Plaintext log (Alice)', export_path)
        ensure.assert_called_once()
        handle().__exit__.assert_called_once_with(None, None, None)
        open_directory.assert_called_once()
        with patch.object(self.message_log, 'collect_logs', return_value=({}, None)), \
                self.assertRaisesRegex(SoftError, "No logged messages for contact 'Alice'"):
            self.message_log.export_logs(contact_list, selection)

    def test_handle_reload_uses_current_nickname_and_retains_removed_authors(self) -> None:
        """Preserve captured author names and use current nicknames for alignment."""
        author = create_contact('Bob')
        timestamp = datetime(2026, 1, 2, 12, 30, 45, 123456)
        messages: dict[datetime, Message | SystemMessage] = {
            timestamp: Message(timestamp, author, Origin.CONTACT, 'old Bob', BoolIsWhisperedMessage(False), False),
            timestamp + timedelta(seconds=1): SystemMessage(timestamp + timedelta(seconds=1), 'notice'),
        }
        contacts = Mock(spec=ContactList)
        contacts.has_pub_key.return_value = False
        stream = StringIO()
        MessageLog.write_log_messages(messages, contacts, stream, 120)
        self.assertIn('12:30:45.12 Bob: old Bob', stream.getvalue())
        contacts.has_pub_key.return_value = True
        contacts.get_nick_by_pub_key.return_value = SimpleNamespace(value='Robert')
        stream = StringIO()
        MessageLog.write_log_messages(messages, contacts, stream, 120)
        self.assertIn('12:30:45.12    Bob: old Bob', stream.getvalue())
        self.assertIn('notice', stream.getvalue())

    def test_output_handles_distinguish_whispered_event_and_system_rows(self) -> None:
        """Keep exported author labels, whitespace and event markers unchanged."""
        author = create_contact()
        timestamp = datetime(2026, 1, 2, 12, 30, 45, 123456)
        contacts = Mock(spec=ContactList)
        contacts.has_pub_key.return_value = True
        contacts.get_nick_by_pub_key.return_value = SimpleNamespace(value='Long Bob')
        cases = [(Origin.CONTACT, False, False, '   Alice: '),
                 (Origin.USER,    False, False, SpecialHandle.USER.rjust(8) + ': '),
                 (Origin.CONTACT, True,  False, '   Alice (whisper): '),
                 (Origin.CONTACT, True,  True,  SpecialHandle.EVENT + ' ')]
        for origin, whisper, event, expected in cases:
            with self.subTest(origin=origin, whisper=whisper, event=event):
                message = Message(timestamp, author, origin, 'content', BoolIsWhisperedMessage(whisper), event)
                stream = StringIO()
                MessageLog.write_log_messages({timestamp: message}, contacts, stream, 120)
                self.assertEqual(stream.getvalue(), '12:30:45.12 ' + expected + 'content\n')
        stream = StringIO()
        MessageLog.write_log_messages({timestamp: SystemMessage(timestamp, 'notice')}, contacts, stream, 120)
        self.assertEqual(stream.getvalue(), '12:30:45.12 ' + SpecialHandle.SYSTEM_MESSAGE + ' notice\n')

    def test_rendering_wraps_messages_and_marks_date_changes(self) -> None:
        """Retain wrapping, empty-message handles and one separator per date change."""
        author = create_contact()
        timestamp = datetime(2026, 1, 2, 12, 30, 45, 123456)
        following_day = timestamp + timedelta(days=1)
        messages: dict[datetime, Message | SystemMessage] = {
            timestamp: Message(timestamp, author, Origin.CONTACT, 'one two three four five six',
                               BoolIsWhisperedMessage(False), False),
            following_day: Message(following_day, author, Origin.CONTACT, '', BoolIsWhisperedMessage(False), False),
            following_day + timedelta(seconds=1): SystemMessage(following_day + timedelta(seconds=1), 'notice'),
        }
        contacts = Mock(spec=ContactList)
        contacts.has_pub_key.return_value = False
        stream = StringIO()
        MessageLog.write_log_messages(messages, contacts, stream, 35)
        self.assertIn('12:30:45.12 Alice: one two three\n' + 19 * ' ' + 'four five six', stream.getvalue())
        self.assertIn('00:00 -!- Date changed to 2026-01-03\n12:30:45.12 Alice: \n', stream.getvalue())
        self.assertEqual(stream.getvalue().count('Date changed'), 1)

    def test_open_export_directory_handles_absent_and_failing_launcher(self) -> None:
        """Do not fail log export when the desktop launcher is unavailable."""
        with patch('src.database.db_logs.shutil.which', return_value=None):
            MessageLog.open_export_directory(self.directory.name)
        with patch('src.database.db_logs.shutil.which', return_value='/usr/bin/xdg-open'), \
                patch('src.database.db_logs.subprocess.Popen', side_effect=OSError):
            MessageLog.open_export_directory(self.directory.name)

    def test_export_rejects_a_destination_resolving_outside_the_export_directory(self) -> None:
        """Reject an escaped export path before opening a plaintext file."""
        selection = MessageLogSelection(profile(1), contact(2), None, WindowName('Alice'))
        timestamp = datetime(2026, 1, 2)
        # os.path exposes platform-specific functions at runtime.
        # noinspection PyUnresolvedReferences
        with patch.object(self.message_log, 'collect_logs', return_value=({timestamp: object()}, timestamp)), \
                patch.object(os.path, 'realpath', return_value='/outside/export'), \
                patch('builtins.open') as open_file:
            with self.assertRaisesRegex(SoftError, 'Unsafe log export destination'):
                self.message_log.export_logs(unchecked(object()), selection, export=BoolExportLog(True))
        open_file.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Removal and Master-Key Rekeying                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_group_removal_fate_rekey_and_migration_use_temp_files(self) -> None:
        """Keep nonmatching group packets and verify a rekeyed replacement before migration."""
        selected = b'g' * FieldLength.GROUP_ID
        payload  = Mock(assemble_message_packet=Mock(return_value=bytes(9) + MessageHeader.GROUP_MESSAGE + bytes(8) + selected))

        kept: list[bytes] = []

        self.assertTrue(MessageLog.check_message_payload_fate(entries_to_keep=kept, payload=payload, payload_entries=[b'entry'], removed=False, selector=selected))
        self.assertEqual(kept, [])

        other = Mock(assemble_message_packet=Mock(return_value=bytes(9) + MessageHeader.GROUP_MESSAGE + bytes(8) + b'x' * FieldLength.GROUP_ID))
        self.assertFalse(MessageLog.check_message_payload_fate(entries_to_keep=kept, payload=other, payload_entries=[b'kept'], removed=False, selector=selected))
        self.assertEqual(kept, [b'kept'])

        private = Mock(assemble_message_packet=Mock(return_value=bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'hello'))
        self.assertFalse(MessageLog.check_message_payload_fate(entries_to_keep=kept, payload=private, payload_entries=[b'private'], removed=False, selector=selected))
        self.assertEqual(kept, [b'kept', b'private'])

        unknown = Mock(assemble_message_packet=Mock(return_value=b'\x00xx'))
        self.assertFalse(MessageLog.check_message_payload_fate(entries_to_keep=kept, payload=unknown, payload_entries=[b'unknown'], removed=False, selector=selected))

        self.message_log.insert_log_entry(b'x' * CompoundFieldLength.LOG_ENTRY)
        self.message_log.rekey_to_temp_db(unchecked(FakeMasterKey()))
        self.assertTrue(os.path.isfile(self.message_log.path_to_rekey_db))
        self.message_log.migrate_to_rekeyed_db()
        self.assertEqual(list(self.message_log), [b'x' * CompoundFieldLength.LOG_ENTRY])
        with patch.object(self.message_log, 'verify_file', return_value=False), \
                patch('src.database.db_logs.CriticalError', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.message_log.rekey_to_temp_db(unchecked(FakeMasterKey()))
        self.message_log.replace_database()

    def test_rekey_stages_log_entries_under_the_migration_filename(self) -> None:
        """Verify a migration-specific replacement without changing the active log."""
        entry = b'x' * CompoundFieldLength.LOG_ENTRY
        self.message_log.insert_log_entry(entry)

        migration_id = 'a' * 32
        rekey_path   = f'{self.message_log.path_to_rekey_db}_{migration_id}'
        master_key   = Mock(wraps=FakeMasterKey())

        with patch.object(self.message_log, 'verify_file', wraps=self.message_log.verify_file) as verify:
            self.message_log.rekey_to_temp_db(unchecked(master_key), migration_id=migration_id)

        master_key.encrypt_and_sign.assert_called_once_with(entry, rekey=BoolRekeyDB(True))
        verify.assert_called_once_with(rekey_path, rekey=BoolRekeyDB(True))
        self.assertEqual(list(self.message_log._iter_plaintext_entries(rekey_path)), [entry])
        self.assertEqual(list(self.message_log), [entry])
        self.assertFalse(os.path.exists(self.message_log.path_to_rekey_db))

    def test_removing_duplicate_contact_log_only_removes_selected_profile(self) -> None:
        """Remove only the selected profile's copy of a shared contact conversation."""
        owner_a, owner_b, remote = profile(11), profile(12), contact(13)

        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)
        MessageLog.write_log_entry(packet, owner_a, remote, self.message_log, Origin.USER)
        MessageLog.write_log_entry(packet, owner_b, remote, self.message_log, Origin.USER)

        contacts = unchecked(SimpleNamespace(get_contact_by_pub_key=Mock(side_effect=KeyError)))

        with self.assertRaisesRegex(SoftError, "Removed log entries for contact"):
            self.message_log.remove_logs(contacts, unchecked(object()),
                                         owner_a.public_bytes_raw + remote.public_bytes_raw)

        remaining = list(self.message_log)
        self.assertEqual(len(remaining), 1)
        self.assertTrue(remaining[0].startswith(owner_b.public_bytes_raw + remote.public_bytes_raw))

    def test_removing_profile_scoped_group_log_retains_other_profiles(self) -> None:
        """Remove a completed group payload only from its selected profile."""
        owner_a, owner_b, remote = profile(14), profile(15), contact(16)

        selected = GroupID(b'g' * FieldLength.GROUP_ID)
        packet   = AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)

        for owner in (owner_a, owner_b):
            self.message_log.insert_log_entry(owner.public_bytes_raw
                                              + remote.public_bytes_raw
                                              + b'\x00' * (FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                                              + Origin.USER
                                              + packet)

        payload = unchecked(SimpleNamespace(add_assembly_packet=Mock(), is_complete=True,
                                            assemble_message_packet=Mock(return_value=(bytes(9)
                                                                                       + MessageHeader.GROUP_MESSAGE + bytes(8)
                                                                                       + selected.raw_bytes + b'body')),
                                            clear_assembly_packets=Mock()))

        groups = unchecked(SimpleNamespace(get_group_by_id=Mock(return_value=SimpleNamespace(group_name=SimpleNamespace(value='Team')))))

        with patch('src.database.db_logs.MessageAssemblyPacket', side_effect=lambda value: value), \
                patch.object(MessageLog, 'get_message_payload', return_value=payload):
            with self.assertRaisesRegex(SoftError, "Removed log entries for group 'Team'"):
                self.message_log.remove_logs(unchecked(object()), groups,
                                             owner_a.public_bytes_raw + selected.raw_bytes)

        remaining = list(self.message_log)
        self.assertEqual(len(remaining), 1)
        self.assertTrue(remaining[0].startswith(owner_b.public_bytes_raw))

    def test_removing_unscoped_selectors_reports_known_and_unknown_handles(self) -> None:
        """Resolve unscoped account selectors and fall back to encoded unknown group IDs."""
        remote = contact(20)
        packet = AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA)

        MessageLog.write_log_entry(packet, profile(21), remote, self.message_log, Origin.USER)
        contacts = unchecked(SimpleNamespace(get_nick_by_pub_key=Mock(return_value=SimpleNamespace(value='Alice'))))
        with self.assertRaisesRegex(SoftError, "Removed log entries for contact 'Alice'"):
            self.message_log.remove_logs(contacts, unchecked(object()), remote.public_bytes_raw)

        group = GroupID(b'z' * FieldLength.GROUP_ID)
        groups = unchecked(SimpleNamespace(get_group_by_id=Mock(side_effect=KeyError)))
        with self.assertRaisesRegex(SoftError, "Found no log entries for group"):
            self.message_log.remove_logs(unchecked(object()), groups, group.raw_bytes)

    def test_group_removal_recovers_from_invalid_incomplete_and_unreadable_payloads(self) -> None:
        """Discard incomplete group assembly state when reconstruction cannot finish."""
        owner, remote = profile(22), contact(23)

        selected = GroupID(b'q' * FieldLength.GROUP_ID)
        packet   = AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)
        selector = owner.public_bytes_raw + selected.raw_bytes
        groups   = unchecked(SimpleNamespace(get_group_by_id=Mock(return_value=SimpleNamespace(group_name=SimpleNamespace(value='Team')))))

        cases = ((Mock(side_effect=SoftError('bad')), True,  None),
                 (Mock(),                             False, None),
                 (Mock(),                             True,  SoftError('bad')))

        for add_packet, complete, fate_error in cases:
            with self.subTest(complete=complete, fate_error=fate_error is not None):
                self.message_log.insert_log_entry(owner.public_bytes_raw
                                                  + remote.public_bytes_raw
                                                  + b'\x00' * (FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER)
                                                  + Origin.USER
                                                  + packet)

                payload = unchecked(SimpleNamespace(
                    add_assembly_packet     = add_packet,
                    is_complete             = complete,
                    assemble_message_packet = Mock(return_value=bytes(9) + MessageHeader.GROUP_MESSAGE + bytes(8) + selected.raw_bytes),
                    clear_assembly_packets  = Mock()))

                fate = (patch.object(MessageLog, 'check_message_payload_fate', side_effect=fate_error) if fate_error else nullcontext())

                with patch('src.database.db_logs.MessageAssemblyPacket', side_effect=lambda value: value), \
                        patch.object(MessageLog, 'get_message_payload', return_value=payload), fate:
                    with self.assertRaisesRegex(SoftError, 'Found no log entries'):
                        self.message_log.remove_logs(unchecked(object()), groups, selector)
