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

import json
import unittest

from base64 import b64encode
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CryptoVarLength, DBName, FieldLength, KeyLength, ProgramID
from src.database.database import TFCEncryptedDatabase
from src.database.db_masterkey import MasterKey
from src.database.db_scheduled_messages import MAX_SEND_AT, ScheduledMessage, ScheduledMessages, validate_send_time
from tests.factories import create_contact


class TestScheduledMessages(unittest.TestCase):
    """Test authenticated schedule storage, migration, and failed writes."""

    def setUp(self) -> None:
        """Create a real encrypted store, isolated from the user's databases."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        working_dir = patch('src.database.database.get_working_dir', return_value=directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)

        self.master_key = MasterKey.__new__(MasterKey)
        self.master_key.replace_active_key(b'k' * KeyLength.SYMMETRIC_KEY)

        self.database = TFCEncryptedDatabase(DBName.SCHEDULED_MESSAGES, self.master_key, ProgramID.TX)
        self.contact  = create_contact()
        self.message  = ScheduledMessage(UUID(int=1), 200, self.contact.profile_pub_key,
                                         WindowUID.for_contact(self.contact), 'Hyvää päivää')

    def stored_record(self) -> dict[str, object]:
        """Build a JSON record in the expected database format."""
        message = self.message
        return {'id'         : message.schedule_id.hex,
                'send_at'    : message.send_at,
                'profile'    : message.profile.onion_address,
                'window_uid' : b64encode(message.window_uid.raw_bytes).decode(),
                'text'       : message.text}

    def test_schedule_round_trips_and_orders_messages_within_each_window(self) -> None:
        """Save, sort, reschedule, and delete records without mixing conversations."""
        store = ScheduledMessages(self.master_key)
        self.assertIsNone(store.next_send_at())
        self.assertFalse(store.has_for_window(self.message.window_uid))

        earlier = replace(self.message, schedule_id=UUID(int=2), send_at=100)
        other   = replace(self.message, schedule_id=UUID(int=3), send_at=150,
                          window_uid=WindowUID.for_contact(create_contact('Bob')))
        for message in (self.message, earlier, other):
            store.save(message)

        restored = ScheduledMessages(self.master_key)
        self.assertEqual(restored.next_send_at(), 100)
        self.assertTrue(restored.has_for_window(self.message.window_uid))
        self.assertEqual(restored.for_window(self.message.window_uid), (earlier, self.message))
        self.assertEqual(restored.for_window(other.window_uid), (other,))
        self.assertEqual(restored.due(150), [earlier, other])

        rescheduled = replace(earlier, send_at=300)
        restored.save(rescheduled)
        restored.delete(self.message.schedule_id)
        restored.delete(other.schedule_id)

        reopened = ScheduledMessages(self.master_key)
        self.assertEqual(reopened.get(earlier.schedule_id), rescheduled)
        self.assertEqual(reopened.next_send_at(), 300)
        with self.assertRaisesRegex(ValidationError, 'no longer scheduled'):
            reopened.get(self.message.schedule_id)

    def test_recovers_a_committed_schedule_from_its_temporary_file(self) -> None:
        """Reuse the authenticated temporary snapshot when the active file is missing."""
        store = ScheduledMessages(self.master_key)
        store.save(self.message)
        path = Path(self.database.path_to_db)
        path.rename(self.database.path_to_temp_db)

        restored = ScheduledMessages(self.master_key)

        self.assertEqual(restored.get(self.message.schedule_id), self.message)
        self.assertTrue(path.is_file())
        self.assertFalse(Path(self.database.path_to_temp_db).exists())

    def test_legacy_contact_record_is_rewritten_with_its_profile_scoped_window(self) -> None:
        """Migrate old contact addresses while preserving adjacent current records."""
        old_record = self.stored_record()
        old_record['contact'] = self.contact.onion_pub_key.onion_address
        del old_record['window_uid']

        current_record = self.stored_record() | {'id': UUID(int=2).hex}
        self.database.store_database(json.dumps([old_record, current_record]).encode())

        restored = ScheduledMessages(self.master_key)

        self.assertEqual(restored.get(self.message.schedule_id), self.message)
        self.assertEqual(json.loads(self.database.load_database()), [self.stored_record(), current_record])

    def test_rejects_malformed_authenticated_schedule_records(self) -> None:
        """Reject invalid fields, duplicate IDs, and invalid encodings before adopting a schedule."""
        record = self.stored_record()

        # Flip an unused padding bit while retaining the decoded window bytes.
        alternate_uid = b64encode(bytes(CryptoVarLength.BLAKE2_DIGEST)).decode()[:-2] + 'B='

        invalid_schedules = (
            ('wrong root', record, 'Invalid scheduled messages database'),
            ('wrong record type', [None], 'Invalid scheduled message fields'),
            ('extra field', [record | {'extra': True}], 'Invalid scheduled message fields'),
            ('non-string ID', [record | {'id': 1}], 'Invalid scheduled message'),
            ('fractional deadline', [record | {'send_at': 1.5}], 'Invalid scheduled message'),
            ('boolean deadline', [record | {'send_at': True}], 'Invalid scheduled message'),
            ('zero deadline', [record | {'send_at': 0}], 'Invalid scheduled message'),
            ('deadline overflow', [record | {'send_at': MAX_SEND_AT + 1}], 'Invalid scheduled message'),
            ('non-string profile', [record | {'profile': None}], 'Invalid scheduled message'),
            ('non-string text', [record | {'text': 123}], 'Invalid scheduled message'),
            ('blank text', [record | {'text': '  '}], 'Invalid scheduled message'),
            ('oversize text', [record | {'text': 'x' * (FieldLength.MESSAGE_MAX_LEN + 1)}], 'Invalid scheduled message'),
            ('hyphenated schedule ID', [record | {'id': str(self.message.schedule_id)}],
             'Scheduled message ID or profile address did not match the stored format'),
            ('lone surrogate', [record | {'text': '\ud800'}], 'surrogates not allowed'),
            ('non-string window ID', [record | {'window_uid': 1}], 'Invalid scheduled conversation'),
            ('short window ID', [record | {'window_uid': 'YQ=='}], 'Invalid scheduled conversation ID'),
            ('alternate window ID encoding', [record | {'window_uid': alternate_uid}],
             'Invalid scheduled conversation ID'),
            ('invalid base64', [record | {'window_uid': '@'}], 'Only base64 data is allowed'),
            ('duplicate ID', [record, record], 'Duplicate scheduled message'),
        )
        with patch('src.common.exceptions.graceful_exit'):
            for label, records, reason in invalid_schedules:
                with self.subTest(record=label):
                    plaintext = json.dumps(records).encode()
                    self.database.store_database(plaintext)
                    with self.assertRaisesRegex(CriticalError, 'Invalid scheduled messages database') as failure:
                        ScheduledMessages(self.master_key)
                    self.assertRegex(str(failure.exception.__cause__), reason)
                    self.assertEqual(self.database.load_database(), plaintext)

    def test_rejects_legacy_contact_address_if_resolved_identity_differs(self) -> None:
        """Reject saved addresses that differ from the address parser's output."""
        legacy = self.stored_record()
        legacy['contact'] = self.contact.onion_pub_key.onion_address
        del legacy['window_uid']
        self.database.store_database(json.dumps([legacy]).encode())

        different_contact = create_contact('Bob')
        with patch.object(OnionPublicKeyContact, 'from_onion_address', return_value=different_contact.onion_pub_key), \
                patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Invalid scheduled messages database') as failure:
                ScheduledMessages(self.master_key)
        self.assertEqual(str(failure.exception.__cause__), 'Scheduled contact address did not match the stored format.')

    def test_rejected_writes_leave_memory_and_disk_unchanged(self) -> None:
        """Retain the last committed schedule when a new snapshot cannot be written."""
        store = ScheduledMessages(self.master_key)
        store.save(self.message)
        before     = Path(self.database.path_to_db).read_bytes()
        new_draft  = replace(self.message, schedule_id=UUID(int=2))
        byte_limit = len(self.database.load_database())

        with patch('src.database.db_scheduled_messages.SCHEDULED_MESSAGES_MAX_BYTES', byte_limit):
            with self.assertRaisesRegex(ValidationError, 'database is full'):
                store.save(new_draft)

        with patch.object(TFCEncryptedDatabase, 'store_database', side_effect=SystemExit(7)):
            with self.assertRaises(SystemExit) as interrupt:
                store.delete(self.message.schedule_id)
        self.assertEqual(interrupt.exception.code, 7)

        with patch.object(TFCEncryptedDatabase, 'store_database', side_effect=self.fail_database_write), \
                patch('src.common.exceptions.graceful_exit', side_effect=SystemExit(1)):
            with self.assertRaisesRegex(OSError, 'Writing the scheduled messages database failed'):
                store.delete(self.message.schedule_id)

        self.assertEqual(store.for_window(self.message.window_uid), (self.message,))
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), before)

    @staticmethod
    def fail_database_write(_plaintext: bytes) -> None:
        """Simulate the database's fatal write path."""
        raise CriticalError('Write failed.')

    def test_rekey_stages_the_current_schedule_with_the_migration_id(self) -> None:
        """Pass the serialized snapshot to the encrypted database during key rotation."""
        store = ScheduledMessages(self.master_key)
        store.save(self.message)
        new_key = MasterKey.__new__(MasterKey)

        with patch.object(TFCEncryptedDatabase, 'rekey_to_temp_db') as rekey:
            store.rekey_to_temp_db(new_key, migration_id='migration')

        rekey.assert_called_once_with(new_key, self.database.load_database(), migration_id='migration')

    def test_send_time_is_strictly_future_and_within_the_supported_range(self) -> None:
        """Accept the next second and the latest supported deadline."""
        with patch('src.database.db_scheduled_messages.time', return_value=100):
            validate_send_time(101)
            validate_send_time(MAX_SEND_AT)
            for send_at in (99, 100, MAX_SEND_AT + 1):
                with self.subTest(send_at=send_at):
                    with self.assertRaisesRegex(ValidationError, 'Choose a future date and time'):
                        validate_send_time(send_at)
