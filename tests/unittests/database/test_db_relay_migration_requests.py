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

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import patch

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID, RelayLimits
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase, TFCDatabase
from src.database.db_relay_migration_requests import RelayMigrationRequests
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestRelayMigrationRequests(unittest.TestCase):
    """Check that notices stay with their profile and dismissals survive reloads."""

    def setUp(self) -> None:
        """Create a real encrypted cache inside an isolated temporary directory."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        working_dir = patch('src.database.database.get_working_dir', return_value=directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)

        self.buffer_key = BufferKey(b'\x71' * 32)
        self.profile    = nick_to_profile_pub_key('Work')
        self.alice      = nick_to_contact_pub_key('Alice').onion_address
        self.bob        = nick_to_contact_pub_key('Bob').onion_address
        self.carol      = nick_to_contact_pub_key('Carol').onion_address
        self.timestamp  = datetime(2026, 10, 8, 12, 34, 56, 123456, tzinfo=timezone.utc)

        database_name = profile_buffer_database_name(DBName.RELAY_MIGRATION_REQUESTS, self.profile)
        self.database = TFCBufferKeyDatabase(database_name, self.buffer_key, ProgramID.RP)
        self.requests = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)

    def load_plaintext(self, plaintext: bytes) -> RelayMigrationRequests:
        """Encrypt supplied cache contents and reopen through the public constructor."""
        self.database.store_database(plaintext)
        return RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Profile Storage and Order                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_new_cache_persists_an_encrypted_empty_record_list(self) -> None:
        """Create an empty cache that another instance can reopen without writing."""
        self.assertEqual(self.requests.get_list_of_migration_requests(), [])
        self.assertEqual(self.database.load_database(), b'{"requests":[]}')
        self.assertNotEqual(Path(self.database.path_to_db).read_bytes(), b'{"requests":[]}')
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_requests(), [])

    def test_database_factory_receives_the_profile_name_key_and_program(self) -> None:
        """Bind encrypted storage to the supplied local profile and Relay key."""
        expected_name = f'{DBName.RELAY_MIGRATION_REQUESTS}_{self.profile.public_bytes_raw.hex()}'
        with patch('src.database.db_relay_migration_requests.TFCBufferKeyDatabase',
                   wraps=TFCBufferKeyDatabase) as factory:
            RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        factory.assert_called_once_with(expected_name, self.buffer_key, ProgramID.RP)

    def test_profiles_keep_independent_notices_for_the_same_existing_address(self) -> None:
        """Do not share migration notices or dismissals across local profiles."""
        other_profile = nick_to_profile_pub_key('Home')
        other = RelayMigrationRequests(self.buffer_key, ProgramID.RP, other_profile)
        self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
        self.assertEqual(other.get_list_of_migration_requests(), [])
        other.add_migration_request(self.timestamp, self.alice, self.carol)
        self.assertTrue(self.requests.remove_migration_request(self.alice))

        restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, other_profile)
        self.assertEqual(restored.get_list_of_migration_requests(), [(self.timestamp, self.alice, self.carol)])
        self.assertEqual(self.requests.get_list_of_migration_requests(), [])

    def test_replacement_moves_to_end_of_receipt_order_and_preserves_saved_fields(self) -> None:
        """Replace an account's notice by receipt order rather than its timestamp."""
        newer_time = self.timestamp + timedelta(seconds=1)
        older_time = self.timestamp - timedelta(days=1)
        self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
        self.requests.add_migration_request(newer_time, self.carol, self.bob)
        self.requests.add_migration_request(older_time, self.alice, self.carol)
        expected = [(newer_time, self.carol, self.bob), (older_time, self.alice, self.carol)]
        self.assertEqual(self.requests.get_list_of_migration_requests(), expected)
        payload = {'requests': [
            {'timestamp': newer_time.isoformat(), 'existing_address': self.carol, 'new_address': self.bob},
            {'timestamp': older_time.isoformat(), 'existing_address': self.alice, 'new_address': self.carol},
        ]}
        self.assertEqual(self.database.load_database(),
                         json.dumps(payload, allow_nan=False, separators=(',', ':')).encode())
        restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_requests(), expected)

    def test_round_trip_preserves_naive_and_offset_timestamps_exactly(self) -> None:
        """Retain microseconds and timezone representation when reopening stored notices."""
        naive  = self.timestamp.replace(tzinfo=None)
        offset = self.timestamp.astimezone(timezone(timedelta(hours=5, minutes=30)))
        self.requests.add_migration_request(naive, self.alice, self.carol)
        self.requests.add_migration_request(offset, self.bob, self.carol)

        restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        notices = restored.get_list_of_migration_requests()
        self.assertEqual(notices, [(naive, self.alice, self.carol), (offset, self.bob, self.carol)])
        self.assertEqual([timestamp.isoformat() for timestamp, _, _ in notices],
                         [naive.isoformat(), offset.isoformat()])
        notices.clear()
        self.assertEqual(len(restored.get_list_of_migration_requests()), 2)

    def test_cache_eviction_keeps_replaced_and_newly_received_notices(self) -> None:
        """Evict the oldest receipt after a replacement refreshes its position."""
        with patch('src.database.db_relay_migration_requests.RelayLimits',
                   spec=RelayLimits, MIGRATION_REQUEST_CACHE_SIZE=2):
            self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
            self.requests.add_migration_request(self.timestamp, self.bob, self.carol)
            self.requests.add_migration_request(self.timestamp, self.alice, self.carol)
            self.requests.add_migration_request(self.timestamp, self.carol, self.alice)
            restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        expected = [(self.timestamp, self.alice, self.carol), (self.timestamp, self.carol, self.alice)]
        self.assertEqual(self.requests.get_list_of_migration_requests(), expected)
        self.assertEqual(restored.get_list_of_migration_requests(), expected)

    def test_dismissal_persists_and_an_absent_address_does_not_write(self) -> None:
        """Dismiss only the requested notice and avoid writing for an absent account."""
        self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
        self.requests.add_migration_request(self.timestamp, self.bob, self.carol)
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            self.assertFalse(self.requests.remove_migration_request(self.carol))
        self.assertTrue(self.requests.remove_migration_request(self.alice))
        restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_requests(), [(self.timestamp, self.bob, self.carol)])
        self.assertFalse(self.requests.remove_migration_request(self.alice))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Failed Persistence and Input                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_failed_add_keeps_memory_and_disk_unchanged_even_when_eviction_would_occur(self) -> None:
        """Do not publish a replacement or evict a notice before persistence succeeds."""
        self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
        self.requests.add_migration_request(self.timestamp, self.bob, self.carol)
        expected   = self.requests.get_list_of_migration_requests()
        ciphertext = Path(self.database.path_to_db).read_bytes()

        with patch('src.database.db_relay_migration_requests.RelayLimits',
                   spec=RelayLimits, MIGRATION_REQUEST_CACHE_SIZE=2):
            for existing, new in ((self.alice, self.carol), (self.carol, self.alice)):
                with self.subTest(existing=existing), \
                        patch.object(TFCDatabase, 'store_database', side_effect=OSError('Disk full')):
                    with self.assertRaisesRegex(OSError, 'Disk full'):
                        self.requests.add_migration_request(self.timestamp, existing, new)
                self.assertEqual(self.requests.get_list_of_migration_requests(), expected)
                self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)
        restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_requests(), expected)

    def test_failed_dismissal_retains_the_notice_in_memory_and_on_disk(self) -> None:
        """Keep a notice recoverable when its dismissal cannot be saved."""
        self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
        ciphertext = Path(self.database.path_to_db).read_bytes()
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Disk full')):
            with self.assertRaisesRegex(OSError, 'Disk full'):
                self.requests.remove_migration_request(self.alice)
        self.assertEqual(self.requests.get_list_of_migration_requests(), [(self.timestamp, self.alice, self.bob)])
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)
        restored = RelayMigrationRequests(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_requests(), [(self.timestamp, self.alice, self.bob)])

    def test_add_rejects_invalid_types_and_addresses_without_writing(self) -> None:
        """Reject malformed input and same-account migration without repairing identities."""
        self.requests.add_migration_request(self.timestamp, self.alice, self.bob)
        expected   = self.requests.get_list_of_migration_requests()
        ciphertext = Path(self.database.path_to_db).read_bytes()
        invalid: tuple[tuple[object, object, object, str], ...] = (
            ('today', self.alice, self.bob, 'timestamp'),
            (self.timestamp, 7, self.bob, 'existing_address'),
            (self.timestamp, self.alice, 7, 'new_address'),
            (self.timestamp, 'invalid', self.bob, 'address length'),
            (self.timestamp, self.alice, 'invalid', 'address length'),
            (self.timestamp, self.alice.upper(), self.bob, 'lower case'),
            (self.timestamp, self.alice, self.bob.upper(), 'lower case'),
            (self.timestamp, ' ' + self.alice, self.bob, 'address length'),
            (self.timestamp, self.alice, self.bob + ' ', 'address length'),
            (self.timestamp, self.alice, self.alice, 'different new address'),
        )
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            for timestamp, existing, new, message in invalid:
                with self.subTest(timestamp=timestamp, existing=existing, new=new):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.requests.add_migration_request(cast(datetime, timestamp), cast(str, existing), cast(str, new))
        self.assertEqual(self.requests.get_list_of_migration_requests(), expected)
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)

    def test_dismissal_rejects_invalid_addresses_without_writing(self) -> None:
        """Validate dismissal identities even when they do not match a cached notice."""
        cases: tuple[tuple[object, str], ...] = ((7, 'existing_address'),
                                                 ('invalid', 'address length'),
                                                 (self.alice.upper(), 'lower case'))
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            for address, message in cases:
                with self.subTest(address=address):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.requests.remove_migration_request(cast(str, address))
        self.assertEqual(self.requests.get_list_of_migration_requests(), [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Stored Record Validation                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_load_rejects_invalid_utf8_and_json_with_the_original_cause(self) -> None:
        """Translate malformed encoded cache contents into a validation error."""
        for plaintext, cause in ((b'\xff', UnicodeDecodeError), (b'{', json.JSONDecodeError)):
            with self.subTest(plaintext=plaintext):
                with self.assertRaisesRegex(ValidationError, 'invalid JSON') as raised:
                    self.load_plaintext(plaintext)
                self.assertIsInstance(raised.exception.__cause__, cause)

    def test_load_rejects_invalid_layouts_lists_and_record_shapes(self) -> None:
        """Reject missing fields, unexpected fields and over-limit stored collections."""
        record: dict[str, object] = {'timestamp': self.timestamp.isoformat(),
                                    'existing_address': self.alice, 'new_address': self.bob}
        invalid: tuple[tuple[object, str], ...] = (
            ([], 'invalid layout'),
            ({}, 'invalid layout'),
            ({'requests': [], 'extra': 1}, 'invalid layout'),
            ({'requests': {}}, 'invalid record list'),
            ({'requests': [record] * (RelayLimits.MIGRATION_REQUEST_CACHE_SIZE + 1)}, 'invalid record list'),
            ({'requests': [[]]}, 'invalid record'),
            ({'requests': [{'timestamp': self.timestamp.isoformat(), 'existing_address': self.alice}]}, 'invalid record'),
            ({'requests': [dict(record, extra=1)]}, 'invalid record'),
            ({'requests': [record, record]}, 'duplicate address'),
        )
        for payload, message in invalid:
            with self.subTest(message=message, payload=payload):
                with self.assertRaisesRegex(ValidationError, message):
                    self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_invalid_timestamps_and_addresses(self) -> None:
        """Reject stored values that would require rewriting timestamps or identities."""
        record = {'timestamp': self.timestamp.isoformat(), 'existing_address': self.alice, 'new_address': self.bob}
        invalid: tuple[tuple[str, object, str], ...] = (
            ('timestamp', 7, 'timestamp'),
            ('timestamp', 'yesterday', 'invalid timestamp'),
            ('timestamp', '2026-10-08T12:34:56.123456Z', 'timestamp did not match the saved ISO format'),
            ('existing_address', 7, 'existing_address'),
            ('new_address', 7, 'new_address'),
            ('existing_address', 'invalid', 'address length'),
            ('new_address', 'invalid', 'address length'),
            ('existing_address', self.alice.upper(), 'lower case'),
            ('new_address', self.bob.upper(), 'lower case'),
            ('existing_address', ' ' + self.alice, 'address length'),
            ('new_address', self.bob + ' ', 'address length'),
            ('new_address', self.alice, 'different new address'),
        )
        for field, value, message in invalid:
            changed: dict[str, object] = dict(record)
            changed[field] = value
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(ValidationError, message):
                    self.load_plaintext(json.dumps({'requests': [changed]}).encode())


if __name__ == '__main__':
    unittest.main()
