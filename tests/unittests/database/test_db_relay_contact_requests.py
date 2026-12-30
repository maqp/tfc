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

from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional as O
from unittest.mock import patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID
from src.common.types_custom import BoolReplaceDB
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase
from src.database.db_relay_contact_requests import RelayContactRequests
from tests.factories import nick_to_contact_pub_key


class MemoryBufferDatabase(TFCBufferKeyDatabase):
    """Retain encrypted-database plaintext and model the database path."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an in-memory database backed by a path marker."""
        self._path_to_db : str      = str(path)
        self.plaintext   : O[bytes] = plaintext
        self.store_calls : int      = 0
        super().__init__('requests', BufferKey(b'\x70' * 32), ProgramID.RP)
        if plaintext is not None:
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
        """Retain plaintext and record one database write."""
        self.plaintext = data_to_write
        self.store_calls += 1
        Path(self.path_to_db).touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously retained plaintext."""
        if self.plaintext is None:
            raise RuntimeError('The test database had no stored plaintext.')
        if max_bytes is not None and len(self.plaintext) > max_bytes:
            raise AssertionError('Test database exceeded its byte limit.')
        return self.plaintext


class SmallRelayLimits:
    """Provide a small cache limit for deterministic eviction testing."""

    CONTACT_REQUEST_CACHE_SIZE = 2


class TestRelayContactRequests(unittest.TestCase):
    """Test request ordering, storage, restoration, and strict validation."""

    def setUp(self) -> None:
        """Create isolated in-memory storage and valid Relay accounts."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.alice     = nick_to_contact_pub_key('Alice').onion_address
        self.bob       = nick_to_contact_pub_key('Bob').onion_address
        self.carol     = nick_to_contact_pub_key('Carol').onion_address
        self.profile   = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x81' * 32))
        self.timestamp = datetime(2026, 9, 11, 12, 34, 56, 123456, tzinfo=timezone.utc)

    def build(self,
              plaintext : O[bytes] = None,
              create    : bool     = True,
              ) -> tuple[RelayContactRequests, MemoryBufferDatabase]:
        """Construct the subject with a persistent BufferKey-database double."""
        database = MemoryBufferDatabase(Path(self.directory.name) / 'requests', plaintext)
        with patch('src.database.db_relay_contact_requests.TFCBufferKeyDatabase', return_value=database):
            requests = RelayContactRequests(BufferKey(b'\x71' * 32),
                                            ProgramID.RP,
                                            create=create,
                                            profile_pub_key=self.profile)
        return requests, database

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Request Mutation and Order                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_add_replace_remove_and_store_requests_in_chronological_order(self) -> None:
        """Move replacements to the end and persist only actual removals."""
        requests, database = self.build()
        self.assertEqual(database.store_calls, 1)

        requests.add_contact_request(self.timestamp, self.alice)
        requests.add_contact_request(self.timestamp.replace(second=57), self.bob, self.carol)
        requests.add_contact_request(self.timestamp.replace(second=58), self.alice, self.bob)

        self.assertEqual(requests.get_list_of_contact_requests(), [
            (self.timestamp.replace(second=57), self.bob, self.carol),
            (self.timestamp.replace(second=58), self.alice, self.bob),
        ])
        expected_payload = {'requests': [
            {'timestamp': self.timestamp.replace(second=57).isoformat(),
             'address': self.bob, 'source_address': self.carol},
            {'timestamp': self.timestamp.replace(second=58).isoformat(),
             'address': self.alice, 'source_address': self.bob},
        ]}
        self.assertEqual(database.load_database(),
                         json.dumps(expected_payload,
                                    allow_nan  = False,
                                    separators = (',', ':')).encode())

        store_calls = database.store_calls
        self.assertFalse(requests.remove_contact_request(self.carol))
        self.assertEqual(database.store_calls, store_calls)
        self.assertTrue(requests.remove_contact_request(self.bob))
        self.assertEqual(requests.get_list_of_contact_requests(), [
            (self.timestamp.replace(second=58), self.alice, self.bob),
        ])
        self.assertEqual(database.store_calls, store_calls + 1)

    def test_cache_discards_oldest_request_when_limit_is_exceeded(self) -> None:
        """Keep the configured newest requests when the cache reaches its limit."""
        with patch('src.database.db_relay_contact_requests.RelayLimits', SmallRelayLimits):
            requests, _ = self.build()
            requests.add_contact_request(self.timestamp, self.alice)
            requests.add_contact_request(self.timestamp.replace(second=57), self.bob)
            requests.add_contact_request(self.timestamp.replace(second=58), self.carol)

        self.assertEqual(requests.get_list_of_contact_requests(), [
            (self.timestamp.replace(second=57), self.bob, ''),
            (self.timestamp.replace(second=58), self.carol, ''),
        ])

    def test_absent_database_can_remain_empty_when_creation_is_disabled(self) -> None:
        """Do not create a database merely to expose an empty request collection."""
        requests, database = self.build(create=False)

        self.assertEqual(requests.get_list_of_contact_requests(), [])
        self.assertIsNone(database.plaintext)
        self.assertEqual(database.store_calls, 0)

    def test_database_factory_uses_profile_specific_name_and_key(self) -> None:
        """Scope the BufferKey database to the supplied Relay profile."""
        database      = MemoryBufferDatabase(Path(self.directory.name) / 'factory')
        buffer_key    = BufferKey(b'\x72' * 32)
        expected_name = profile_buffer_database_name(DBName.RELAY_CONTACT_REQUESTS, self.profile)
        with patch('src.database.db_relay_contact_requests.TFCBufferKeyDatabase',
                   return_value=database) as factory:
            RelayContactRequests(buffer_key, ProgramID.RP, profile_pub_key=self.profile)

        factory.assert_called_once_with(expected_name, buffer_key, ProgramID.RP)
        self.assertEqual(database.store_calls, 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Loading and Validation                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_stored_requests_round_trip_without_changing_timestamps(self) -> None:
        """Restore saved requests from an existing database."""
        requests, database = self.build()
        requests.add_contact_request(self.timestamp, self.alice, self.bob)

        restored, restored_database = self.build(database.load_database())

        self.assertEqual(restored.get_list_of_contact_requests(), [
            (self.timestamp, self.alice, self.bob),
        ])
        self.assertEqual(restored_database.store_calls, 0)

    def test_add_rejects_invalid_values_before_mutating_requests(self) -> None:
        """Validate timestamp, requester, and optional source before storage."""
        requests, database = self.build(create=False)

        for timestamp, address, source_address, message in (
            ('2026-09-11', self.alice, '', 'timestamp'),
            (self.timestamp, 7, '', 'address was not a string'),
            (self.timestamp, 'invalid', '', 'address length'),
            (self.timestamp, self.alice, 7, 'source address was not a string'),
            (self.timestamp, self.alice, 'invalid', 'address length'),
        ):
            with self.subTest(timestamp=timestamp, address=address, source_address=source_address):
                with self.assertRaisesRegex(ValidationError, message):
                    requests.add_contact_request(timestamp, address, source_address)  # type: ignore[arg-type]

        self.assertEqual(requests.get_list_of_contact_requests(), [])
        self.assertEqual(database.store_calls, 0)
        with self.assertRaisesRegex(ValidationError, 'address was not a string'):
            requests.remove_contact_request(7)  # type: ignore[arg-type]

    def test_load_rejects_every_invalid_json_record_shape(self) -> None:
        """Reject corruption rather than accepting partial or ambiguous request state."""
        record = {'timestamp': self.timestamp.isoformat(), 'address': self.alice, 'source_address': self.bob}
        invalid_payloads = (
            (b'\xff', 'invalid JSON'),
            (b'{', 'invalid JSON'),
            (json.dumps([]).encode(), 'invalid layout'),
            (json.dumps({'requests': [], 'extra': 1}).encode(), 'invalid layout'),
            (json.dumps({'requests': {}}).encode(), 'invalid record list'),
            (json.dumps({'requests': [record] * 301}).encode(), 'maximum size'),
            (json.dumps({'requests': [[]]}).encode(), 'invalid record'),
            (json.dumps({'requests': [{'timestamp': self.timestamp.isoformat(), 'address': self.alice}]}).encode(), 'invalid record'),
            (json.dumps({'requests': [{'timestamp': 1, 'address': self.alice, 'source_address': ''}]}).encode(), 'invalid field'),
            (json.dumps({'requests': [{'timestamp': self.timestamp.isoformat(), 'address': 1, 'source_address': ''}]}).encode(), 'invalid field'),
            (json.dumps({'requests': [{'timestamp': self.timestamp.isoformat(), 'address': self.alice, 'source_address': 1}]}).encode(), 'invalid field'),
            (json.dumps({'requests': [{'timestamp': 'yesterday', 'address': self.alice, 'source_address': ''}]}).encode(), 'invalid timestamp'),
            (json.dumps({'requests': [{'timestamp': '2026-09-11T12:34:56.123456Z', 'address': self.alice, 'source_address': ''}]}).encode(), 'timestamp did not match the saved ISO format'),
            (json.dumps({'requests': [{'timestamp': self.timestamp.isoformat(), 'address': 'invalid', 'source_address': ''}]}).encode(), 'address length'),
            (json.dumps({'requests': [{'timestamp': self.timestamp.isoformat(), 'address': self.alice, 'source_address': 'invalid'}]}).encode(), 'address length'),
            (json.dumps({'requests': [record, record]}).encode(), 'duplicate address'),
        )

        for plaintext, message in invalid_payloads:
            with self.subTest(plaintext=plaintext):
                with self.assertRaisesRegex(ValidationError, message):
                    self.build(plaintext)
