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

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional as O
from unittest.mock import patch

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID, TFCSettingKey
from src.common.types_custom import BoolReplaceDB
from src.database.database import TFCBufferKeyDatabase
from src.database.db_settings_relay import RelaySettings


class MemoryDatabase(TFCBufferKeyDatabase):
    """Retain one replica's protected plaintext."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an isolated plaintext database double."""
        self._path_to_db = str(path)
        self.plaintext   = plaintext
        self.store_calls = 0
        super().__init__('settings', object.__new__(BufferKey), ProgramID.RP)
        if plaintext is not None:
            path.touch()

    @property
    def database_dir(self) -> str:
        """Return the isolated directory containing this replica."""
        return str(Path(self._path_to_db).parent)

    @property
    def path_to_db(self) -> str:
        """Return this replica's isolated path marker."""
        return self._path_to_db

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Retain plaintext and record one replica write."""
        _ = replace
        self.plaintext, self.store_calls = data_to_write, self.store_calls + 1
        Path(self.path_to_db).touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return retained plaintext or fail on an uninitialized double."""
        if self.plaintext is None:
            raise AssertionError('Missing test plaintext.')
        if max_bytes is not None and len(self.plaintext) > max_bytes:
            raise AssertionError('Test database exceeded its byte limit.')
        return self.plaintext


class TestRelaySettings(unittest.TestCase):
    """Test Relay settings mutation, replicas, and JSON validation."""

    def setUp(self) -> None:
        """Create an isolated directory for replica path markers."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def database(self, plaintext: O[bytes] = None) -> MemoryDatabase:
        """Create one isolated protected-database double."""
        return MemoryDatabase(Path(self.directory.name) / 'settings', plaintext)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Settings State                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_apply_and_individual_setters_persist_typed_snapshot(self) -> None:
        """Persist complete and incremental mutations as one typed snapshot."""
        database = self.database()
        settings = RelaySettings(database=database)
        settings.apply(allow_contact_requests=False, autoreplay_times=7)
        settings.set_allow_contact_requests(True)
        settings.set_autoreplay_times(8)
        self.assertEqual(settings.to_dict(), {
            TFCSettingKey.ALLOW_CONTACT_REQUESTS : True,
            TFCSettingKey.AUTOREPLAY_TIMES       : 8,
        })
        self.assertEqual(json.loads(database.load_database()), settings.to_dict())
        self.assertEqual(database.store_calls, 4)

    def test_unattached_state_rejects_explicit_storage(self) -> None:
        """Allow memory-only mutation while rejecting explicit database access."""
        settings = RelaySettings()
        settings.set_autoreplay_times(2)
        self.assertEqual(settings.autoreplay_times, 2)
        for method in (settings.store_settings, settings.load_settings):
            with unittest.TestCase.subTest(self, method=method.__name__):
                with self.assertRaisesRegex(RuntimeError, 'not attached'):
                    method()

    def test_failed_mutations_preserve_memory_and_persisted_state(self) -> None:
        """Keep the last valid snapshot when replay-count validation fails."""
        database = self.database()
        settings = RelaySettings(database=database)
        expected = settings.to_dict()

        with self.assertRaisesRegex(ValidationError, 'between 1 and 50'):
            settings.apply(allow_contact_requests = False,
                           autoreplay_times       = 0)
        with self.assertRaisesRegex(ValidationError, 'between 1 and 50'):
            settings.set_autoreplay_times(51)

        self.assertEqual(settings.to_dict(), expected)
        self.assertEqual(json.loads(database.load_database()), expected)
        self.assertEqual(database.store_calls, 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Replica and Record Safety                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_existing_replica_is_loaded_and_synchronized(self) -> None:
        """Load the first existing replica and synchronize later attachments."""
        record = json.dumps({'allow_contact_requests': False, 'autoreplay_times': 5}).encode()
        existing, fresh = self.database(record), MemoryDatabase(Path(self.directory.name) / 'fresh')
        settings = RelaySettings()
        settings._attach_databases([existing, fresh], prefer_memory=False)
        self.assertEqual(settings.to_dict(), {'allow_contact_requests': False, 'autoreplay_times': 5})
        self.assertEqual(json.loads(existing.load_database()), settings.to_dict())
        self.assertEqual(fresh.load_database(), existing.load_database())
        self.assertEqual((existing.store_calls, fresh.store_calls), (1, 1))
        settings.set_autoreplay_times(9)
        settings._attach_databases([fresh], prefer_memory=True)
        self.assertEqual(settings.autoreplay_times, 9)
        self.assertEqual((existing.store_calls, fresh.store_calls), (2, 3))

    def test_buffer_key_attachment_constructs_the_global_settings_database(self) -> None:
        """Construct the global protected settings database on initial and repeated attachment."""
        created: list[MemoryDatabase] = []
        names: list[str] = []

        def factory(name: str, _key: BufferKey, _program: ProgramID) -> MemoryDatabase:
            """Create and record one named replica double."""
            database = MemoryDatabase(Path(self.directory.name) / str(name))
            created.append(database)
            names.append(name)
            return database

        buffer_key = object.__new__(BufferKey)
        with patch('src.database.db_settings_relay.TFCBufferKeyDatabase', side_effect=factory):
            settings = RelaySettings(buffer_key=buffer_key)
            settings.attach_buffer_key(buffer_key, prefer_memory=True)
            settings.load_settings()

        self.assertEqual(len(created), 2)
        self.assertEqual(names, [str(DBName.RELAY_SETTINGS)] * 2)
        self.assertEqual([database.store_calls for database in created], [1, 1])

        unattached = RelaySettings()
        with self.assertRaisesRegex(RuntimeError, 'not attached'):
            unattached.store_settings()

    def test_rejects_malformed_json_layout_and_untyped_values(self) -> None:
        """Reject malformed records, schema drift, and invalid value domains."""
        valid = {'allow_contact_requests': True, 'autoreplay_times': 1}
        cases = ((b'\xff', 'malformed'),
                 (json.dumps([]                                     ).encode(), 'fields were invalid'),
                 (json.dumps({'allow_contact_requests': True}       ).encode(), 'fields were invalid'),
                 (json.dumps({**valid, 'allow_contact_requests': 1} ).encode(), 'must be boolean'),
                 (json.dumps({**valid, 'autoreplay_loop': False}    ).encode(), 'fields were invalid'),
                 (json.dumps({**valid, 'require_resends': False}    ).encode(), 'fields were invalid'),
                 (json.dumps({**valid, 'autoreplay_times': True}    ).encode(), 'autoreplay count'),
                 (json.dumps({**valid, 'autoreplay_times': 0}       ).encode(), 'autoreplay count'),
                 (json.dumps({**valid, 'autoreplay_times': 51}      ).encode(), 'autoreplay count'))
        for plaintext, message in cases:
            with unittest.TestCase.subTest(self, plaintext=plaintext):
                with self.assertRaisesRegex(ValidationError, message):
                    RelaySettings(database=self.database(plaintext))

        maximum = json.dumps({**valid, 'autoreplay_times': 50}).encode()
        self.assertEqual(RelaySettings(database=self.database(maximum)).autoreplay_times, 50)

    def test_detaching_replicas_preserves_memory_without_writing(self) -> None:
        """Retain settings when all protected replicas are detached."""
        database = self.database()
        settings = RelaySettings(database=database)
        settings._attach_databases([], prefer_memory=False)
        settings.set_autoreplay_times(3)
        self.assertEqual(settings.autoreplay_times, 3)
        self.assertEqual(database.store_calls, 1)
        with self.assertRaisesRegex(RuntimeError, 'not attached'):
            settings.store_settings()
