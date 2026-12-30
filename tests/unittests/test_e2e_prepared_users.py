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
from unittest.mock import patch

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.argon2_salt import Argon2Salt
from src.common.crypto.password import Password
from src.common.statics import (
    LOGIN_DATABASE_MARKER,
    BufferFileDir,
    BufferFileName,
    CryptoVarLength,
    DataDir,
    DBName,
    KeyLength,
    ProgramID,
)
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.common.utils.encoding import int_to_bytes
from src.database.db_masterkey import MasterKey
from tests.end_to_end.common.argon2 import TEST_ARGON2_MEMORY_COST, TEST_ARGON2_MEMORY_LIMIT, small_argon2_costs
from tests.end_to_end.common.prepared_users import (
    PREPARED_USERS_RECORD,
    PREPARED_USERS_VERSION,
    USERS,
    prepared_test_users,
)


def write_prepared_users(setup: Path, memory_cost: int = TEST_ARGON2_MEMORY_COST) -> None:
    """Write fixture metadata and login records without deriving any keys."""
    record = (LOGIN_DATABASE_MARKER + bytes(KeyLength.ARGON2_SALT) + bytes(CryptoVarLength.BLAKE2_DIGEST)
              + int_to_bytes(1) + int_to_bytes(memory_cost) + int_to_bytes(1))
    for side in USERS:
        directory = setup / side / DataDir.USER_DATA
        directory.mkdir(parents=True, exist_ok=True)
        for program in (ProgramID.TX, ProgramID.RX):
            (directory / f'{program}_{DBName.LOGIN_DATA}').write_bytes(record + blake2b(record))
    (setup / 'setup.json').write_text(json.dumps(PREPARED_USERS_RECORD), encoding='utf-8')


class TestE2EPreparedUsers(unittest.TestCase):
    """Check that saved E2E fixtures are suitable for reuse."""

    def test_build_compatible_cache_alongside_unversioned_users(self) -> None:
        """Build a replacement once and preserve the original fixture."""
        setup = Path(self.enterContext(TemporaryDirectory())) / 'prepared'
        write_prepared_users(setup)
        manifest = setup / 'setup.json'
        legacy   = PREPARED_USERS_RECORD.copy()
        del legacy['version']
        stored = json.dumps(legacy)
        manifest.write_text(stored, encoding='utf-8')

        replacement = setup / f'format-{PREPARED_USERS_VERSION}'
        with patch('tests.end_to_end.common.prepared_users._build_test_users', side_effect=write_prepared_users) as build:
            self.assertEqual(prepared_test_users(setup), replacement)
            self.assertEqual(prepared_test_users(setup), replacement)
            self.assertEqual(manifest.read_text(encoding='utf-8'), stored)
            build.assert_called_once_with(replacement)

    def test_build_low_cost_cache_alongside_expensive_logins(self) -> None:
        """Reuse a cheap cache and preserve old records when a rebuild is needed."""
        setup = Path(self.enterContext(TemporaryDirectory())) / 'prepared'
        write_prepared_users(setup, TEST_ARGON2_MEMORY_LIMIT)
        with patch('tests.end_to_end.common.prepared_users._build_test_users', side_effect=write_prepared_users) as build:
            self.assertEqual(prepared_test_users(setup), setup)
            build.assert_not_called()

            write_prepared_users(setup, 512 * 1024)
            login  = setup / 'alice' / DataDir.USER_DATA / f'{ProgramID.TX}_{DBName.LOGIN_DATA}'
            stored = login.read_bytes()
            low_cost_setup = prepared_test_users(setup)
            self.assertEqual(low_cost_setup, setup / 'low-argon2')
            self.assertEqual(prepared_test_users(setup), low_cost_setup)
            self.assertEqual(login.read_bytes(), stored)
            build.assert_called_once_with(low_cost_setup)

    def test_build_clean_cache_alongside_queued_deliveries(self) -> None:
        """Preserve old fixtures and reuse the replacement on later runs."""
        for directory, prefix in ((BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, BufferFileName.RELAY_BUF_OUTGOING_MESSAGE),
                                  (BufferFileDir.RELAY_BUF_OUTGOING_FILES, BufferFileName.RELAY_BUF_OUTGOING_FILE)):
            with self.subTest(directory=directory), TemporaryDirectory() as temporary:
                setup  = Path(temporary) / 'prepared'
                buffer = setup / 'david' / directory / 'contact'
                buffer.mkdir(parents=True)
                write_prepared_users(setup)
                (buffer / 'rp_pending_messages').touch()

                with patch('tests.end_to_end.common.prepared_users._build_test_users', side_effect=write_prepared_users) as build:
                    self.assertEqual(prepared_test_users(setup), setup)
                    build.assert_not_called()

                    queued = buffer / f'{prefix}.0'
                    queued.write_bytes(b'queued fixture data')
                    replacement = setup / 'acknowledged'
                    self.assertEqual(prepared_test_users(setup), replacement)
                    self.assertEqual(prepared_test_users(setup), replacement)
                    self.assertEqual(queued.read_bytes(), b'queued fixture data')
                    build.assert_called_once_with(replacement)

    def test_master_key_derivation_checks_memory_before_calling_argon2(self) -> None:
        """Pass an accepted saved cost through and refuse an expensive allocation."""
        password    = Password('prepared account password')
        salt        = Argon2Salt()
        time_cost   = IntArgon2TimeCost(1)
        parallelism = IntArgon2Parallelism(1)
        high_cost   = IntArgon2MemoryCost(512 * 1024)
        with patch('tests.end_to_end.common.argon2.argon2_kdf', return_value=bytes(32)) as kdf, small_argon2_costs():
            with self.assertRaisesRegex(ValueError, '524288 KiB'):
                MasterKey.timed_key_derivation(password, salt, time_cost, high_cost, parallelism)
            kdf.assert_not_called()

            MasterKey.timed_key_derivation(password, salt, time_cost, TEST_ARGON2_MEMORY_LIMIT, parallelism)
            kdf.assert_called_once_with(password, salt, time_cost, TEST_ARGON2_MEMORY_LIMIT, parallelism)
