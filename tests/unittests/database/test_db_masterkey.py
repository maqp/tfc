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
from typing import Any
from unittest.mock import call, Mock, patch

from src.common.crypto.algorithms.argon2 import argon2_kdf
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.argon2_salt import Argon2Salt
from src.common.crypto.keys.keys_symmetric import MasterKeyRekeying, SymmetricKey
from src.common.crypto.password import Password
from src.common.exceptions import InvalidPassword, SoftError
from src.common.statics import Argon2Literals, CompoundFieldLength, CryptoVarLength, DBName, FieldLength, KeyDBMgmt, KeyLength, LocalKeyDBMgmt, LogWriterMgmt, ProgramID
from src.common.types_custom import BoolAuthenticate, BoolRekeyDB, BoolReplaceDB, IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.common.utils.encoding import int_to_bytes
from src.common.utils.io import read_bounded_file
from src.database.db_masterkey import MasterKey
from src.database.size_limits import encrypted_database_size_limit
from tests.end_to_end.common.argon2 import small_argon2_costs


class MemoryDatabase:
    """Retain login records without touching the filesystem."""

    database_name = DBName.LOGIN_DATA
    database_dir  = 'login-directory'
    path_to_db    = 'login-data'

    def __init__(self, data: bytes = b'') -> None:
        """Create an empty or preloaded login database."""
        self.data   = data
        self.stored = []  # type: list[bytes]

    def load_database(self) -> bytes:
        """Return the current login record."""
        return self.data

    def store_database(self, data: bytes) -> None:
        """Replace the login record and retain its write history."""
        self.data = data
        self.stored.append(data)


class CriticalErrorStub(Exception):
    """Replace process-exiting CriticalError at failure boundaries."""


def unchecked(value: object) -> Any:
    """Return a deliberate test double without static narrowing."""
    return value


def raw_key(byte: bytes = b'k') -> bytes:
    """Return deterministic master-key bytes of the required length."""
    return byte * KeyLength.SYMMETRIC_KEY


class TestMasterKey(unittest.TestCase):
    """Test master-key derivation, persistence, routing, and authentication."""

    def setUp(self) -> None:
        """Create a deterministic MasterKey shell without deriving a real key."""
        self.database   = MemoryDatabase()
        self.master_key = MasterKey.__new__(MasterKey)
        self.enterContext(patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=1))

        setattr(self.master_key, '_MasterKey__database',                     self.database)
        setattr(self.master_key, '_MasterKey__program_id',                   ProgramID.TX)
        setattr(self.master_key, '_MasterKey__local_test',                   False)
        setattr(self.master_key, '_MasterKey__password_provider',            lambda _purpose: Password('password'))
        setattr(self.master_key, '_MasterKey__cached_data',                  None)
        setattr(self.master_key, '_MasterKey__derivation_progress_callback', None)
        setattr(self.master_key, '_MasterKey__cost_progress_callback',       None)
        setattr(self.master_key, '_MasterKey__master_key',                   SymmetricKey(raw_key()))
        setattr(self.master_key, '_MasterKey__cached_master_key',            None)
        setattr(self.master_key, '_MasterKey__master_key_hash',              blake2b(raw_key()))
        setattr(self.master_key, '_MasterKey__salt',                         Argon2Salt(b's' * KeyLength.ARGON2_SALT))
        setattr(self.master_key, '_MasterKey__time_cost',                    IntArgon2TimeCost(1))
        setattr(self.master_key, '_MasterKey__memory_cost',                  IntArgon2MemoryCost(8))
        setattr(self.master_key, '_MasterKey__parallelism',                  IntArgon2Parallelism(1))
        setattr(self.master_key, '_MasterKey__cached_master_key_hash',       None)
        setattr(self.master_key, '_MasterKey__cached_salt',                  None)
        setattr(self.master_key, '_MasterKey__cached_time_cost',             None)
        setattr(self.master_key, '_MasterKey__cached_memory_cost',           None)
        setattr(self.master_key, '_MasterKey__cached_parallelism',           None)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Active Key Routing                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_crypto_routes_to_active_or_cached_key_with_exact_arguments(self) -> None:
        """Select the active key normally and the cached key while rekeying."""
        active = Mock(raw_bytes=raw_key(b'a'))
        cached = Mock(raw_bytes=raw_key(b'b'))
        active.encrypt_and_sign.return_value = b'active ciphertext'
        cached.encrypt_and_sign.return_value = b'cached ciphertext'
        active.auth_and_decrypt.return_value = b'active plaintext'
        cached.auth_and_decrypt.return_value = b'cached plaintext'
        setattr(self.master_key, '_MasterKey__master_key', active)
        setattr(self.master_key, '_MasterKey__cached_master_key', cached)

        self.assertEqual(self.master_key.encrypt_and_sign(b'data'),
                         b'active ciphertext')
        self.assertEqual(self.master_key.encrypt_and_sign(b'data', BoolRekeyDB(True)),
                         b'cached ciphertext')
        self.assertEqual(self.master_key.auth_and_decrypt(b'ciphertext', 'database', b'ad'),
                         b'active plaintext')
        self.assertEqual(self.master_key.auth_and_decrypt(b'ciphertext', rekey=BoolRekeyDB(True)),
                         b'cached plaintext')
        active.encrypt_and_sign.assert_called_once_with(b'data')
        cached.encrypt_and_sign.assert_called_once_with(b'data')
        active.auth_and_decrypt.assert_called_once_with(b'ciphertext', 'database', b'ad')
        cached.auth_and_decrypt.assert_called_once_with(b'ciphertext', '', b'')
        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, raw_key(b'a'))

    def test_replacing_active_key_discards_cached_rekeying_key(self) -> None:
        """Activate serialized key bytes and make the stale cached key unavailable."""
        setattr(self.master_key, '_MasterKey__cached_master_key', SymmetricKey(raw_key(b'b')))

        self.master_key.replace_active_key(raw_key(b'c'))

        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, raw_key(b'c'))
        with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
            with self.assertRaisesRegex(CriticalErrorStub, 'Master key is not available'):
                self.master_key.encrypt_and_sign(b'data', BoolRekeyDB(True))

    def test_missing_active_and_cached_keys_fail_closed(self) -> None:
        """Refuse cryptographic operations when their selected key is unavailable."""
        cases = ((False, None, SymmetricKey(raw_key())),
                 (True, SymmetricKey(raw_key()), None))

        for rekey, active, cached in cases:
            with self.subTest(rekey=rekey):
                setattr(self.master_key, '_MasterKey__master_key', active)
                setattr(self.master_key, '_MasterKey__cached_master_key', cached)
                with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
                    with self.assertRaisesRegex(CriticalErrorStub, 'Master key is not available'):
                        self.master_key.encrypt_and_sign(b'data', BoolRekeyDB(rekey))


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Derivation Timing and Search                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @patch('src.database.db_masterkey.time.monotonic', side_effect=(10.0, 10.25))
    @patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key())
    def test_timed_derivation_returns_key_and_elapsed_time(self, derive: Mock, _monotonic: Mock) -> None:
        """Measure one Argon2 derivation and pass every cost parameter unchanged."""
        password = Password('password')
        salt     = Argon2Salt(b's' * KeyLength.ARGON2_SALT)

        key, elapsed = MasterKey.timed_key_derivation(password,
                                                       salt,
                                                       IntArgon2TimeCost(2),
                                                       IntArgon2MemoryCost(24),
                                                       IntArgon2Parallelism(3))

        self.assertEqual(key, raw_key())
        self.assertEqual(elapsed, 0.25)
        derive.assert_called_once_with(password, salt, 2, 24, 3)

    def test_median_derivation_reports_progress_and_returns_last_key(self) -> None:
        """Report each sample and return the final key with the median duration."""
        password = Password('password')
        salt     = Argon2Salt(b's' * KeyLength.ARGON2_SALT)
        progress = Mock()
        setattr(self.master_key, '_MasterKey__derivation_progress_callback', progress)
        self.enterContext(patch.object(self.master_key, 'timed_key_derivation', side_effect=[(raw_key(b'a'), 0.3),
                                                                                             (raw_key(b'b'), 0.1),
                                                                                             (raw_key(b'c'), 0.2)]))

        with patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=3):
            key, elapsed = self.master_key.median_timed_key_derivation(password,
                                                                        salt,
                                                                        IntArgon2TimeCost(2),
                                                                        IntArgon2MemoryCost(24))

        self.assertEqual(key, raw_key(b'c'))
        self.assertEqual(elapsed, 0.2)
        self.assertEqual(progress.call_args_list,
                         [call(2, 24, 3, iteration, Argon2Literals.ITERATIONS_PER_CONFIG)
                          for iteration in range(1, Argon2Literals.ITERATIONS_PER_CONFIG + 1)])

    def test_median_derivation_operates_without_progress_callback(self) -> None:
        """Derive every timing sample when no GUI progress callback is installed."""
        timed_derivation = self.enterContext(patch.object(self.master_key, 'timed_key_derivation', return_value=(raw_key(), 0.2)))

        key, elapsed = self.master_key.median_timed_key_derivation(Password('password'),
                                                                    Argon2Salt(b's' * KeyLength.ARGON2_SALT),
                                                                    IntArgon2TimeCost(1),
                                                                    IntArgon2MemoryCost(8))

        self.assertEqual((key, elapsed), (raw_key(), 0.2))
        self.assertEqual(timed_derivation.call_count,
                         Argon2Literals.ITERATIONS_PER_CONFIG)

    def test_round_memory_cost_uses_nearest_search_step(self) -> None:
        """Round the search midpoint to the nearest step."""
        self.assertEqual(MasterKey.round_memory_cost(midpoint=1030, step=64), 1024)

    def test_calibration_budget_reserves_ram_based_on_total_memory(self) -> None:
        """Reserve less RAM at the 2 GiB boundary and share the budget in local testing."""
        threshold = 2 * 1024**2
        available = 768 * 1024

        with patch('src.database.db_masterkey.get_total_memory', side_effect=[threshold, threshold + 1]), \
                patch('src.database.db_masterkey.get_available_memory', return_value=available):
            self.assertEqual(self.master_key.get_available_memory(), 640 * 1024)
            self.assertEqual(self.master_key.get_available_memory(), 256 * 1024)

        setattr(self.master_key, '_MasterKey__local_test', True)
        with patch('src.database.db_masterkey.get_total_memory', return_value=threshold + 1), \
                patch('src.database.db_masterkey.get_available_memory', side_effect=[available, available - 4096]):
            self.assertEqual(self.master_key.get_available_memory(), 128 * 1024)
            self.assertEqual(self.master_key.get_available_memory(), 126 * 1024)

    def test_calibration_rejects_ram_budget_below_argon2_minimum(self) -> None:
        """Fail before derivation if there is no RAM left in the calibration budget."""
        with patch('src.database.db_masterkey.get_total_memory', return_value=1024**2), \
                patch('src.database.db_masterkey.get_available_memory', return_value=128 * 1024 - 1), \
                patch('src.database.db_masterkey.argon2_kdf') as derive, \
                self.assertRaisesRegex(SoftError, 'Not enough available RAM to calibrate'):
            self.master_key.new_master_key()

        derive.assert_not_called()
        self.assertEqual(self.database.stored, [])

    def test_calibration_reports_failed_memory_measurement(self) -> None:
        """Report an unreadable total RAM measurement as a recoverable error."""
        with patch('src.database.db_masterkey.get_total_memory', side_effect=RuntimeError('Unable to check total memory.')), \
                self.assertRaisesRegex(SoftError, 'Unable to check total memory'):
            self.master_key.get_available_memory()

    def test_calibration_checks_ram_before_each_trial(self) -> None:
        """Stop a later trial if the memory required for the first trial no longer fits."""
        with patch('src.database.db_masterkey.get_available_memory', side_effect=[1024, 1023]), \
                patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key()) as derive, \
                self.assertRaisesRegex(SoftError, 'Not enough available RAM to derive'):
            self.master_key.median_timed_key_derivation(Password('password'),
                                                        Argon2Salt(b's' * KeyLength.ARGON2_SALT),
                                                        IntArgon2TimeCost(1),
                                                        IntArgon2MemoryCost(1024))

        derive.assert_called_once()

    def test_time_cost_search_handles_direct_and_bounded_results(self) -> None:
        """Accept direct results and find the first safely slow cost after a fast sample."""
        cases = (([(raw_key(), 3.5)],                                                   (1, 3.5)),
                 ([(raw_key(), 5.0)],                                                   (1, 5.0)),
                 ([(raw_key(), float('nan')), (raw_key(), 3.5)],                        (1, 3.5)),
                 ([(raw_key(), 1.0),          (raw_key(), 5.0), (raw_key(), 5.0)],      (2, 5.0)),
                 ([(raw_key(), 1.0),          (raw_key(), 5.0),
                   (raw_key(), 1.0),          (raw_key(), 1.0)],                        (4, 5.0)))

        progress = Mock()
        setattr(self.master_key, '_MasterKey__cost_progress_callback', progress)

        for samples, expected in cases:
            with self.subTest(samples=samples):
                self.enterContext(patch.object(self.master_key, 'median_timed_key_derivation', side_effect=samples))
                with patch('builtins.print'):
                    time_cost, elapsed, _ = self.master_key.determine_time_cost(
                        Password('password'),
                        Argon2Salt(b's' * KeyLength.ARGON2_SALT),
                        IntArgon2MemoryCost(1024))
                self.assertEqual((time_cost, elapsed), expected)
        progress.assert_any_call('time', IntArgon2TimeCost(1))

    def test_bounded_time_cost_keeps_key_and_login_parameters_consistent(self) -> None:
        """A fast lower-bound sample must not supply the slow upper-bound key."""
        password = Password('password')
        salt = Argon2Salt(b's' * KeyLength.ARGON2_SALT)
        memory_cost = IntArgon2MemoryCost(1024)
        parallelism = IntArgon2Parallelism(1)
        timings = iter((1.0, 5.0, 1.0, 1.0))

        def benchmark(sample_password    : Password,
                      sample_salt        : Argon2Salt,
                      sample_time_cost   : IntArgon2TimeCost,
                      sample_memory_cost : IntArgon2MemoryCost,
                      ) -> tuple[bytes, float]:
            """Pair each real derived key with its predetermined timing sample."""
            return argon2_kdf(sample_password, sample_salt, sample_time_cost,
                              sample_memory_cost, self.master_key.calibration_parallelism), next(timings)

        with patch.object(self.master_key, 'median_timed_key_derivation', side_effect=benchmark), \
                patch('builtins.print'):
            time_cost, elapsed, key = self.master_key.determine_time_cost(
                password, salt, memory_cost)

        self.database.data = (salt.salt_bytes + blake2b(key) + int_to_bytes(time_cost)
                              + int_to_bytes(memory_cost) + int_to_bytes(parallelism))
        self.master_key.replace_active_key(self.master_key.load_master_key().raw_bytes)
        self.assertTrue(self.master_key.authenticate_password('password'))
        self.assertEqual((time_cost, elapsed), (4, 5.0))

    def test_e2e_cost_context_keeps_real_derivation_and_restores_patches(self) -> None:
        """Use small persisted costs while retaining real password verification."""
        original_memory = MasterKey.get_available_memory
        original_benchmark = MasterKey.median_timed_key_derivation
        setattr(self.master_key, '_MasterKey__local_test', True)

        with small_argon2_costs(), \
                patch('src.database.db_masterkey.argon2_kdf', wraps=argon2_kdf) as derive, \
                patch('builtins.print'):
            self.master_key.new_master_key()
            self.assertTrue(self.master_key.authenticate_password('password'))
            self.assertFalse(self.master_key.authenticate_password('wrong'))
            self.assertEqual([invocation.args[2:] for invocation in derive.call_args_list],
                             [(1, 1024, 1)] * 3)

        self.assertIs(MasterKey.get_available_memory, original_memory)
        self.assertIs(MasterKey.median_timed_key_derivation, original_benchmark)

    def test_memory_cost_search_handles_direct_binary_and_restart_results(self) -> None:
        """Tune memory in both directions and restart when rounded samples stall."""
        password = Password('password')
        salt     = Argon2Salt(b's' * KeyLength.ARGON2_SALT)

        progress = Mock()
        setattr(self.master_key, '_MasterKey__cost_progress_callback', progress)

        self.enterContext(patch.object(self.master_key, 'median_timed_key_derivation', return_value=(raw_key(b'd'), 3.5)))
        memory_cost, key = self.master_key.determine_memory_cost(password, salt,
                                                                 IntArgon2TimeCost(1),
                                                                 IntArgon2MemoryCost(1024))
        self.assertEqual((memory_cost, key), (1000, raw_key(b'd')))
        progress.assert_called_once_with('memory', IntArgon2MemoryCost(1000))
        setattr(self.master_key, '_MasterKey__cost_progress_callback', None)

        self.enterContext(patch.object(self.master_key, 'median_timed_key_derivation', side_effect=[(raw_key(), 1.0),
                                                                                                    (raw_key(), 5.0),
                                                                                                    (raw_key(b'b'), 3.5)]))
        with patch.object(self.master_key,
                          'get_available_memory',
                          return_value=IntArgon2MemoryCost(5000)):
            memory_cost, key = self.master_key.determine_memory_cost(password, salt,
                                                                     IntArgon2TimeCost(2),
                                                                     IntArgon2MemoryCost(10_000))

        self.assertEqual((memory_cost, key), (3000, raw_key(b'b')))

        self.enterContext(patch.object(self.master_key, 'median_timed_key_derivation', side_effect=[(raw_key(), 5.0),
                                                                                                    (raw_key(b'e'), 3.5)]))
        with patch.object(self.master_key,
                          'get_available_memory',
                          return_value=IntArgon2MemoryCost(10_000)) as available_memory:
            memory_cost, key = self.master_key.determine_memory_cost(password, salt,
                                                                     IntArgon2TimeCost(1),
                                                                     IntArgon2MemoryCost(1000))
        self.assertEqual((memory_cost, key), (5000, raw_key(b'e')))
        available_memory.assert_called_once_with()

        self.enterContext(patch.object(self.master_key, 'median_timed_key_derivation', side_effect=[(raw_key(),     5.0),
                                                                                                    (raw_key(),     5.0),
                                                                                                    (raw_key(),     5.0),
                                                                                                    (raw_key(b'r'), 3.5)]))
        with patch.object(self.master_key,
                          'get_available_memory',
                          return_value=IntArgon2MemoryCost(32_768)) as available_memory:
            memory_cost, key = self.master_key.determine_memory_cost(password, salt,
                                                                     IntArgon2TimeCost(1),
                                                                     IntArgon2MemoryCost(32_768))
        self.assertEqual((memory_cost, key), (8000, raw_key(b'r')))
        available_memory.assert_called_once_with()

        self.enterContext(patch.object(self.master_key, 'median_timed_key_derivation', side_effect=[(raw_key(),      float('nan')),
                                                                                                    (raw_key(b'n'), 3.5)]))
        with patch.object(self.master_key,
                          'get_available_memory',
                          return_value=IntArgon2MemoryCost(2048)) as available_memory:
            memory_cost, key = self.master_key.determine_memory_cost(password, salt,
                                                                     IntArgon2TimeCost(1),
                                                                     IntArgon2MemoryCost(1024))
        self.assertEqual((memory_cost, key), (1000, raw_key(b'n')))
        available_memory.assert_called_once_with()

    def test_memory_search_keeps_rounded_cost_within_budget(self) -> None:
        """Cap a rounded trial at the available calibration budget."""
        with patch.object(self.master_key, 'median_timed_key_derivation', return_value=(raw_key(), 3.5)) as derive:
            memory_cost, _ = self.master_key.determine_memory_cost(Password('password'),
                                                                    Argon2Salt(b's' * KeyLength.ARGON2_SALT),
                                                                    IntArgon2TimeCost(1),
                                                                    IntArgon2MemoryCost(999))

        self.assertEqual(memory_cost, 999)
        self.assertEqual(derive.call_args.args[3], 999)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Key Creation and Persistence                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_new_master_key_stores_exact_login_record_and_active_key(self) -> None:
        """Persist the salt, verifier, costs, and corresponding derived key together."""
        salt     = Argon2Salt(b's' * KeyLength.ARGON2_SALT)
        key_hash = b'h' * CryptoVarLength.BLAKE2_DIGEST

        with patch.object(self.master_key, '_new_password', return_value=Password('password')), \
                patch('src.database.db_masterkey.Argon2Salt', return_value=salt), \
                patch.object(self.master_key, 'get_available_memory', return_value=IntArgon2MemoryCost(1024)), \
                patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=4), \
                patch.object(self.master_key, 'determine_time_cost',
                             return_value=(IntArgon2TimeCost(2), 3.5, raw_key(b'a'))), \
                patch('src.database.db_masterkey.blake2b', return_value=key_hash):
            self.master_key.new_master_key()

        expected = salt.salt_bytes + key_hash + int_to_bytes(2) + int_to_bytes(1024) + int_to_bytes(4)
        self.assertEqual(self.database.stored, [expected])
        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, raw_key(b'a'))

    def test_replacement_key_is_cached_until_database_commit(self) -> None:
        """Keep replacement login data and key inactive until migration succeeds."""
        salt     = Argon2Salt(b's' * KeyLength.ARGON2_SALT)
        key_hash = b'h' * CryptoVarLength.BLAKE2_DIGEST
        fields   = ('master_key', 'master_key_hash', 'salt', 'time_cost', 'memory_cost', 'parallelism')
        original = [getattr(self.master_key, f'_MasterKey__{field}') for field in fields]

        with patch.object(self.master_key, '_new_password', return_value=Password('replacement')), \
                patch('src.database.db_masterkey.Argon2Salt', return_value=salt), \
                patch.object(self.master_key, 'get_available_memory', return_value=IntArgon2MemoryCost(1024)), \
                patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=4), \
                patch.object(self.master_key, 'determine_time_cost',
                             return_value=(IntArgon2TimeCost(2), 3.5, raw_key(b'r'))), \
                patch('src.database.db_masterkey.blake2b', return_value=key_hash):
            self.master_key.new_master_key(BoolReplaceDB(False))

        expected = salt.salt_bytes + key_hash + int_to_bytes(2) + int_to_bytes(1024) + int_to_bytes(4)
        self.assertEqual(self.database.stored, [])
        self.assertEqual([getattr(self.master_key, f'_MasterKey__{field}') for field in fields], original)
        self.assertEqual(self.master_key._get_key(BoolRekeyDB(True)).raw_bytes, raw_key(b'r'))
        staged = [getattr(self.master_key, f'_MasterKey__cached_{field}') for field in fields]
        self.master_key.replace_database_data()
        self.assertEqual(self.database.stored, [expected])
        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, raw_key(b'r'))
        self.assertEqual([getattr(self.master_key, f'_MasterKey__{field}') for field in fields], staged)
        self.assertEqual([getattr(self.master_key, f'_MasterKey__cached_{field}') for field in fields], [None] * 6)
        self.assertIsNone(getattr(self.master_key, '_MasterKey__cached_data'))
        self.master_key.replace_database_data()
        self.assertEqual(self.database.stored, [expected])

    def test_staging_replacement_login_requires_cached_data(self) -> None:
        """Reject staging before creating any migration or replacement database."""
        with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub), \
                patch('src.database.db_masterkey.DatabaseRekeying') as rekeying, \
                patch('src.database.db_masterkey.TFCUnencryptedDatabase') as database_class:
            with self.assertRaisesRegex(CriticalErrorStub, 'Replacement login data is not available'):
                self.master_key.stage_replacement_login()

        rekeying.assert_not_called()
        database_class.assert_not_called()
        self.assertEqual(self.database.stored, [])

    def test_staging_replacement_login_preserves_active_login_and_key(self) -> None:
        """Write the cached verifier to the migration's login file before activation."""
        with small_argon2_costs():
            self.master_key.new_master_key()
            self.master_key.create_replacement_key_from_password('replacement')

        original_key   = self.master_key.active_rekeying_key().raw_bytes
        original_login = self.database.data
        cached_login   = getattr(self.master_key, '_MasterKey__cached_data')
        database       = MemoryDatabase()

        with patch('src.database.db_masterkey.TFCUnencryptedDatabase', return_value=database) as database_class:
            rekeying = self.master_key.stage_replacement_login()

        database_class.assert_called_once_with(f'{DBName.LOGIN_DATA}_rekey_{rekeying.migration_id}', ProgramID.TX)
        self.assertEqual(str(rekeying.directory), self.database.database_dir)
        self.assertEqual(rekeying.program_id, ProgramID.TX)
        self.assertEqual(database.stored, [cached_login])
        self.assertEqual(self.database.stored, [original_login])
        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, original_key)
        self.assertEqual(getattr(self.master_key, '_MasterKey__cached_data'), cached_login)

    def test_promoted_login_activates_cached_key_without_another_write(self) -> None:
        """Activate the replacement verifier and clear its cache after file promotion."""
        with small_argon2_costs():
            self.master_key.new_master_key()
            self.master_key.create_replacement_key_from_password('replacement')
            cached_key = self.master_key._get_key(BoolRekeyDB(True)).raw_bytes
            self.database.data = getattr(self.master_key, '_MasterKey__cached_data')

            with patch.object(self.database, 'store_database') as store:
                self.master_key.replace_database_data(login_already_promoted=True)

            store.assert_not_called()
            self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, cached_key)
            self.assertTrue(self.master_key.authenticate_password('replacement'))
            self.assertFalse(self.master_key.authenticate_password('password'))

        self.assertIsNone(getattr(self.master_key, '_MasterKey__cached_data'))
        with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
            with self.assertRaisesRegex(CriticalErrorStub, 'Master key is not available'):
                self.master_key._get_key(BoolRekeyDB(True))

    def test_replacement_commit_preserves_session_and_cache_when_storage_fails(self) -> None:
        """Keep the current verifier usable and the staged replacement intact after a failed login write."""
        with small_argon2_costs():
            self.master_key.new_master_key()
            self.master_key.create_replacement_key_from_password('replacement')
            original_key = self.master_key.active_rekeying_key().raw_bytes
            cached_key   = self.master_key._get_key(BoolRekeyDB(True)).raw_bytes
            with patch.object(self.database, 'store_database', side_effect=OSError('disk full')):
                with self.assertRaisesRegex(OSError, 'disk full'):
                    self.master_key.replace_database_data()
            self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, original_key)
            self.assertEqual(self.master_key._get_key(BoolRekeyDB(True)).raw_bytes, cached_key)
            self.assertTrue(self.master_key.authenticate_password('password'))
            self.assertFalse(self.master_key.authenticate_password('replacement'))
            self.master_key.replace_database_data()
            self.assertTrue(self.master_key.authenticate_password('replacement'))
            self.assertFalse(self.master_key.authenticate_password('password'))

    def test_replacement_commit_rejects_incomplete_cached_values_before_writing(self) -> None:
        """Reject any missing staged key or verifier field before changing the login record."""
        with small_argon2_costs():
            self.master_key.new_master_key()
            self.master_key.create_replacement_key_from_password('replacement')
        fields = ('_MasterKey__cached_master_key', '_MasterKey__cached_master_key_hash', '_MasterKey__cached_salt',
                  '_MasterKey__cached_time_cost', '_MasterKey__cached_memory_cost', '_MasterKey__cached_parallelism')
        original = list(self.database.stored)
        for field in fields:
            with self.subTest(field=field):
                with patch.object(self.master_key, field, None), \
                        patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
                    with self.assertRaisesRegex(CriticalErrorStub, 'Replacement master key data is not available'):
                        self.master_key.replace_database_data()
                self.assertEqual(self.database.stored, original)

    def test_local_test_halves_parallelism_and_tunes_memory_after_slow_derivation(self) -> None:
        """Reduce local-test threads and tune memory when the time search is too slow."""
        password = Password('password')
        salt     = Argon2Salt(b's' * KeyLength.ARGON2_SALT)
        setattr(self.master_key, '_MasterKey__local_test', True)

        with patch.object(self.master_key, '_new_password', return_value=password), \
                patch('src.database.db_masterkey.Argon2Salt', return_value=salt), \
                patch.object(self.master_key, 'get_available_memory', return_value=IntArgon2MemoryCost(10_000)), \
                patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=4), \
                patch.object(self.master_key, 'determine_time_cost',
                             return_value=(IntArgon2TimeCost(2), 5.0, raw_key(b's'))), \
                patch.object(self.master_key, 'determine_memory_cost',
                             return_value=(IntArgon2MemoryCost(1000), raw_key(b'm'))) as memory_search:
            self.master_key.new_master_key()
            self.assertEqual(self.master_key.minimum_memory_cost, 16)

        memory_search.assert_called_once_with(password, salt, 2, 10_000)
        self.assertEqual(self.database.data[-FieldLength.ENCODED_INTEGER:], int_to_bytes(2))
        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, raw_key(b'm'))

    def test_slow_derivation_keeps_measured_cost_when_memory_search_cannot_progress(self) -> None:
        """Keep the measured key and cost when the memory range is too small to search."""
        salt = Argon2Salt(b's' * KeyLength.ARGON2_SALT)
        key  = raw_key(b's')

        with patch.object(self.master_key, '_new_password', return_value=Password('password')), \
                patch('src.database.db_masterkey.Argon2Salt', return_value=salt), \
                patch.object(self.master_key, 'get_available_memory', return_value=IntArgon2MemoryCost(5000)), \
                patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=4), \
                patch.object(self.master_key, 'determine_time_cost', return_value=(IntArgon2TimeCost(2), 5.0, key)), \
                patch.object(self.master_key, 'determine_memory_cost') as memory_search:
            self.master_key.new_master_key()

        expected = salt.salt_bytes + blake2b(key) + int_to_bytes(2) + int_to_bytes(5000) + int_to_bytes(4)
        memory_search.assert_not_called()
        self.assertEqual(self.master_key.active_rekeying_key().raw_bytes, key)
        self.assertEqual(self.database.stored, [expected])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                 Login, Authentication, and Synchronization                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_load_master_key_validates_record_and_derivation_parameters(self) -> None:
        """Parse the exact stored costs and accept only the matching key verifier."""
        salt_bytes         = b's' * KeyLength.ARGON2_SALT
        key_hash           = b'h' * CryptoVarLength.BLAKE2_DIGEST
        key                = raw_key(b'p')
        self.database.data = (salt_bytes
                              + key_hash
                              + int_to_bytes(2)
                              + int_to_bytes(1024)
                              + int_to_bytes(3))

        with patch('src.database.db_masterkey.argon2_kdf', return_value=key) as derive, \
                patch('src.database.db_masterkey.blake2b', return_value=key_hash), \
                patch('src.database.db_masterkey.multiprocessing.cpu_count', side_effect=AssertionError):
            loaded = self.master_key.load_master_key()

        self.assertEqual(loaded.raw_bytes, key)
        derived_password, derived_salt, time_cost, memory_cost, parallelism = derive.call_args.args
        self.assertEqual(derived_password.to_bytes(), b'password')
        self.assertEqual(derived_salt.salt_bytes, salt_bytes)
        self.assertEqual((time_cost, memory_cost, parallelism), (2, 1024, 3))

    def test_load_master_key_rejects_bad_size_and_password(self) -> None:
        """Reject malformed login records before deriving and mismatched verifiers afterward."""
        valid = (b's' * KeyLength.ARGON2_SALT
                 + b'h' * CryptoVarLength.BLAKE2_DIGEST
                 + int_to_bytes(1) + int_to_bytes(8) + int_to_bytes(1))
        for malformed in (valid[:-1], valid + b'x'):
            with self.subTest(length=len(malformed)):
                self.database.data = malformed
                with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
                    with self.assertRaisesRegex(CriticalErrorStub, 'Invalid login_data database size'):
                        self.master_key.load_master_key()

        self.database.data = valid
        with patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key()), \
                patch('src.database.db_masterkey.blake2b', return_value=b'wrong'):
            with self.assertRaisesRegex(InvalidPassword, 'Authentication failed'):
                self.master_key.load_master_key(BoolAuthenticate(True))

    def test_login_and_authentication_check_saved_cost_against_current_ram(self) -> None:
        """Reject insufficient or unreadable RAM, then unlock using the exact saved cost."""
        self.database.data = (b's' * KeyLength.ARGON2_SALT + blake2b(raw_key())
                              + int_to_bytes(1) + int_to_bytes(8) + int_to_bytes(1))

        with patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key()) as derive, \
                patch('src.database.db_masterkey.get_available_memory', side_effect=[
                    7, RuntimeError('Unable to check available memory.'), 8, 8]):
            with self.assertRaisesRegex(SoftError, 'Not enough available RAM to derive'):
                self.master_key.load_master_key()
            with self.assertRaisesRegex(SoftError, 'Unable to check available memory'):
                self.master_key.authenticate_password('password')
            derive.assert_not_called()

            self.assertEqual(self.master_key.load_master_key().raw_bytes, raw_key())
            self.assertTrue(self.master_key.authenticate_password('password'))

        self.assertEqual([invocation.args[2:] for invocation in derive.call_args_list], [(1, 8, 1)] * 2)

    def test_terminal_login_retries_until_password_matches(self) -> None:
        """Retry a terminal-provided password until its derived key hash matches."""
        self.database.data = (b's' * KeyLength.ARGON2_SALT
                              + b'h' * CryptoVarLength.BLAKE2_DIGEST
                              + int_to_bytes(1)
                              + int_to_bytes(8)
                              + int_to_bytes(1))

        setattr(self.master_key, '_MasterKey__password_provider', None)
        self.enterContext(patch.object(self.master_key, '_get_password', side_effect=[Password('bad'), Password('good')]))
        with patch('src.database.db_masterkey.argon2_kdf', side_effect=[raw_key(b'b'), raw_key(b'g')]), \
                patch('src.database.db_masterkey.blake2b', side_effect=[b'bad', b'h' * CryptoVarLength.BLAKE2_DIGEST]):
            loaded = self.master_key.load_master_key()

        self.assertEqual(loaded.raw_bytes, raw_key(b'g'))

    def test_worker_updates_are_queued_in_release_safe_order_with_same_key(self) -> None:
        """Update local and log keys before releasing the sender key-store wait."""
        events = []  # type: list[tuple[str, tuple[bytes, MasterKeyRekeying]]]
        queues = SimpleNamespace(
            local_key_mgmt  = SimpleNamespace(put=lambda item: events.append(('local', item))),
            log_writer_mgmt = SimpleNamespace(put=lambda item: events.append(('log',   item))),
            key_store_mgmt  = SimpleNamespace(put=lambda item: events.append(('store', item))))

        self.master_key.update_sender_key(unchecked(queues))

        self.assertEqual([name for name, _ in events], ['local', 'log', 'store'])
        self.assertEqual([item[0] for _, item in events],
                         [LocalKeyDBMgmt.UPDATE_MASTER_KEY,
                          LogWriterMgmt.UPDATE_MASTER_KEY,
                          KeyDBMgmt.UPDATE_MASTER_KEY])
        self.assertEqual([item[1].raw_bytes for _, item in events], [raw_key(), raw_key(), raw_key()])

        setattr(self.master_key, '_MasterKey__cached_master_key', SymmetricKey(raw_key(b'c')))
        events.clear()
        self.master_key.update_sender_key(unchecked(queues))
        self.assertEqual([item[1].raw_bytes for _, item in events],
                         [raw_key(b'c'), raw_key(b'c'), raw_key(b'c')])

    def test_authentication_helpers_report_success_failure_and_abort(self) -> None:
        """Use the pinned verifier, restore password providers, and report canceled actions as SoftError."""
        provider = Mock(return_value=Password('original'))
        setattr(self.master_key, '_MasterKey__password_provider', provider)
        load = self.enterContext(patch.object(self.master_key, 'load_master_key', side_effect=AssertionError('Live authentication reread the login file')))
        with patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key()):
            self.assertTrue(self.master_key.authenticate_action())
            self.assertTrue(self.master_key.authenticate_password('new password'))
        self.assertEqual(self.master_key._get_password('after success').to_bytes(), b'original')
        with patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key(b'w')):
            self.assertFalse(self.master_key.authenticate_action())
            self.assertFalse(self.master_key.authenticate_password('new password'))
        self.assertEqual(self.master_key._get_password('after failure').to_bytes(), b'original')
        self.assertEqual(provider.call_args_list, [call('master password'), call('after success'),
                                                   call('master password'), call('after failure')])
        for interruption in (EOFError, KeyboardInterrupt):
            with self.subTest(interruption=interruption):
                provider.side_effect = interruption
                with self.assertRaisesRegex(SoftError, 'Authentication aborted'):
                    self.master_key.authenticate_action()
        load.assert_not_called()

    def test_authentication_rejects_missing_pinned_verifier_values(self) -> None:
        """Fail before deriving when any part of the session verifier is unavailable."""
        cases = (('_MasterKey__salt', 'Salt'), ('_MasterKey__time_cost', 'Time cost'),
                 ('_MasterKey__memory_cost', 'Memory cost'), ('_MasterKey__parallelism', 'Parallelism'),
                 ('_MasterKey__master_key_hash', 'Master key'))
        for field, message in cases:
            with self.subTest(field=field):
                with patch.object(self.master_key, field, None), \
                        patch('src.database.db_masterkey.CriticalError', CriticalErrorStub), \
                        patch('src.database.db_masterkey.argon2_kdf') as derive:
                    with self.assertRaisesRegex(CriticalErrorStub, message):
                        self.master_key.authenticate_password('password')
                    derive.assert_not_called()
                self.assertEqual(self.master_key._get_password().to_bytes(), b'password')

    def test_replacement_password_restores_callbacks_after_success_and_failure(self) -> None:
        """Install temporary callbacks only for the duration of replacement derivation."""
        original_provider = Mock(return_value=Password('original'))
        original_progress = Mock()
        setattr(self.master_key, '_MasterKey__password_provider', original_provider)
        setattr(self.master_key, '_MasterKey__derivation_progress_callback', original_progress)
        progress = Mock()

        def inspect_temporary_callbacks(*, replace: BoolReplaceDB) -> None:
            """Verify replacement callbacks while they are installed."""
            self.assertFalse(replace)
            self.assertEqual(self.master_key._new_password().to_bytes(), b'replacement')
            self.assertIs(getattr(self.master_key, '_MasterKey__derivation_progress_callback'), progress)

        create = self.enterContext(patch.object(self.master_key, 'new_master_key', side_effect=inspect_temporary_callbacks))

        self.master_key.create_replacement_key_from_password('replacement', progress)

        create.assert_called_once_with(replace=BoolReplaceDB(False))
        self.assertEqual(self.master_key._new_password().to_bytes(), b'original')
        self.assertIs(getattr(self.master_key, '_MasterKey__derivation_progress_callback'), original_progress)
        self.enterContext(patch.object(self.master_key, 'new_master_key', side_effect=RuntimeError('derivation failed')))

        with self.assertRaisesRegex(RuntimeError, 'derivation failed'):
            self.master_key.create_replacement_key_from_password('replacement', progress)
        self.assertEqual(self.master_key._new_password().to_bytes(), b'original')
        self.assertIs(getattr(self.master_key, '_MasterKey__derivation_progress_callback'), original_progress)

    def test_constructor_and_login_detection_select_create_load_or_abort(self) -> None:
        """Create missing keys, load existing keys, and abort interrupted startup."""
        launch   = unchecked(SimpleNamespace(program_id=ProgramID.TX, local_test=False))
        database = MemoryDatabase()

        with patch('src.database.db_masterkey.TFCUnencryptedDatabase', return_value=database) as database_class, \
                patch('src.database.db_masterkey.recover_database_rekeying') as recover, \
                patch('os.path.isfile', side_effect=[False, True, True]), \
                patch.object(MasterKey, 'new_master_key') as create_key, \
                patch.object(MasterKey, 'load_master_key', return_value=SymmetricKey(raw_key(b'l'))) as load_key:
            created = MasterKey(launch, lambda _purpose: Password('password'))
            loaded  = MasterKey(launch, lambda _purpose: Password('password'))
            exists  = MasterKey.login_database_exists(launch)

        with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
            with self.assertRaises(CriticalErrorStub):
                created.active_rekeying_key()
        self.assertEqual(loaded.active_rekeying_key().raw_bytes, raw_key(b'l'))
        self.assertTrue(exists)
        self.assertEqual(database_class.call_args_list,
                         [call(DBName.LOGIN_DATA, ProgramID.TX),
                          call(DBName.LOGIN_DATA, ProgramID.TX),
                          call(DBName.LOGIN_DATA, ProgramID.TX)])
        create_key.assert_called_once_with()
        load_key.assert_called_once_with()
        self.assertEqual(recover.call_args_list,
                         [call(database.database_dir, ProgramID.TX, created._recover_rekeying),
                          call(database.database_dir, ProgramID.TX, loaded._recover_rekeying)])

        for interruption in (EOFError, KeyboardInterrupt):
            with self.subTest(interruption=interruption):
                with patch('src.database.db_masterkey.TFCUnencryptedDatabase', return_value=database), \
                        patch('src.database.db_masterkey.recover_database_rekeying'), \
                        patch('os.path.isfile', side_effect=interruption), \
                        patch('src.database.db_masterkey.graceful_exit') as graceful_exit:
                    MasterKey(launch)
                graceful_exit.assert_called_once_with()

    def test_password_provider_boundaries_use_provider_or_fail_closed(self) -> None:
        """Use injected GUI passwords and reject access without a provider."""
        provider = Mock(return_value=Password('provided'))

        setattr(self.master_key, '_MasterKey__password_provider', provider)
        self.assertEqual(self.master_key._new_password('new purpose').to_bytes(), b'provided')
        self.assertEqual(self.master_key._get_password('load purpose').to_bytes(), b'provided')
        self.assertEqual(provider.call_args_list, [call('new purpose'), call('load purpose')])

        setattr(self.master_key, '_MasterKey__password_provider', None)
        with patch('src.database.db_masterkey.CriticalError', CriticalErrorStub):
            cases = ((self.master_key._new_password, 'Password provider is required.'),
                     (self.master_key._get_password, 'Password provider is required.'))
            for function, message in cases:
                with self.subTest(function=function.__name__):
                    with self.assertRaisesRegex(CriticalErrorStub, message):
                        function()

    def test_recovery_validates_login_before_completing_migration(self) -> None:
        """Unlock a valid staged login and reject damaged recovery records."""
        record = (b's' * KeyLength.ARGON2_SALT + blake2b(raw_key())
                  + int_to_bytes(1) + int_to_bytes(8) + int_to_bytes(1))
        with TemporaryDirectory() as directory:
            migration = Mock(directory=Path(directory), migration_id='test')
            staged = Path(directory) / f'{ProgramID.TX}_{DBName.LOGIN_DATA}_rekey_test'
            staged.touch()
            for exists in (True, False):
                with self.subTest(staged=exists):
                    if not exists:
                        staged.unlink()
                    database = Mock(path_to_db='active', read_database_file=Mock(return_value=b'record'),
                                    validate_database=Mock(return_value=record))
                    with patch.dict(vars(self.master_key), {'_MasterKey__database': database}), \
                            patch.object(self.master_key, 'load_master_key', return_value=SymmetricKey(raw_key())):
                        self.master_key._recover_rekeying(migration)
                    database.read_database_file.assert_called_once_with(str(staged) if exists else 'active')
            migration.complete.assert_called_with(self.master_key.verify_rekeyed_database)
            for data in (None, b'short'):
                database.validate_database.return_value = data
                with patch.dict(vars(self.master_key), {'_MasterKey__database': database}):
                    with self.assertRaisesRegex(RuntimeError, 'failed verification'):
                        self.master_key._recover_rekeying(migration)
            database.read_database_file.side_effect = ValueError('checksum')
            with patch.dict(vars(self.master_key), {'_MasterKey__database': database}):
                with self.assertRaisesRegex(RuntimeError, 'failed verification'):
                    self.master_key._recover_rekeying(migration)

    def test_login_verification_matches_cached_or_recovered_parameters(self) -> None:
        """Require every staged login field to match the unlocked verifier."""
        record = (b's' * KeyLength.ARGON2_SALT + blake2b(raw_key())
                  + int_to_bytes(1) + int_to_bytes(8) + int_to_bytes(1))
        database = Mock(read_database_file=Mock(return_value=b'record'))
        path = Path(f'{ProgramID.TX}_{DBName.LOGIN_DATA}_rekey_test')
        with patch.dict(vars(self.master_key), {'_MasterKey__database': database}):
            for data in (None, b'short', record):
                database.validate_database.return_value = data
                self.assertEqual(self.master_key.verify_rekeyed_database(path), data == record)
            with patch.dict(vars(self.master_key), {'_MasterKey__salt': None}):
                self.assertFalse(self.master_key.verify_rekeyed_database(path))
            for cached in (record, b'other'):
                with patch.dict(vars(self.master_key), {'_MasterKey__cached_data': cached}):
                    self.assertEqual(self.master_key.verify_rekeyed_database(path), cached == record)
            for offset in (0, 32, 64, 72, 80):
                damaged = bytearray(record)
                damaged[offset] ^= 1
                database.validate_database.return_value = bytes(damaged)
                self.assertFalse(self.master_key.verify_rekeyed_database(path))

    def test_verification_authenticates_ciphertexts_and_rejects_invalid_files(self) -> None:
        """Validate complete encrypted stores and each fixed-size log record."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / f'{ProgramID.TX}_{DBName.SETTINGS}_rekey_test'
            path.write_bytes(self.master_key.encrypt_and_sign(b'settings'))
            self.assertTrue(self.master_key.verify_rekeyed_database(path))
            with patch.dict(vars(self.master_key), {'_MasterKey__cached_master_key': SymmetricKey(raw_key(b'x'))}):
                self.assertFalse(self.master_key.verify_rekeyed_database(path))
            with patch('src.database.db_masterkey.encrypted_database_size_limit', return_value=None):
                self.assertFalse(self.master_key.verify_rekeyed_database(path))
            with patch('src.database.db_masterkey.encrypted_database_size_limit', return_value=1):
                self.assertFalse(self.master_key.verify_rekeyed_database(path))
            with patch('os.fstat', return_value=SimpleNamespace(st_size=0)), \
                    patch('src.database.db_masterkey.encrypted_database_size_limit', return_value=1):
                self.assertFalse(self.master_key.verify_rekeyed_database(path))
            path.unlink()
            self.assertFalse(self.master_key.verify_rekeyed_database(path))

            path = Path(directory) / f'{ProgramID.TX}_{DBName.MESSAGE_LOG}_rekey_test'
            size = CompoundFieldLength.ENC_LOG_ENTRY - KeyLength.XCHACHA20_NONCE - CryptoVarLength.POLY1305_TAG
            ciphertext = self.master_key.encrypt_and_sign(bytes(size))
            for data, expected in ((b'', False), (b'short', False), (ciphertext * 2, True),
                                   (ciphertext + b'short', False)):
                path.write_bytes(data)
                self.assertEqual(self.master_key.verify_rekeyed_database(path), expected)

    def test_verification_uses_bounded_reads_for_group_databases(self) -> None:
        """Authenticate a small ciphertext under the full group database capacity."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / f'{ProgramID.TX}_{DBName.GROUPS}_rekey_test'
            path.write_bytes(self.master_key.encrypt_and_sign(b'groups'))
            with patch('src.database.db_masterkey.read_bounded_file', wraps=read_bounded_file) as read:
                self.assertTrue(self.master_key.verify_rekeyed_database(path))
            read.assert_called_once_with(path, encrypted_database_size_limit(DBName.GROUPS, ProgramID.TX))

    def test_constructor_uses_key_unlocked_by_recovery(self) -> None:
        """Retain the key unlocked by recovery without loading or creating it again."""
        launch = unchecked(SimpleNamespace(program_id=ProgramID.TX, local_test=False))

        def recover(_directory: str, _program: str, callback: Any) -> None:
            """Simulate recovery unlocking the replacement master key."""
            callback.__self__.replace_active_key(raw_key())

        with patch('src.database.db_masterkey.TFCUnencryptedDatabase', return_value=self.database), \
                patch('src.database.db_masterkey.recover_database_rekeying', side_effect=recover), \
                patch.object(MasterKey, 'load_master_key') as load, \
                patch.object(MasterKey, 'new_master_key') as create:
            recovered = MasterKey(launch)
        self.assertEqual(recovered.active_rekeying_key().raw_bytes, raw_key())
        load.assert_not_called()
        create.assert_not_called()

    def test_loading_explicit_recovery_record_does_not_read_active_database(self) -> None:
        """Derive from the supplied recovery record without reading the active login."""
        record = (b's' * KeyLength.ARGON2_SALT + blake2b(raw_key())
                  + int_to_bytes(1) + int_to_bytes(8) + int_to_bytes(1))
        with patch.object(self.database, 'load_database') as load, \
                patch('src.database.db_masterkey.argon2_kdf', return_value=raw_key()):
            key = self.master_key.load_master_key(database_data=record)
        self.assertEqual(key.raw_bytes, raw_key())
        load.assert_not_called()
