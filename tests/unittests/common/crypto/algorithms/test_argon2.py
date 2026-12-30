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
import multiprocessing
import os
import random
import subprocess
import unittest
import urllib.request

from string import ascii_letters, digits
from typing import cast
from unittest import mock
from unittest.mock import MagicMock

import argon2

from src.common.crypto import argon2_salt, password as password_module
from src.common.crypto.algorithms.argon2 import argon2_kdf, require_psk_memory
from src.common.crypto.argon2_salt import Argon2Salt
from src.common.crypto.password import Password
from src.common.exceptions import ValidationError
from src.common.statics import Argon2Literals, KeyLength
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from tests.utils import cd_unit_test, cleanup


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

TIME_COST_MIN         = IntArgon2TimeCost(Argon2Literals.ARGON2_MIN_TIME_COST)
TIME_COST_TOO_SMALL   = IntArgon2TimeCost(TIME_COST_MIN - 1)
MEM_COST_MIN          = IntArgon2MemoryCost(Argon2Literals.ARGON2_MIN_MEMORY_COST)
MEM_COST_TOO_SMALL    = IntArgon2MemoryCost(MEM_COST_MIN - 1)
PARALLELISM_MIN       = IntArgon2Parallelism(Argon2Literals.ARGON2_MIN_PARALLELISM)
PARALLELISM_TOO_SMALL = IntArgon2Parallelism(PARALLELISM_MIN - 1)

VALID_BYTE            = b'a'
ALL_ZERO_KEY          = KeyLength.SYMMETRIC_KEY       * b'\x00'
VALID_KEY             = KeyLength.SYMMETRIC_KEY       * VALID_BYTE
VALID_SALT            = KeyLength.ARGON2_SALT         * VALID_BYTE
TOO_SHORT_KEY         = (KeyLength.SYMMETRIC_KEY - 1) * VALID_BYTE
TOO_LONG_KEY          = (KeyLength.SYMMETRIC_KEY + 1) * VALID_BYTE


class TestArgon2KDF(unittest.TestCase):
    """\
    Similar to normal cryptographic hash functions, a password hashing
    function such as the Argon2 also generates unpredictable values
    (secret keys in this case). The IETF test vectors[1] require
    parameters (e.g. the "Secret" and the "Associated data" fields) that
    the argon2_cffi library does not provide. The only available option
    is to generate the test vectors dynamically.
        To do that, this test downloads and compiles the command-line
    utility[2] for the reference implementation of Argon2. Next, the
    test compiles and runs the command-line utility's tests. It then
    generates random (but valid) input parameters, and compares the
    output of the argon2_cffi library to the output of the command-line
    utility under those input parameters.

      [1] https://datatracker.ietf.org/doc/html/rfc9106#name-argon2id-test-vectors
      [2] https://github.com/P-H-C/phc-winner-argon2#command-line-utility
    """

    def setUp(self) -> None:
        """Pre-test actions."""
        self.unit_test_dir   = cd_unit_test()
        self.number_of_tests = 256

        file_url  = 'https://github.com/P-H-C/phc-winner-argon2/archive/master.zip'
        file_name = 'phc-winner-argon2-master.zip'

        # Download the Argon2 command-line utility.
        with urllib.request.urlopen(file_url, timeout=30) as response:
            file_data = response.read()

        with open(file_name, 'wb') as f:
            f.write(file_data)

        # Verify the SHA256 hash of the zip-file containing the command-line utility.
        # noinspection bad-argument-type
        self.assertEqual('c13017dcbc3239fbcd35ef3cf8949f4c052817ad5ce8195b59110f401479ad14',
                         hashlib.sha256(file_data).hexdigest())

        # Unzip, compile, and test the command-line utility.
        subprocess.Popen(f'unzip {file_name}', shell=True).wait()
        os.chdir('phc-winner-argon2-master/')
        subprocess.Popen(f'/usr/bin/make',     shell=True).wait()
        subprocess.Popen('/usr/bin/make test', shell=True).wait()

    def tearDown(self) -> None:
        """Post-test actions."""
        os.chdir('..')
        cleanup(self.unit_test_dir)

    def test_argon2_cffi_using_the_official_command_line_utility(self) -> None:
        """Match argon2-cffi output against the compiled reference utility."""

        # Command-line utility's parameter limits.
        min_password_length = 1
        max_password_length = 127
        min_salt_length     = 8
        min_parallelism     = 1
        max_parallelism     = multiprocessing.cpu_count()
        min_time_cost       = 1
        min_memory_cost     = 7
        min_key_length      = 4

        # Arbitrary limits set for the test.
        max_salt_length = 128
        max_time_cost   = 3
        max_memory_cost = 15
        max_key_length  = 64

        sys_rand = random.SystemRandom()

        for _ in range(self.number_of_tests):

            # Generate random parameters for the test.
            len_password = sys_rand.randint(min_password_length, max_password_length)
            len_salt     = sys_rand.randint(min_salt_length,     max_salt_length)
            parallelism  = sys_rand.randint(min_parallelism,     max_parallelism)
            time_cost    = sys_rand.randint(min_time_cost,       max_time_cost)
            memory_cost  = sys_rand.randint(min_memory_cost,     max_memory_cost)
            key_length   = sys_rand.randint(min_key_length,      max_key_length)

            password = ''.join([sys_rand.choice(ascii_letters + digits) for _ in range(len_password)])
            salt     = ''.join([sys_rand.choice(ascii_letters + digits) for _ in range(len_salt)])

            # Generate a key test vector using the command-line utility.
            output = subprocess.check_output(
                f'echo -n "{password}" | ./argon2 {salt} '
                f'-t {time_cost} '
                f'-m {memory_cost} '
                f'-p {parallelism} '
                f'-l {key_length} '
                f'-id',
                shell=True).decode()  # type: str

            key_test_vector = output.split('\n')[4].split('\t')[-1]

            # Generate a key using the argon2_cffi library.
            purported_key = argon2.low_level.hash_secret_raw(secret      = password.encode(),
                                                             salt        = salt.encode(),
                                                             time_cost   = time_cost,
                                                             memory_cost = 2**memory_cost,
                                                             parallelism = parallelism,
                                                             hash_len    = key_length,
                                                             type        = argon2.Type.ID).hex()

            self.assertEqual(purported_key, key_test_vector)


class TestArgon2Wrapper(unittest.TestCase):

    def setUp(self) -> None:
        """Pre-test actions."""
        self.salt     = Argon2Salt(os.urandom(KeyLength.ARGON2_SALT))
        self.password = Password('password')

    def test_psk_memory_budget_uses_available_ram(self) -> None:
        """Allow the available amount and reject a cost above it."""
        with mock.patch('src.common.crypto.algorithms.argon2.get_available_memory', return_value=524288):
            require_psk_memory(IntArgon2MemoryCost(524288))
            with self.assertRaisesRegex(RuntimeError, 'Not enough available memory'):
                require_psk_memory(IntArgon2MemoryCost(524289))

    def test_argon2_uses_id_version(self) -> None:
        """Ensure that the application uses the Argon2ID with self-recorded known answer test."""
        salt = Argon2Salt(KeyLength.ARGON2_SALT * b'a')
        key  = argon2_kdf(self.password, salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_MIN).hex()

        self.assertEqual(   '46c2ee413e6f2a83cc5ea4a89abe5a070d5696245e2ebae673990a1dcdf9fc64', key)  # Argon2 ID (Currently used)
        self.assertNotEqual('10bea7633f8dd0e2047aaf6a928f69bcce04998e36539e372fe4bf438fc05dc6', key)  # Argon2 D
        self.assertNotEqual('ded7c00a191cbd05598fc0519419aa65bdb8f5ee53a6692b48153be6097d8b0b', key)  # Argon2 I

    def test_invalid_password_object_raises_critical_error(self) -> None:
        """Reject a lookalike object passed in place of a Password."""

        # noinspection shadowing-names
        class Password:
            """Mocked Password object."""

            def __init__(self, password: str) -> None:
                """Create Password object."""
                self.__password = password

            def to_bytes(self) -> bytes:
                """Return the encoded password."""
                return self.__password.encode()

        with self.assertRaises(ValidationError):
            argon2_kdf(cast(password_module.Password, cast(object, Password('password'))),
                       self.salt,
                       Argon2Literals.ARGON2_MIN_TIME_COST,
                       Argon2Literals.ARGON2_MIN_MEMORY_COST,
                       Argon2Literals.ARGON2_MIN_PARALLELISM)

    def test_invalid_salt_object_raises_critical_error(self) -> None:
        """Reject a lookalike object passed in place of an Argon2Salt."""

        # noinspection shadowing-names
        class Argon2Salt:
            """Mocked Argon2Salt object."""

            def __init__(self, salt_bytes: bytes) -> None:
                """Create Argon2Salt object."""
                self.salt_bytes = salt_bytes

        with self.assertRaises(ValidationError):
            argon2_kdf(self.password,
                       cast(argon2_salt.Argon2Salt, cast(object, Argon2Salt(VALID_SALT))),
                       Argon2Literals.ARGON2_MIN_TIME_COST,
                       Argon2Literals.ARGON2_MIN_MEMORY_COST,
                       Argon2Literals.ARGON2_MIN_PARALLELISM)

    @mock.patch("argon2.low_level.hash_secret_raw", MagicMock(side_effect=[KeyLength.SYMMETRIC_KEY*'a']))
    def test_invalid_type_key_from_argon2_raises_critical_error(self) -> None:
        """Reject a non-bytes key returned by argon2-cffi."""
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_MIN)

    @mock.patch("argon2.low_level.hash_secret_raw", MagicMock(side_effect=[TOO_SHORT_KEY, TOO_LONG_KEY]))
    def test_invalid_size_key_from_argon2_raises_critical_error(self) -> None:
        """Reject keys of invalid length returned by argon2-cffi."""
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_MIN)
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_MIN)

    @mock.patch('argon2.low_level.hash_secret_raw',
                MagicMock(return_value=ALL_ZERO_KEY))
    def test_all_zero_key_from_argon2_raises_critical_error(self) -> None:
        """Reject a correctly sized all-zero key returned by Argon2."""
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_MIN)

    def test_too_small_time_cost_raises_critical_error(self) -> None:
        """Reject an Argon2 time cost below the supported minimum."""
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_TOO_SMALL, MEM_COST_MIN, PARALLELISM_MIN)

    def test_non_strict_derivation_raises_argon2_error(self) -> None:
        """Let callers of non-strict derivation recover from Argon2 failures."""
        with self.assertRaises(argon2.exceptions.HashingError):
            argon2_kdf(self.password, self.salt, TIME_COST_TOO_SMALL, MEM_COST_MIN, PARALLELISM_MIN, strict=False)

    def test_too_small_memory_cost_raises_critical_error(self) -> None:
        """Reject an Argon2 memory cost below the supported minimum."""
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_TOO_SMALL, PARALLELISM_MIN)

    def test_argon2_library_validates_memory_cost_for_parallelism(self) -> None:
        """Reject insufficient memory and accept the minimum for two to eight threads."""
        for parallelism in range(2, 6+1):
            minimum_memory_cost = 8 * parallelism
            for memory_cost in range(8, minimum_memory_cost):
                with self.subTest(parallelism=parallelism, memory_cost=memory_cost):
                    with self.assertRaisesRegex(argon2.exceptions.HashingError, 'Memory cost is too small'):
                        argon2.low_level.hash_secret_raw(secret      = self.password.to_bytes(),
                                                         salt        = self.salt.salt_bytes,
                                                         time_cost   = 1,
                                                         memory_cost = memory_cost,
                                                         parallelism = parallelism,
                                                         hash_len    = KeyLength.SYMMETRIC_KEY,
                                                         type        = argon2.Type.ID)

            with self.subTest(parallelism=parallelism, memory_cost=minimum_memory_cost):
                key = argon2.low_level.hash_secret_raw(secret     = self.password.to_bytes(),
                                                      salt        = self.salt.salt_bytes,
                                                      time_cost   = 1,
                                                      memory_cost = minimum_memory_cost,
                                                      parallelism = parallelism,
                                                      hash_len    = KeyLength.SYMMETRIC_KEY,
                                                      type        = argon2.Type.ID)
                self.assertIsInstance(key, bytes)
                self.assertEqual(len(key), KeyLength.SYMMETRIC_KEY)

    def test_too_small_parallelism_raises_critical_error(self) -> None:
        """Reject Argon2 parallelism below the supported minimum."""
        with self.assertRaises(SystemExit):
            argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_TOO_SMALL)

    def test_argon2_kdf_key_type_and_length(self) -> None:
        """Return a derived key with the required bytes type and length."""
        key = argon2_kdf(self.password, self.salt, TIME_COST_MIN, MEM_COST_MIN, PARALLELISM_MIN)
        self.assertIsInstance(key, bytes)
        self.assertEqual(len(key), KeyLength.SYMMETRIC_KEY)
