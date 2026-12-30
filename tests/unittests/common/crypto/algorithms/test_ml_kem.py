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
import json
import unittest
import urllib.request

from typing import Any
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey

from src.common.crypto.algorithms.ml_kem import MLKEM1024
from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMCiphertextBytes
from src.common.crypto.keys.keys_symmetric import MLKEMSharedKey
from src.common.statics import CryptoVarLength, KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_BYTE = b'a'
ZERO_BYTE  = b'\x00'

VALID_SHARED_SECRET        = KeyLength.SYMMETRIC_KEY       * VALID_BYTE
ZERO_SHARED_SECRET         = KeyLength.SYMMETRIC_KEY       * ZERO_BYTE
TOO_SHORT_SHARED_SECRET    = (KeyLength.SYMMETRIC_KEY - 1) * VALID_BYTE
INVALID_TYPE_SHARED_SECRET = KeyLength.SYMMETRIC_KEY       * 'a'

VALID_CIPHERTEXT        =  CryptoVarLength.ML_KEM_CIPHERTEXT      * VALID_BYTE
ZERO_CIPHERTEXT         =  CryptoVarLength.ML_KEM_CIPHERTEXT      * ZERO_BYTE
TOO_SHORT_CIPHERTEXT    = (CryptoVarLength.ML_KEM_CIPHERTEXT - 1) * VALID_BYTE
INVALID_TYPE_CIPHERTEXT =  CryptoVarLength.ML_KEM_CIPHERTEXT      * 'a'


class TestMLKEM1024KeyGenerationVectors(unittest.TestCase):
    """\
    Verify ML-KEM-1024 key generation against pinned NIST
    Automated Cryptographic Validation Protocol (ACVP) test vectors.
    """

    test_vectors: list[dict[str, Any]]

    def setUp(self) -> None:
        """Download, authenticate, and select the ML-KEM-1024 key-generation vectors."""
        file_url = 'https://raw.githubusercontent.com/usnistgov/ACVP-Server/v1.1.0.43/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json'
        expected_sha256 = 'd7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b'

        with urllib.request.urlopen(file_url, timeout=30) as response:
            file_data = response.read()

        self.assertEqual(hashlib.sha256(file_data).hexdigest(), expected_sha256)
        vector_file = json.loads(file_data)
        self.assertIsInstance(vector_file, dict)

        self.assertEqual(vector_file['algorithm'], 'ML-KEM')
        self.assertEqual(vector_file['mode'],      'keyGen')
        self.assertEqual(vector_file['revision'],  'FIPS203')

        test_groups = [test_group for test_group in vector_file['testGroups']
                       if test_group['parameterSet'] == 'ML-KEM-1024']
        self.assertEqual(len(test_groups), 1)

        self.test_vectors = test_groups[0]['tests']
        self.assertEqual(len(self.test_vectors), 25)

    def test_key_generation_matches_nist_acvp_vectors(self) -> None:
        """Derive every NIST ML-KEM-1024 encapsulation key from its private seed."""
        for test_case in self.test_vectors:
            seed        = bytes.fromhex(test_case['d'] + test_case['z'])
            private_key = MLKEM1024PrivateKey.from_seed_bytes(seed)

            self.assertEqual(private_key.private_bytes_raw(), seed)
            self.assertEqual(private_key.public_key().public_bytes_raw(),
                             bytes.fromhex(test_case['ek']))


class TestMLKEM1024DecapsulationVectors(unittest.TestCase):
    """Verify ML-KEM-1024 decapsulation against pinned NIST ACVP vectors."""

    test_vectors: list[dict[str, Any]]

    def setUp(self) -> None:
        """Download, authenticate, and select the ML-KEM-1024 decapsulation vectors."""
        file_url = 'https://raw.githubusercontent.com/usnistgov/ACVP-Server/v1.1.0.43/gen-val/json-files/ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json'
        expected_sha256 = '5e88fbd351dc2915b2ab399f5dffd269e1cdbdd0186103ab0e90b374cf592187'

        with urllib.request.urlopen(file_url, timeout=30) as response:
            file_data = response.read()

        self.assertEqual(hashlib.sha256(file_data).hexdigest(), expected_sha256)
        vector_file = json.loads(file_data)
        self.assertIsInstance(vector_file, dict)
        self.assertEqual(vector_file['algorithm'], 'ML-KEM')
        self.assertEqual(vector_file['mode'],      'encapDecap')
        self.assertEqual(vector_file['revision'],  'FIPS203-tr1')

        test_groups = [test_group for test_group in vector_file['testGroups']
                       if  test_group['parameterSet'] == 'ML-KEM-1024'
                       and test_group['function']     == 'decapsulation'
                       and test_group['keyFormat']    == 'seed']
        self.assertEqual(len(test_groups), 1)

        self.test_vectors = test_groups[0]['tests']
        self.assertEqual(len(self.test_vectors), 10)

    def test_decapsulation_matches_nist_acvp_vectors(self) -> None:
        """Match valid and implicit-rejection decapsulation results against NIST vectors."""
        for test_case in self.test_vectors:
            seed        = bytes.fromhex(test_case['d'] + test_case['z'])
            private_key = MLKEM1024PrivateKey.from_seed_bytes(seed)
            ciphertext  = MLKEMCiphertextBytes(bytes.fromhex(test_case['c']))
            shared_key  = MLKEM1024.decapsulate(private_key, ciphertext)

            self.assertIsInstance(shared_key, MLKEMSharedKey)
            self.assertEqual(shared_key.raw_bytes, bytes.fromhex(test_case['k']))


class TestMLKEM1024Wrapper(unittest.TestCase):
    """Test ML-KEM-1024 wrapper contracts and fail-closed validation."""

    def test_key_generation_and_encapsulation_round_trip(self) -> None:
        """Generate typed keys and recover the encapsulated shared secret."""
        private_key = MLKEM1024.generate_private_key()
        public_key  = private_key.public_key()

        encapsulated_key, ciphertext = MLKEM1024.encapsulate(public_key)
        decapsulated_key = MLKEM1024.decapsulate(private_key, ciphertext)

        self.assertIsInstance(private_key,      MLKEM1024PrivateKey)
        self.assertIsInstance(public_key,       MLKEM1024PublicKey)
        self.assertIsInstance(encapsulated_key, MLKEMSharedKey)
        self.assertIsInstance(ciphertext,       MLKEMCiphertextBytes)

        self.assertEqual(len(private_key.private_bytes_raw()), CryptoVarLength.ML_KEM_PRIVATE_KEY)
        self.assertEqual(len(public_key.public_bytes_raw()),   CryptoVarLength.ML_KEM_PUBLIC_KEY)
        self.assertEqual(len(ciphertext.raw_bytes),            CryptoVarLength.ML_KEM_CIPHERTEXT)
        self.assertEqual(encapsulated_key.raw_bytes,           decapsulated_key.raw_bytes)

    def test_invalid_encapsulation_output_raises_critical_error(self) -> None:
        """Reject malformed shared secrets and ciphertext returned by cryptography."""
        public_key = MagicMock()
        public_key.encapsulate.side_effect = [(INVALID_TYPE_SHARED_SECRET, VALID_CIPHERTEXT),
                                              (TOO_SHORT_SHARED_SECRET,    VALID_CIPHERTEXT),
                                              (ZERO_SHARED_SECRET,         VALID_CIPHERTEXT),
                                              (VALID_SHARED_SECRET,        INVALID_TYPE_CIPHERTEXT),
                                              (VALID_SHARED_SECRET,        TOO_SHORT_CIPHERTEXT),
                                              (VALID_SHARED_SECRET,        ZERO_CIPHERTEXT)]

        for _ in range(6):
            with self.assertRaises(SystemExit):
                MLKEM1024.encapsulate(public_key)

    def test_invalid_decapsulation_output_raises_critical_error(self) -> None:
        """Reject malformed shared secrets returned by cryptography."""
        private_key = MagicMock()
        private_key.decapsulate.side_effect = [INVALID_TYPE_SHARED_SECRET,
                                               TOO_SHORT_SHARED_SECRET,
                                               ZERO_SHARED_SECRET]
        ciphertext = MLKEMCiphertextBytes(VALID_CIPHERTEXT)

        for _ in range(3):
            with self.assertRaises(SystemExit):
                MLKEM1024.decapsulate(private_key, ciphertext)

    def test_decapsulation_value_error_raises_critical_error(self) -> None:
        """Translate cryptography decapsulation failures to a critical error."""
        private_key = MagicMock()
        private_key.decapsulate.side_effect = ValueError('Invalid ML-KEM ciphertext.')
        ciphertext = MLKEMCiphertextBytes(VALID_CIPHERTEXT)

        with self.assertRaises(SystemExit):
            MLKEM1024.decapsulate(private_key, ciphertext)
