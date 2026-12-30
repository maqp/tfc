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

---

Compatibility tests against the pinned pure-Python ``reedsolo`` release.
"""

import hashlib
import importlib.util
import io
import os
import random
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.request

from pathlib import Path
from types import ModuleType
from typing import Any, ClassVar

from src.common.gateway.reed_solomon import RSCodec


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Reference Release                              │
# └───────────────────────────────────────────────────────────────────────────┘

REEDSOLO_VERSION = '1.7.0'

REEDSOLO_SDIST_URL = (
    'https://files.pythonhosted.org/packages/f7/61/'
    'a67338cbecf370d464e71b10e9a31355f909d6937c3a8d6b17dd5d5beb5e/'
    f'reedsolo-{REEDSOLO_VERSION}.tar.gz'
)
REEDSOLO_SDIST_SHA256 = 'c1359f02742751afe0f1c0de9f0772cc113835aa2855d2db420ea24393c87732'
REEDSOLO_SOURCE_SHA256 = '8cafe0cec313c70801f5086c66c07f760011688b691c5fd732ace03926f8e4e4'

# PyPI omits the project's tests from its source distribution, so fetch the
# matching test module from the release tag and run it against the PyPI source.
REEDSOLO_TESTS_URL = (
    'https://raw.githubusercontent.com/tomerfiliba-org/reedsolomon/'
    f'v{REEDSOLO_VERSION}/tests/test_reedsolo.py'
)
REEDSOLO_TESTS_SHA256 = '7d2af9a5534ae4dff54b0927b89882c91d5ccc4fe22764ab32c90791c1722a5a'

RANDOM_SEED  = 0x544643
RANDOM_CASES = 128


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

def download_verified(url: str, expected_sha256: str) -> bytes:
    """Download a reference artifact and verify its pinned SHA-256 digest."""
    with urllib.request.urlopen(url, timeout=30) as response:
        data: bytes = response.read()

    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise AssertionError(f'Unexpected SHA-256 for {url}: {digest}')
    return data


def extract_reference_source(archive_data: bytes) -> bytes:
    """Return ``reedsolo.py`` from the authenticated PyPI source archive."""
    member_name = f'reedsolo-{REEDSOLO_VERSION}/reedsolo.py'
    with tarfile.open(fileobj=io.BytesIO(archive_data), mode='r:gz') as archive:
        extracted = archive.extractfile(member_name)
        if extracted is None:
            raise AssertionError(f'{member_name} is missing from the source distribution')
        source = extracted.read()

    digest = hashlib.sha256(source).hexdigest()
    if digest != REEDSOLO_SOURCE_SHA256:
        raise AssertionError(f'Unexpected SHA-256 for {member_name}: {digest}')
    return source


def load_reference_module(source_path: Path) -> ModuleType:
    """Load the downloaded pure-Python codec under an isolated module name."""
    spec = importlib.util.spec_from_file_location('_tfc_reedsolo_reference', source_path)
    if spec is None or spec.loader is None:
        raise AssertionError(f'Unable to load reference module from {source_path}')

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def random_configuration(rng: random.Random) -> tuple[int, int, int, int]:
    """Return a randomized configuration supported by both implementations."""
    nsize = rng.randint(16, 255)
    nsym  = rng.randint(2, min(32, nsize - 1))
    fcr   = rng.randint(0, 254)
    prim  = rng.choice((0x11D, 0x187))
    return nsym, nsize, fcr, prim


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Reference Compatibility                           │
# └───────────────────────────────────────────────────────────────────────────┘

class TestReedSolomonPythonCompatibility(unittest.TestCase):
    """Compare the native codec with the pinned pure-Python implementation."""

    runtime_directory : ClassVar[tempfile.TemporaryDirectory[str]]
    source_directory  : ClassVar[Path]
    test_path         : ClassVar[Path]
    reference_codec   : ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        """Download, authenticate, and load the pinned reference release."""
        cls.runtime_directory = tempfile.TemporaryDirectory(prefix='tfc-reedsolo-test-')
        cls.source_directory  = Path(cls.runtime_directory.name)

        archive_data = download_verified(REEDSOLO_SDIST_URL, REEDSOLO_SDIST_SHA256)
        source_data  = extract_reference_source(archive_data)
        tests_data   = download_verified(REEDSOLO_TESTS_URL, REEDSOLO_TESTS_SHA256)

        source_path = cls.source_directory / 'reedsolo.py'
        source_path.write_bytes(source_data)
        cls.test_path = cls.source_directory / 'test_reedsolo.py'
        cls.test_path.write_bytes(tests_data)

        reference_module = load_reference_module(source_path)
        cls.reference_codec = reference_module.RSCodec

    @classmethod
    def tearDownClass(cls) -> None:
        """Remove the downloaded reference release and tests."""
        cls.runtime_directory.cleanup()

    def test_pypi_release_passes_its_upstream_unit_tests(self) -> None:
        """Run the release's complete pure-Python suite against the PyPI module."""
        environment = os.environ.copy()
        environment['PYTHONPATH'] = str(self.source_directory)
        command = (
            'import random, runpy; '
            f'random.seed({RANDOM_SEED}); '
            f'runpy.run_path({str(self.test_path)!r}, run_name="__main__")'
        )
        result = subprocess.run([sys.executable, '-c', command],
                                cwd            = self.source_directory,
                                env            = environment,
                                capture_output = True,
                                text           = True,
                                timeout        = 60)
        output = result.stdout + result.stderr

        self.assertEqual(result.returncode, 0, output)
        self.assertIn('Ran 25 tests', output)
        self.assertIn('OK', output)

    def test_randomized_encoding_matches_python_release(self) -> None:
        """Produce identical codewords across randomized valid configurations."""
        rng = random.Random(RANDOM_SEED)

        for case in range(RANDOM_CASES):
            nsym, nsize, fcr, prim = random_configuration(rng)
            message_length = rng.randint(1, (nsize - nsym) * rng.randint(1, 4))
            message        = rng.randbytes(message_length)

            with self.subTest(case=case, nsym=nsym, nsize=nsize, fcr=fcr, prim=prim):
                python_codec = self.reference_codec(nsym, nsize, fcr, prim)
                native_codec = RSCodec(nsym, nsize, fcr, prim)

                self.assertEqual(native_codec.encode(message), python_codec.encode(message))

    def test_randomized_decoding_matches_python_release(self) -> None:
        """Repair identical randomized errors and erasures, including across chunks."""
        rng = random.Random(RANDOM_SEED ^ 0xDEC0DE)

        for case in range(RANDOM_CASES):
            nsym, nsize, fcr, prim = random_configuration(rng)
            message_length = rng.randint(1, (nsize - nsym) * rng.randint(1, 4))
            message        = rng.randbytes(message_length)
            python_codec   = self.reference_codec(nsym, nsize, fcr, prim)
            native_codec   = RSCodec(nsym, nsize, fcr, prim)
            encoded        = bytearray(python_codec.encode(message))
            corrupted      = encoded.copy()

            erase_pos: list[int] = []
            only_erasures = rng.choice((False, False, False, True))

            for chunk_start in range(0, len(encoded), nsize):
                chunk_stop = min(chunk_start + nsize, len(encoded))
                positions  = list(range(chunk_start, chunk_stop))

                if only_erasures:
                    erasure_count = rng.randint(1, min(nsym, len(positions)))
                    error_count   = 0
                else:
                    erasure_count = rng.randint(0, min(nsym, len(positions)))
                    error_count   = rng.randint(0, min((nsym - erasure_count) // 2,
                                                       len(positions) - erasure_count))
                    if erasure_count == error_count == 0:
                        erasure_count = 1

                damaged_positions = rng.sample(positions, erasure_count + error_count)
                erase_pos.extend(damaged_positions[:erasure_count])
                for position in damaged_positions:
                    corrupted[position] ^= rng.randint(1, 255)

            with self.subTest(case          = case,
                              nsym          = nsym,
                              nsize         = nsize,
                              fcr           = fcr,
                              prim          = prim,
                              only_erasures = only_erasures):

                python_decoded, python_corrected, _ = python_codec.decode(corrupted, erase_pos=erase_pos, only_erasures=only_erasures)
                native_decoded, native_corrected    = native_codec.decode(corrupted, erase_pos=erase_pos, only_erasures=only_erasures)

                self.assertEqual(native_decoded,   python_decoded)
                self.assertEqual(native_corrected, python_corrected)
                self.assertEqual(native_decoded,   message)
                self.assertEqual(native_corrected, encoded)
                self.assertEqual(native_codec.check(native_corrected),
                                 python_codec.check(python_corrected))
