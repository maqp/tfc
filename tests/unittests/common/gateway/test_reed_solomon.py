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

Tests for the native Reed-Solomon codec wrapper.
"""

import shutil
import sys
import unittest

from importlib import util
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
from typing import cast
from unittest.mock import MagicMock, patch

from src.common.gateway import reed_solomon as rs_module
from src.common.gateway.reed_solomon import ReedSolomonError, RSCodec


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Extension Discovery                             │
# └───────────────────────────────────────────────────────────────────────────┘

class TestExtensionDiscovery(unittest.TestCase):
    """Test discovery and loading behavior at the native-extension boundary."""

    def test_loaded_extension_is_reused_and_incomplete_module_is_discarded(self) -> None:
        """Reuse only modules that expose the codec API."""
        codec_module = ModuleType('reed_solomon')
        codec_module.RSCodec = object

        with patch.dict(sys.modules, {rs_module.MODULE_NAME: codec_module}):
            self.assertIs(rs_module._get_loaded_extension(), codec_module)

        incomplete_module = ModuleType('reed_solomon')
        with patch.dict(sys.modules, {rs_module.MODULE_NAME: incomplete_module}):
            self.assertIsNone(rs_module._get_loaded_extension())
            self.assertNotIn(rs_module.MODULE_NAME, sys.modules)

    def test_candidate_paths_are_release_first_and_unique(self) -> None:
        """Prefer release artifacts while retaining debug and dependency candidates."""
        project_dir   = Path(self.id().replace('.', '_'))
        machinery     = getattr(rs_module.importlib, 'machinery')
        suffixes_name = next(name for name in vars(machinery) if name == 'EXTENSION_SUFFIXES')
        with patch.object(machinery, suffixes_name, ['.so']), \
                patch.object(Path, 'glob', return_value=[Path('dependency.so'), Path('dependency.so')]):
            candidates = rs_module._iter_extension_candidates(project_dir)

        self.assertEqual(candidates[:3], [project_dir / 'libreed_solomon.so',
                                         project_dir / 'target/release/reed_solomon.so',
                                         project_dir / 'target/release/libreed_solomon.so'])
        self.assertIn(Path('dependency.so'), candidates)
        self.assertEqual(len(candidates), len(set(candidates)))
        self.assertLess(candidates.index(project_dir / 'target/release/reed_solomon.so'),
                        candidates.index(project_dir / 'target/debug/reed_solomon.so'))

    def test_loader_skips_missing_candidates_and_loads_first_usable_extension(self) -> None:
        """Ignore absent files, then register and execute the first valid extension."""
        absent      = Path('absent-extension')
        candidate   = Path('candidate-extension')
        spec        = SimpleNamespace(loader=MagicMock())
        module      = ModuleType('reed_solomon')
        module.RSCodec = object
        spec_name   = next(name for name in vars(util) if name.startswith('spec_from_file'))
        module_name = next(name for name in vars(util) if name.startswith('module_from_spec'))

        with patch.object(rs_module, '_iter_extension_candidates', return_value=[absent, candidate]), \
                patch.object(Path, 'is_file', side_effect=[False, True]), \
                patch.object(util, spec_name, return_value=spec), \
                patch.object(util, module_name, return_value=module), \
                patch.dict(sys.modules, {}):
            loaded = rs_module._load_extension_from(Path('project'))

        self.assertIs(loaded, module)
        spec.loader.exec_module.assert_called_once_with(module)

        with patch.object(rs_module, '_iter_extension_candidates', return_value=[absent]), \
                patch.object(Path, 'is_file', return_value=False):
            self.assertIsNone(rs_module._load_extension_from(Path('project')))

        with patch.object(rs_module, '_iter_extension_candidates', return_value=[candidate]), \
                patch.object(Path, 'is_file', return_value=True), \
                patch.object(util, spec_name, side_effect=[None, SimpleNamespace(loader=None)]):
            self.assertIsNone(rs_module._load_extension_from(Path('project')))
            self.assertIsNone(rs_module._load_extension_from(Path('project')))

    def test_truncated_extension_is_skipped_in_favor_of_a_valid_artifact(self) -> None:
        """Reproduce the reported file-too-short failure using actual native libraries."""
        with TemporaryDirectory() as directory:
            project_dir = Path(directory)
            installed = project_dir / 'libreed_solomon.so'
            installed.write_bytes(b'\x7fELF')
            fallback = project_dir / 'target/release/libreed_solomon.so'
            fallback.parent.mkdir(parents=True)
            shutil.copyfile(rs_module.reed_solomon.__file__, fallback)
            with patch.dict(sys.modules):
                loaded = rs_module._load_extension_from(project_dir)
                assert loaded is not None
                assert loaded.__file__ is not None
                self.assertEqual(Path(loaded.__file__), fallback)
                self.assertTrue(callable(loaded.RSCodec))

    def test_failed_initialization_and_missing_codec_do_not_poison_the_module_registry(self) -> None:
        """Discard broken registered modules and continue to the next candidate."""
        usable = ModuleType('reed_solomon')
        usable.RSCodec = object
        for failure in ('creation', 'execution', 'missing-api'):
            with self.subTest(failure=failure):
                broken = ModuleType('reed_solomon')
                loaders = [MagicMock(), MagicMock()]
                if failure == 'execution':
                    loaders[0].exec_module.side_effect = ImportError('initialization failed')
                modules = [ImportError('file too short'), usable] if failure == 'creation' else [broken, usable]
                with patch.object(rs_module, '_iter_extension_candidates', return_value=[Path('bad.so'), Path('good.so')]), \
                        patch.object(Path, 'is_file', return_value=True), \
                        patch.object(util, util.spec_from_file_location.__name__,
                                     side_effect=[SimpleNamespace(loader=loader) for loader in loaders]), \
                        patch.object(util, util.module_from_spec.__name__, side_effect=modules), \
                        patch.dict(sys.modules):
                    self.assertIs(rs_module._load_extension_from(Path('project')), usable)
                    self.assertIs(sys.modules[rs_module.MODULE_NAME], usable)

    def test_only_corrupt_artifacts_report_rebuild_and_original_error(self) -> None:
        """A broken installation reports how to recover without caching a partial import."""
        with TemporaryDirectory() as directory, patch.dict(sys.modules):
            project_dir = Path(directory)
            candidate = project_dir / 'libreed_solomon.so'
            candidate.write_bytes(b'\x7fELF')
            with self.assertRaisesRegex(ImportError, 'Rebuild it with the installer') as failure:
                rs_module._load_extension_from(project_dir)
            self.assertIn(str(candidate), str(failure.exception))
            self.assertIn('file too short', str(failure.exception))
            self.assertNotIn(rs_module.MODULE_NAME, sys.modules)

    def test_module_loader_reuses_discovers_or_reports_missing_extension(self) -> None:
        """Use a loaded module first, then a project artifact, and report total absence."""
        loaded = ModuleType('reed_solomon')
        with patch.object(rs_module, '_get_loaded_extension', return_value=loaded):
            self.assertIs(rs_module._load_reed_solomon_module(), loaded)

        discovered = ModuleType('reed_solomon')
        project_dir = MagicMock()
        project_dir.is_dir.return_value = True
        with patch.object(rs_module, '_get_loaded_extension', return_value=None), \
                patch.object(rs_module, 'PROJECT_DIR', project_dir), \
                patch.object(rs_module, '_load_extension_from', return_value=discovered) as load:
            self.assertIs(rs_module._load_reed_solomon_module(), discovered)
        load.assert_called_once_with(project_dir)

        project_dir.is_dir.return_value = False
        with patch.object(rs_module, '_get_loaded_extension', return_value=None), \
                patch.object(rs_module, 'PROJECT_DIR', project_dir):
            with self.assertRaisesRegex(ModuleNotFoundError, 'Unable to locate the compiled Reed-Solomon extension'):
                rs_module._load_reed_solomon_module()

        project_dir.is_dir.return_value = True
        with patch.object(rs_module, '_get_loaded_extension', return_value=None), \
                patch.object(rs_module, 'PROJECT_DIR', project_dir), \
                patch.object(rs_module, '_load_extension_from', return_value=None):
            with self.assertRaisesRegex(ModuleNotFoundError, 'Unable to locate the compiled Reed-Solomon extension'):
                rs_module._load_reed_solomon_module()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Codec Wrapper                                │
# └───────────────────────────────────────────────────────────────────────────┘

class TestRSCodec(unittest.TestCase):
    """Test native codec interoperability and wrapper-only validation."""

    def test_binary_and_latin1_messages_round_trip_and_correct_errors(self) -> None:
        """Preserve input bytes and repair up to the configured number of corruptions."""
        codec   = RSCodec(nsym=6)
        message = b'\x00latin-1:\xff' * 30
        encoded = codec.encode(memoryview(message))

        self.assertEqual(codec.check(encoded), [True, True])
        encoded[4]   ^= 0xff
        encoded[73]  ^= 0xff
        encoded[139] ^= 0xff
        self.assertEqual(codec.check(encoded), [False, True])
        decoded, corrected = codec.decode(encoded)

        self.assertEqual(decoded, message)
        self.assertEqual(corrected, codec.encode(message))
        self.assertEqual(codec.encode('abc\xff'), codec.encode(b'abc\xff'))
        latin1_codeword = codec.encode('abc\xff').decode('latin1')
        self.assertEqual(codec.decode(latin1_codeword), (bytearray(b'abc\xff'), codec.encode(b'abc\xff')))
        self.assertEqual(codec.check(latin1_codeword), [True])

        uncorrectable = codec.encode(b'uncorrectable')
        for index in range(4):
            uncorrectable[index] ^= 0xff
        with self.assertRaises(ReedSolomonError):
            codec.decode(uncorrectable)

    def test_known_vectors_preserve_custom_field_compatibility(self) -> None:
        """Match historical known answers for the supported non-default field parameters."""
        vectors = ((12,
                    18,
                    '00faa123555555c000000354064432c02800fe97c434e1ff5365cf8fafe4'),
                   (14,
                    34,
                    '08faa123555555c000000354064432c0280e1b4d090cfc04887400000003500000000e1985ff9c6b33066ca9f43d12e8'))

        for nsym, message_length, encoded_hex in vectors:
            with self.subTest(nsym=nsym):
                expected = bytearray.fromhex(encoded_hex)
                message  = expected[:message_length]
                codec    = RSCodec(nsym, fcr=120, prim=0x187)

                self.assertEqual(codec.encode(message), expected)
                self.assertEqual(codec.decode(expected), (message, expected))
                self.assertEqual(codec.check(expected), [True])

    def test_long_messages_correct_errors_in_multiple_chunks(self) -> None:
        """Chunk a long stream and independently repair errors in distant chunks."""
        codec   = RSCodec()
        message = b'a' * 10_000
        encoded = codec.encode(message)

        encoded[177]  = 99
        encoded[2212] = 88

        checks = codec.check(encoded)
        self.assertEqual(len(checks), 41)
        self.assertEqual([index for index, valid in enumerate(checks) if not valid], [0, 8])
        self.assertEqual(codec.decode(encoded), (bytearray(message), codec.encode(message)))

    def test_alternating_codecs_keep_field_parameters_and_codewords_independent(self) -> None:
        """Interleave codecs with different fields without leaking one codec's tables into another."""
        message = b'hello world' * 30
        default = RSCodec(10)
        custom = RSCodec(12, fcr=120, prim=0x187)
        default_codeword = default.encode(message)
        custom_codeword = custom.encode(message)
        self.assertNotEqual(default_codeword, custom_codeword)

        for codec, expected in ((default, default_codeword), (custom, custom_codeword),
                                (default, default_codeword), (custom, custom_codeword)):
            with self.subTest(prim=codec.prim):
                damaged = expected.copy()
                damaged[0] ^= 0xff
                damaged[-1] ^= 0xff
                self.assertEqual(codec.decode(damaged), (bytearray(message), expected))
                self.assertEqual(codec.encode(message), expected)
                self.assertEqual(codec.check(expected), [True, True])

    def test_erasures_and_mixed_errors_are_corrected_at_the_limit(self) -> None:
        """Exercise global erasure positions, erasure-only mode, and mixed errata."""
        codec     = RSCodec()
        message   = bytes(range(250)) * 2
        encoded   = codec.encode(message)
        erase_pos = [0, 10, 254, 255, 300, 509, 510]

        for index in erase_pos:
            encoded[index] ^= 0xff

        decoded, corrected = codec.decode(encoded, erase_pos=erase_pos, only_erasures=True)
        self.assertEqual(decoded, message)
        self.assertEqual(corrected, codec.encode(message))

        mixed_codec   = RSCodec(nsym=11)
        mixed_message = b'hello world'
        mixed         = mixed_codec.encode(mixed_message)
        for index in range(8):
            mixed[index] = 0

        decoded, corrected = mixed_codec.decode(mixed, erase_pos=list(range(5)))
        self.assertEqual(decoded, mixed_message)
        self.assertEqual(corrected, mixed_codec.encode(mixed_message))
        with self.assertRaisesRegex(ReedSolomonError, 'could not correct message'):
            mixed_codec.decode(mixed, erase_pos=list(range(5)), only_erasures=True)

    def test_native_argument_boundaries_are_translated(self) -> None:
        """Expose native constructor and erasure validation through the public exception."""
        invalid_configurations = (({'nsize': 0},              'nsize must be in 1..=255 for GF(2^8)'),
                                  ({'nsize': 256},            'nsize must be in 1..=255 for GF(2^8)'),
                                  ({'nsym': 0},               'nsym must be in 1..nsize-1'),
                                  ({'nsym': 10, 'nsize': 10}, 'nsym must be in 1..nsize-1'),
                                  ({'generator': 3},          'only generator=2 is supported in this implementation'))
        for kwargs, message in invalid_configurations:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ReedSolomonError) as context:
                    RSCodec(**kwargs)
                self.assertEqual(str(context.exception), message)

        codec   = RSCodec()
        encoded = codec.encode(b'data')
        with self.assertRaises(ReedSolomonError) as context:
            codec.decode(bytes(codec.nsym - 1))
        self.assertEqual(str(context.exception), 'codeword shorter than nsym')

        with self.assertRaises(ReedSolomonError) as context:
            codec.decode(encoded, erase_pos=list(range(codec.nsym + 1)))
        self.assertEqual(str(context.exception), 'too many erasures')

    def test_invalid_configuration_and_per_call_nsym_are_rejected(self) -> None:
        """Reject native-wrapper options that cannot be represented by the Rust codec."""
        with self.assertRaisesRegex(ReedSolomonError, 'c_exp == 8'):
            RSCodec(c_exp=9)
        with self.assertRaisesRegex(ReedSolomonError, 'single_gen == True'):
            RSCodec(single_gen=False)

        native_codec = MagicMock(side_effect=ValueError('ReedSolomonError: invalid configuration'))
        with patch.object(rs_module, 'reed_solomon', SimpleNamespace(RSCodec=native_codec)):
            with self.assertRaisesRegex(ReedSolomonError, '^invalid configuration$'):
                RSCodec()

        codec = RSCodec(nsym=4)
        for method, data in ((codec.encode, b'data'), (codec.decode, codec.encode(b'data')), (codec.check, codec.encode(b'data'))):
            with self.subTest(method=method.__name__):
                with self.assertRaisesRegex(ReedSolomonError, 'nsym == self.nsym'):
                    method(data, nsym=5)

    def test_codec_can_be_reconstructed_from_serialized_configuration(self) -> None:
        """Recreate the native handle after serializing the dataclass state."""
        codec = RSCodec(nsym=8, nsize=64, fcr=1, prim=0x11d, generator=2)
        state = codec.__getstate__()
        clone = RSCodec.__new__(RSCodec)
        clone.__setstate__(state)

        self.assertEqual(clone.__getstate__(), state)
        self.assertEqual(clone.decode(clone.encode(b'restored'))[0], b'restored')

    def test_native_value_errors_are_translated_and_binary_input_is_validated(self) -> None:
        """Expose native failures as public errors and reject unsupported input values."""
        codec = RSCodec()

        native_codec = MagicMock()
        codec._codec = native_codec

        native_codec.decode.return_value = (b'decoded', b'corrected')
        self.assertEqual(codec.decode(bytearray(b'data'), erase_pos=[1], only_erasures=True),
                         (bytearray(b'decoded'), bytearray(b'corrected')))
        native_codec.decode.assert_called_once_with(b'data', erase_pos=[1], only_erasures=True)

        native_codec.encode.side_effect = ValueError('ReedSolomonError: bad encode')
        with self.assertRaisesRegex(ReedSolomonError, '^bad encode$'):
            codec.encode(b'data')

        native_codec.decode.side_effect = ValueError('bad decode')
        with self.assertRaisesRegex(ReedSolomonError, '^bad decode$'):
            codec.decode(b'data', erase_pos=[1], only_erasures=True)

        native_codec.check.side_effect = ValueError('bad check')
        with self.assertRaisesRegex(ReedSolomonError, '^bad check$'):
            codec.check(b'data')

        with self.assertRaisesRegex(TypeError, 'bytes-like or str'):
            codec.encode(cast(bytes, object()))
