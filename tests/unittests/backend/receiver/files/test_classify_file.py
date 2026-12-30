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

from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from src.backend.receiver.files.classify_file import ClassifyFileImport
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import RelayLimits
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment


class TestClassifyFileImport(unittest.TestCase):
    """Verify authorization, bounded reassembly, and file storage."""

    def setUp(self) -> None:
        """Create one authorized prompt with a committed file digest."""
        self.token    = b't' * 32
        self.ts       = datetime(2026, 10, 30)
        self.importer = ClassifyFileImport()
        self.importer.authorize(self.token)
        self.importer.receive(DatagramClassifyCommit(self.token, blake2b(b'data'), self.ts))

    def fragment(self, payload: bytes) -> DatagramClassifyFileFragment:
        """Build a complete single-fragment payload with its real checksum."""
        return DatagramClassifyFileFragment(self.token, 1, 1, payload, blake2b(payload), self.ts)

    def assert_cleared(self) -> None:
        """Check that no authorization or partial file survives consumption."""
        self.assertIsNone(self.importer.token)
        self.assertIsNone(self.importer.file_hash)
        self.assertEqual(self.importer.packet_total, 0)
        self.assertEqual(self.importer.fragments, {})

    def test_invalid_authorization_preserves_current_prompt(self) -> None:
        """Reject an invalid token without replacing an authorized import."""
        with self.assertRaisesRegex(SoftError, 'Invalid classify file token') as raised:
            self.importer.authorize(b'short')
        self.assertIsInstance(raised.exception.__cause__, ValidationError)
        self.assertEqual(self.importer.token, self.token)
        self.assertEqual(self.importer.file_hash, blake2b(b'data'))

    def test_authorization_replaces_partial_import(self) -> None:
        """Discard buffered fragments and the old hash when a new prompt opens."""
        fragment = DatagramClassifyFileFragment(self.token, 1, 2,
                                                b'x' * RelayLimits.FILE_FRAGMENT_SIZE, None, self.ts)
        self.assertIsNone(self.importer.receive(fragment))
        self.importer.authorize(b'n' * 32)
        self.assertEqual(self.importer.token, b'n' * 32)
        self.assertIsNone(self.importer.file_hash)
        self.assertEqual(self.importer.packet_total, 0)
        self.assertEqual(self.importer.fragments, {})

    def test_stale_and_unauthorized_datagrams_are_ignored(self) -> None:
        """Ignore stale cancellation and traffic arriving without authorization."""
        self.assertIsNone(self.importer.receive(DatagramClassifyFileCancel(b's' * 32, self.ts)))
        self.assertEqual(self.importer.token, self.token)
        self.importer.clear()
        self.assertIsNone(self.importer.receive(self.fragment(b'file\x00data')))
        self.assert_cleared()

    def test_cancel_consumes_authorization(self) -> None:
        """Clear all import state on cancellation for the active prompt."""
        self.assertIsNone(self.importer.receive(DatagramClassifyFileCancel(self.token, self.ts)))
        self.assert_cleared()

    def test_fragments_wait_for_commitment_and_hash_cannot_change(self) -> None:
        """Require a commitment before caching and reject a changed commitment."""
        self.importer.authorize(self.token)
        self.assertIsNone(self.importer.receive(self.fragment(b'file\x00data')))
        self.assertEqual(self.importer.fragments, {})
        commit = DatagramClassifyCommit(self.token, blake2b(b'data'), self.ts)
        self.assertIsNone(self.importer.receive(commit))
        self.assertIsNone(self.importer.receive(commit))
        with self.assertRaisesRegex(ValidationError, 'already pinned'):
            self.importer.receive(DatagramClassifyCommit(self.token, blake2b(b'other'), self.ts))
        self.assertEqual(self.importer.file_hash, commit.file_hash)

    def test_fragment_count_and_conflicting_duplicates_are_rejected(self) -> None:
        """Retain the original fragment after count, byte, or checksum conflicts."""
        payload = b'x' * RelayLimits.FILE_FRAGMENT_SIZE
        first   = DatagramClassifyFileFragment(self.token, 2, 2, payload, blake2b(payload), self.ts)
        self.assertIsNone(self.importer.receive(first))
        self.assertIsNone(self.importer.receive(first))
        cases = (
            (DatagramClassifyFileFragment(self.token, 2, 3, payload, None, self.ts), 'count changed'),
            (DatagramClassifyFileFragment(self.token, 2, 2, b'y', blake2b(b'y'), self.ts), 'Conflicting'),
            (DatagramClassifyFileFragment(self.token, 2, 2, payload, b'z' * 32, self.ts), 'Conflicting'),
        )
        for fragment, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValidationError, error):
                self.importer.receive(fragment)
        self.assertEqual(self.importer.fragments, {2: first})

    def test_out_of_order_fragments_store_verified_bytes_with_unique_names(self) -> None:
        """Reassemble in packet order and preserve an existing file on disk."""
        data    = b'd' * RelayLimits.FILE_FRAGMENT_SIZE
        payload = b'report.txt\x00' + data
        first   = DatagramClassifyFileFragment(self.token, 1, 2, payload[:RelayLimits.FILE_FRAGMENT_SIZE], None, self.ts)
        last    = DatagramClassifyFileFragment(self.token, 2, 2, payload[RelayLimits.FILE_FRAGMENT_SIZE:],
                                               blake2b(payload), self.ts)
        with TemporaryDirectory() as directory, patch.object(Path, 'home', return_value=Path(directory)):
            destination = Path(directory) / 'Downloads' / 'tfc' / 'classified'
            destination.mkdir(parents=True)
            existing = destination / 'report.txt'
            existing.write_bytes(b'original')
            self.importer.authorize(self.token)
            self.importer.receive(DatagramClassifyCommit(self.token, blake2b(data), self.ts))
            self.assertIsNone(self.importer.receive(last))
            stored = self.importer.receive(first)
            self.assertIsNotNone(stored)
            assert stored is not None
            self.assertEqual(stored.parent, destination)
            self.assertNotEqual(stored, existing)
            self.assertEqual(stored.read_bytes(), data)
            self.assertEqual(existing.read_bytes(), b'original')
        self.assert_cleared()

    def test_invalid_completed_payloads_consume_authorization_without_storage(self) -> None:
        """Reject corrupt, oversized, malformed, and hash-mismatched files before I/O."""
        cases = (
            (b'file\x00data', b'z' * 32, RelayLimits.MAX_FILE_SIZE, 'checksum failed'),
            (b'n' * 256 + b'\x00data', None, 3, 'checksum failed'),
            (b'no separator', None, RelayLimits.MAX_FILE_SIZE, 'payload was invalid'),
            (b'file\x00data', None, 3, 'payload was invalid'),
            (b'\xff\x00data', None, RelayLimits.MAX_FILE_SIZE, 'not valid UTF-8'),
            (b'../file\x00data', None, RelayLimits.MAX_FILE_SIZE, 'printable basename'),
            (b'file\x00other', None, RelayLimits.MAX_FILE_SIZE, 'pinned hash'),
        )
        for payload, checksum, limit, error in cases:
            with self.subTest(error=error):
                self.importer.authorize(self.token)
                self.importer.receive(DatagramClassifyCommit(self.token, blake2b(b'data'), self.ts))
                fragment = self.fragment(payload)
                if checksum is not None:
                    fragment = DatagramClassifyFileFragment(self.token, 1, 1, payload, checksum, self.ts)
                with (patch('src.backend.receiver.files.classify_file.RelayLimits',
                            SimpleNamespace(MAX_FILE_SIZE=limit)),
                      patch('src.backend.receiver.files.classify_file.store_unique') as store,
                      self.assertRaisesRegex(ValidationError, error)):
                    self.importer.receive(fragment)
                store.assert_not_called()
                self.assert_cleared()

    def test_storage_failure_consumes_authorization(self) -> None:
        """Prevent retrying a consumed prompt after a disk write fails."""
        with (patch('src.backend.receiver.files.classify_file.store_unique', side_effect=OSError('disk full')),
              self.assertRaisesRegex(OSError, 'disk full')):
            self.importer.receive(self.fragment(b'file\x00data'))
        self.assert_cleared()


if __name__ == '__main__':
    unittest.main()
