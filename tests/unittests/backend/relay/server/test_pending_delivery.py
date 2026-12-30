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

import fcntl
import json
import os
import unittest

from base64 import b85encode
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.backend.relay.delivery_receipt import DELIVERY_CHECKSUM_SIZE, DELIVERY_NONCE_SIZE, FIRST_DELETE_TOKEN
from src.backend.relay.server.pending_delivery import lock_contact_buffer, PendingDelivery, PendingDeliveryDatabase
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.statics import BufferFileName, DomainSeparator


class TestPendingDelivery(unittest.TestCase):
    """Test exact response framing, encrypted recovery, and safe acknowledgement."""

    def setUp(self) -> None:
        """Create an isolated contact directory and a real encrypted pending store."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.key       = BufferKey(b'B' * 32)
        self.database  = PendingDeliveryDatabase(self.key, directory.name, 'messages')
        self.name      = f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.0'

    def test_new_deliveries_have_distinct_nonces_and_exact_checksums(self) -> None:
        """Distinguish identical payloads across deliveries and preserve recovered responses."""
        packet = b'packet\nsecond record'
        nonces = [b'A' * DELIVERY_NONCE_SIZE, b'B' * DELIVERY_NONCE_SIZE]
        with patch('src.backend.relay.server.pending_delivery.os.urandom', side_effect=nonces):
            first  = PendingDelivery(packet, {})
            second = PendingDelivery(packet, {})

        for pending, nonce in ((first, nonces[0]), (second, nonces[1])):
            data     = packet + nonce
            checksum = blake2b(data, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM,
                               digest_size=DELIVERY_CHECKSUM_SIZE)
            self.assertEqual(pending.stored_response, data + checksum)
            self.assertEqual(pending.response, packet + b85encode(nonce + checksum))
        self.assertNotEqual(first.response, second.response)
        recovered = PendingDelivery(first.stored_response, {}, add_checksum=False)
        self.assertEqual(recovered.response, first.response)

    def test_encrypted_round_trip_and_interrupted_write_preserve_exact_response(self) -> None:
        """Recover the same wire response and ciphertext map after reopening or a staged write."""
        files   = {self.name: blake2b(b'ciphertext')}
        pending = PendingDelivery(b'private packet', files)
        with lock_contact_buffer(str(self.directory)):
            self.database.store_pending(pending)

        self.assertNotIn(pending.stored_response, Path(self.database.path_to_db).read_bytes())
        reopened  = PendingDeliveryDatabase(self.key, str(self.directory), 'messages')
        recovered = reopened.load_pending()
        assert recovered is not None
        self.assertEqual(recovered.response, pending.response)
        self.assertEqual(recovered.buffered_files, files)

        os.replace(reopened.path_to_db, reopened.path_to_temp_db)
        recovered = reopened.load_pending()
        assert recovered is not None
        self.assertEqual(recovered.response, pending.response)
        self.assertEqual(recovered.buffered_files, files)

    def test_absent_delivery_and_unmatched_tokens_do_not_delete_files(self) -> None:
        """Retain pending data until the exact nonzero acknowledgement arrives."""
        self.assertIsNone(self.database.load_pending())
        self.assertIsNone(self.database.confirm_pending(FIRST_DELETE_TOKEN))
        path = self.directory / self.name
        path.write_bytes(b'ciphertext')
        pending = PendingDelivery(b'packet', {self.name: blake2b(b'ciphertext')})
        self.database.store_pending(pending)
        for token in (FIRST_DELETE_TOKEN, b'wrong token'):
            with self.subTest(token=token):
                retained = self.database.confirm_pending(token)
                assert retained is not None
                self.assertEqual(retained.response, pending.response)
                self.assertEqual(path.read_bytes(), b'ciphertext')
                self.assertTrue(Path(self.database.path_to_db).exists())

    def test_confirmation_deletes_only_unchanged_records_and_the_pending_database(self) -> None:
        """Protect reused filenames and unrelated files when acknowledging an old batch."""
        reused  = f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.1'
        missing = f'{BufferFileName.RELAY_BUF_OUTGOING_FILE}.0'
        (self.directory / self.name).write_bytes(b'original')
        (self.directory / reused).write_bytes(b'new ciphertext')
        unrelated = self.directory / 'unrelated'
        unrelated.write_bytes(b'keep')
        pending = PendingDelivery(b'packet', {self.name: blake2b(b'original'),
                                              reused: blake2b(b'old ciphertext'),
                                              missing: blake2b(b'missing')})
        self.database.store_pending(pending)

        self.assertIsNone(self.database.confirm_pending(pending.stored_response[-DELIVERY_CHECKSUM_SIZE:]))

        self.assertFalse((self.directory / self.name).exists())
        self.assertFalse(Path(self.database.path_to_db).exists())
        self.assertEqual((self.directory / reused).read_bytes(), b'new ciphertext')
        self.assertEqual(unrelated.read_bytes(), b'keep')
        self.assertIsNone(self.database.load_pending())

    def test_load_rejects_invalid_framing_and_file_maps(self) -> None:
        """Reject malformed stored plaintext before exposing pending delivery state."""
        response = PendingDelivery(b'packet', {}).stored_response
        digest   = b'\xab' * DELIVERY_CHECKSUM_SIZE
        invalid_maps: list[object] = [[], {str(index): digest.hex() for index in range(51)},
                                      {self.name: 1}, {'bad': digest.hex()},
                                      {'../message.0': digest.hex()},
                                      {f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.\u0661': digest.hex()},
                                      {f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.x': digest.hex()},
                                      {self.name: 'zz'}, {self.name: 'aa'}, {self.name: digest.hex().upper()}]
        stored_values = [b'missing separator', b'{}\nshort', b'not-json\n' + response]
        for mapping in invalid_maps:
            stored_values.append(json.dumps(mapping).encode() + b'\n' + response)
        for stored in stored_values:
            with self.subTest(stored=stored[:80]):
                self.database.store_database(stored)
                with self.assertRaises(ValueError):
                    self.database.load_pending()

    def test_file_entry_requires_string_filename_and_digest(self) -> None:
        """Reject non-string entries even when invoked outside JSON decoding."""
        with self.assertRaisesRegex(ValueError, 'Invalid pending delivery file entry'):
            PendingDeliveryDatabase._decode_buffered_file(1, 'aa' * DELIVERY_CHECKSUM_SIZE)


class TestContactBufferLock(unittest.TestCase):
    """Test exclusive directory locking and descriptor cleanup on failure."""

    def test_lock_closes_descriptor_after_success_or_body_failure(self) -> None:
        """Hold an exclusive directory lock and release it on every context exit."""
        for fail in (False, True):
            with self.subTest(fail=fail):
                with (patch('src.backend.relay.server.pending_delivery.os.open', return_value=7) as open_directory,
                      patch('src.backend.relay.server.pending_delivery.fcntl.flock') as flock,
                      patch('src.backend.relay.server.pending_delivery.os.close') as close):
                    try:
                        with lock_contact_buffer('/contact'):
                            close.assert_not_called()
                            if fail:
                                raise OSError('body failed')
                    except OSError as error:
                        self.assertTrue(fail)
                        self.assertEqual(str(error), 'body failed')
                    open_directory.assert_called_once_with('/contact', os.O_RDONLY | os.O_DIRECTORY)
                    flock.assert_called_once_with(7, fcntl.LOCK_EX)
                    close.assert_called_once_with(7)

    def test_lock_failure_closes_descriptor_and_raises_the_error(self) -> None:
        """Close the opened directory if acquiring its lock fails."""
        with (patch('src.backend.relay.server.pending_delivery.os.open', return_value=7),
              patch('src.backend.relay.server.pending_delivery.fcntl.flock', side_effect=OSError('lock failed')),
              patch('src.backend.relay.server.pending_delivery.os.close') as close):
            with self.assertRaisesRegex(OSError, 'lock failed'):
                with lock_contact_buffer('/contact'):
                    self.fail('Entered the contact buffer without acquiring its lock.')
            close.assert_called_once_with(7)


if __name__ == '__main__':
    unittest.main()
