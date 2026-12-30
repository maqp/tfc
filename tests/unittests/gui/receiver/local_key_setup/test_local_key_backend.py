"""Test newest-candidate local-key import, replay rejection and authenticated worker updates.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from datetime import datetime, timedelta
from queue import Queue
from typing import TYPE_CHECKING, cast, Optional as O
from unittest.mock import Mock, patch

from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.keys.keys_symmetric import HeaderKeyLocal, LocalKeyProtectionKey, MessageKeyLocal
from src.common.crypto.pt_ct import LocalKeySetPT
from src.common.queues import RxQueue
from src.common.statics import LocalKeyDBMgmt, ReceiverLimits
from src.common.types_compound import LocalKeyDBUpsertLocalKeysetTuple, LocalKeyMgmt
from src.database.db_local_key import LocalKeyDB
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.gui.receiver.local_key_setup.local_key_backend import LocalKeyDatagramCache, ReceiverLocalKeyBackend


if TYPE_CHECKING:
    from multiprocessing.queues import Queue as ProcessQueue


class QueueWithoutQsize(Queue[DatagramReceiverLocalKey]):
    """Use deterministic queue delivery while rejecting nonportable size polling."""

    def qsize(self) -> int:
        """Fail if cache code starts relying on a racy queue size."""
        raise AssertionError('Local-key delivery must not use qsize().')


class TestReceiverLocalKeyBackend(unittest.TestCase):
    """Keep datagrams and cryptography real; mock only persistence and process queues."""

    def setUp(self) -> None:
        """Provide distinct nonzero key roles and two candidate encryption keys."""
        self.cache    = LocalKeyDatagramCache()
        self.incoming = QueueWithoutQsize()

        self.updates: Queue[LocalKeyDBUpsertLocalKeysetTuple] = Queue()

        self.database = Mock(spec=LocalKeyDB)
        self.database.has_keyset = False
        self.queues = Mock(spec=RxQueue)
        self.queues.datagram_local_keys = cast('ProcessQueue[DatagramReceiverLocalKey]',
                                               cast(object, self.incoming))
        self.queues.receiver_local_key_updates = cast('ProcessQueue[LocalKeyMgmt]', cast(object, self.updates))
        self.backend = ReceiverLocalKeyBackend()
        self.backend.local_key_datagram_cache = self.cache
        self.backend.local_key_db = self.database
        self.backend.queues = self.queues
        self.local_key_protection_key = LocalKeyProtectionKey(b'\x33' * 32)
        self.other_local_key_protection_key = LocalKeyProtectionKey(b'\x44' * 32)
        self.header_bytes = b'\x11' * 32
        self.message_bytes = b'\x22' * 32
        self.now = datetime(2026, 1, 1)

    def datagram(self,
                 *,
                 seconds                  : int                      = 0,
                 local_key_protection_key : O[LocalKeyProtectionKey] = None,
                 header                   : O[bytes]                 = None,
                 message                  : O[bytes]                 = None,
                 code                     : bytes                    = b'\xa5',
                 ) -> DatagramReceiverLocalKey:
        """Encrypt selectable valid-length material, including realistic authenticated zero keys."""
        local_key_protection_key = (self.local_key_protection_key
                                    if local_key_protection_key is None else local_key_protection_key)
        header  = self.header_bytes  if header  is None else header
        message = self.message_bytes if message is None else message

        ciphertext = local_key_protection_key.encrypt_and_sign(LocalKeySetPT(header + message + code))
        return DatagramReceiverLocalKey(ciphertext, self.now + timedelta(seconds=seconds))

    def assert_no_install(self) -> None:
        """A rejected candidate must neither persist keys nor tell the worker to activate them."""
        self.database.add_local_keyset.assert_not_called()
        self.assertTrue(self.updates.empty())
        self.assertTrue(self.cache.has_pending_datagram())
        self.assertFalse(self.cache.has_lkpk_hash(LKPKHash.from_local_key_protection_key(self.local_key_protection_key)))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_automatic_repeats_do_not_reinstall_keys_and_a_replacement_takes_precedence(self) -> None:
        """Ignore an imported ciphertext at new timestamps and install only the replacement candidate."""
        first = self.datagram()
        self.incoming.put(first)
        self.assertEqual(self.backend.import_local_key(self.local_key_protection_key.to_base10()), 'a5')
        repeated = DatagramReceiverLocalKey(first.local_key_ct, self.now + timedelta(seconds=5))
        self.incoming.put(repeated)
        self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
        self.assertFalse(self.cache.has_pending_datagram())
        self.database.add_local_keyset.assert_called_once()

        replacement = self.datagram(seconds=10,
                                    local_key_protection_key=self.other_local_key_protection_key,
                                    header=b'R' * 32, message=b'S' * 32, code=b'\xb6')
        self.incoming.put(replacement)
        self.incoming.put(repeated)
        self.incoming.put(replacement)
        self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())
        self.assertIs(self.cache.latest_datagram(), replacement)
        self.assertEqual(self.backend.import_local_key(self.other_local_key_protection_key.to_base10()), 'b6')
        self.assertEqual(self.database.add_local_keyset.call_count, 2)
        header, message, _lkpk_hash = self.database.add_local_keyset.call_args.args
        self.assertEqual(header.raw_bytes, b'R' * 32)
        self.assertEqual(message.raw_bytes, b'S' * 32)
        self.incoming.put(first)
        self.incoming.put(replacement)
        self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
        self.assertEqual(self.database.add_local_keyset.call_count, 2)

    def test_empty_cache_and_duplicate_deliveries_do_not_report_a_new_candidate(self) -> None:
        """A retransmission of cached ciphertext cannot reset the user's input."""
        self.assertIsNone(self.cache.latest_datagram())
        self.assertFalse(self.backend.cache_pending_local_key_datagrams())
        packet = self.datagram()
        self.incoming.put(packet)
        self.assertTrue(self.backend.cache_pending_local_key_datagrams())
        self.incoming.put(packet)
        self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
        self.assertTrue(self.backend.cache_pending_local_key_datagrams())
        self.assertIs(self.cache.latest_datagram(), packet)
        self.assertEqual(self.cache.datagram_hashes, set())

    def test_imported_ciphertext_stays_inert_after_replay_history_expires(self) -> None:
        """Keep automatic repeats harmless even when Receiver waits more than ten minutes."""
        first = self.datagram()
        with patch('src.gui.receiver.local_key_setup.local_key_backend.monotonic', return_value=100.0) as clock:
            self.incoming.put(first)
            self.assertEqual(self.backend.import_local_key(self.local_key_protection_key.to_base10()), 'a5')
            clock.return_value = 100.0 + ReceiverLimits.LOCAL_KEY_HASH_HISTORY_TTL
            self.incoming.put(DatagramReceiverLocalKey(first.local_key_ct, self.now + timedelta(hours=1)))
            self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
            self.assertFalse(self.cache.has_pending_datagram())
            self.assertEqual(self.cache.datagram_hashes, set())
        self.database.add_local_keyset.assert_called_once()

    def test_out_of_order_candidates_keep_newest_and_remember_discarded_ciphertexts(self) -> None:
        """Timestamp order, rather than arrival order, controls which local key the GUI imports."""
        older, newest, middle = [self.datagram(seconds=i) for i in (0, 2, 1)]
        for packet in (older, newest, middle):
            self.incoming.put(packet)
        self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())
        self.assertIs(self.cache.latest_datagram(), newest)
        self.assertEqual(self.cache.datagram_hashes, {older.datagram_hash, middle.datagram_hash})
        for packet in (older, middle):
            self.incoming.put(packet)
        self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
        self.assertIs(self.cache.latest_datagram(), newest)

    def test_same_timestamp_replacement_is_new_and_replay_cannot_restore_previous_candidate(self) -> None:
        """Distinct ciphertext at the same timestamp replaces input; replay of its predecessor is rejected."""
        first, replacement = self.datagram(), self.datagram(local_key_protection_key=self.other_local_key_protection_key)
        self.incoming.put(first)
        self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())
        self.incoming.put(replacement)
        self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())
        self.assertIs(self.cache.latest_datagram(), replacement)
        self.assertIn(first.datagram_hash, self.cache.datagram_hashes)
        self.incoming.put(first)
        self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
        self.assertIs(self.cache.latest_datagram(), replacement)

    def test_queue_draining_stops_at_the_batch_limit_and_resumes_on_the_next_poll(self) -> None:
        """Bound GUI work while retaining queued datagrams for the next cache poll."""
        batch_size = ReceiverLimits.DATAGRAM_QUEUE_SIZE
        packets    = [self.datagram(seconds=i) for i in range(batch_size + 1)]
        for packet in packets:
            self.incoming.put(packet)

        self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())
        self.assertIs(self.cache.latest_datagram(), packets[batch_size - 1])
        self.assertFalse(self.incoming.empty())
        self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())

        self.assertIs(self.cache.latest_datagram(), packets[-1])
        self.assertTrue(self.incoming.empty())
        self.assertEqual(self.cache.datagram_hashes, {packet.datagram_hash for packet in packets[:-1]})

    def test_replay_history_evicts_the_oldest_hash_at_capacity(self) -> None:
        """Keep the newest discarded ciphertexts and allow one outside the replay budget again."""
        packets = [self.datagram(seconds=i) for i in range(ReceiverLimits.LOCAL_KEY_HASH_HISTORY_SIZE + 1)]
        with patch('src.gui.receiver.local_key_setup.local_key_backend.monotonic', return_value=100.0):
            for packet in packets:
                self.incoming.put(packet)
                self.backend.discard_pending_local_key_datagrams()

            self.assertFalse(self.cache.has_pending_datagram())
            self.assertEqual(self.cache.datagram_hashes, {packet.datagram_hash for packet in packets[1:]})
            for packet in (packets[1], packets[-1]):
                self.incoming.put(packet)
            self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())

            self.incoming.put(packets[0])
            self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())
            self.assertIs(self.cache.latest_datagram(), packets[0])

    def test_duplicate_hash_does_not_extend_replay_history_past_its_elapsed_time_limit(self) -> None:
        """Expire at the TTL boundary despite duplicate reminders and a future datagram timestamp."""
        packet = self.datagram(seconds=10 * ReceiverLimits.LOCAL_KEY_HASH_HISTORY_TTL)
        self.incoming.put(packet)
        with patch('src.gui.receiver.local_key_setup.local_key_backend.monotonic', return_value=100.0) as elapsed:
            self.backend.discard_pending_local_key_datagrams()
            self.assertEqual(self.cache.datagram_hashes, {packet.datagram_hash})

            elapsed.return_value = 100.0 + ReceiverLimits.LOCAL_KEY_HASH_HISTORY_TTL - 1
            self.cache._remember_datagram_hash(packet.datagram_hash)
            self.incoming.put(packet)
            self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
            self.assertEqual(self.cache.datagram_hashes, {packet.datagram_hash})

            elapsed.return_value += 1
            self.incoming.put(packet)
            self.assertTrue(self.backend.cache_newer_pending_local_key_datagram())

        self.assertIs(self.cache.latest_datagram(), packet)
        self.assertEqual(self.cache.datagram_hashes, set())

    def test_discard_drains_queued_candidates_and_blocks_replays(self) -> None:
        """Cancellation also disposes of ciphertext still awaiting delivery to the GUI cache."""
        packets = [self.datagram(seconds=i) for i in (0, 1)]
        for packet in packets:
            self.incoming.put(packet)
        self.backend.discard_pending_local_key_datagrams()
        self.assertIsNone(self.cache.latest_datagram())
        self.assertEqual(self.cache.datagram_hashes, {packet.datagram_hash for packet in packets})
        for packet in packets:
            self.incoming.put(packet)
        self.assertFalse(self.backend.cache_newer_pending_local_key_datagram())
        self.backend.discard_pending_local_key_datagrams()
        self.database.add_local_keyset.assert_not_called()
        self.assertTrue(self.updates.empty())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_import_installs_exact_typed_keys_and_queues_the_same_objects(self) -> None:
        """Only the newest authenticated candidate's key roles and confirmation code reach the database/worker."""
        self.assertFalse(self.backend.has_local_key)
        older  = self.datagram(code=b'\x01', header=b'\x77' * 32, message=b'\x88' * 32)
        newest = self.datagram(seconds=1)
        for packet in (older, newest):
            self.incoming.put(packet)
        encoded = self.local_key_protection_key.to_base10()
        self.assertEqual(self.backend.import_local_key(' \n' + encoded[:20] + ' ' + encoded[20:] + '\t'), 'a5')
        self.database.add_local_keyset.assert_called_once()
        header, message, lkpk_hash = self.database.add_local_keyset.call_args.args
        self.assertIsInstance(header, HeaderKeyLocal)
        self.assertIsInstance(message, MessageKeyLocal)
        self.assertEqual(header.raw_bytes, self.header_bytes)
        self.assertEqual(message.raw_bytes, self.message_bytes)
        self.assertEqual(lkpk_hash, LKPKHash.from_local_key_protection_key(self.local_key_protection_key))
        operation, worker_header, worker_message, worker_hash = self.updates.get_nowait()
        self.assertEqual(operation, LocalKeyDBMgmt.INSERT_ROW)
        self.assertIs(worker_header, header)
        self.assertIs(worker_message, message)
        self.assertIs(worker_hash, lkpk_hash)
        self.assertTrue(self.updates.empty())
        self.assertFalse(self.cache.has_pending_datagram())
        self.assertTrue(self.cache.has_lkpk_hash(lkpk_hash))
        self.assertEqual(self.cache.datagram_hashes, {older.datagram_hash, newest.datagram_hash})
        self.database.has_keyset = True
        self.assertTrue(self.backend.has_local_key)

    def test_missing_ciphertext_and_invalid_encoded_keys_cannot_install(self) -> None:
        """Reject incomplete input, nondecimal text, checksum damage and encoded zero keys before activation."""
        with self.assertRaisesRegex(ValueError, '^Waiting for local key data from Transmitter\\.$'):
            self.backend.import_local_key(self.local_key_protection_key.to_base10())
        self.incoming.put(self.datagram())
        encoded  = self.local_key_protection_key.to_base10()
        damaged  = encoded[:-1] + ('1' if encoded[-1] != '1' else '2')
        zero_key = LocalKeyProtectionKey(bytes(32), allow_zero_key=True).to_base10()
        for value, error in (('short', 'Enter all 87 decimal digits'), ('a' * 87, 'Checksum error'),
                             (damaged, 'Checksum error'), (zero_key, 'Checksum error'),
                             ('9' * 87, 'Checksum error')):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, error):
                self.backend.import_local_key(value)
            self.assert_no_install()

    def test_current_and_previously_imported_lkpks_are_rejected(self) -> None:
        """Persistent replay protection survives restart, and this session also remembers older imported LKPKs."""
        for current in (True, False):
            with self.subTest(current_key=current):
                self.incoming.put(self.datagram())
                self.database.has_keyset = current
                current_key = self.local_key_protection_key if current else self.other_local_key_protection_key
                self.database.lkpk_hash = LKPKHash.from_local_key_protection_key(current_key)
                if not current:
                    self.cache.lkpk_hashes.add(LKPKHash.from_local_key_protection_key(self.local_key_protection_key))
                with self.assertRaisesRegex(ValueError, '^Entered an old local key protection key\\.$'):
                    self.backend.import_local_key(self.local_key_protection_key.to_base10())
                self.database.add_local_keyset.assert_not_called()
                self.assertTrue(self.updates.empty())

    def test_wrong_lkpk_cannot_authenticate_newest_candidate_or_fall_back_to_superseded_key(self) -> None:
        """An LKPK for a superseded exchange must not silently activate that old keyset."""
        self.incoming.put(self.datagram())
        newest = self.datagram(seconds=1, local_key_protection_key=self.other_local_key_protection_key)
        self.incoming.put(newest)
        with self.assertRaisesRegex(ValueError, '^Incorrect local key protection key\\.$'):
            self.backend.import_local_key(self.local_key_protection_key.to_base10())
        self.assertIs(self.cache.latest_datagram(), newest)
        self.assert_no_install()

    def test_authenticated_zero_keys_are_rejected_before_persistence(self) -> None:
        """Authenticated ciphertext is insufficient when either installed symmetric key is the forbidden zero key."""
        for role in ('header', 'message'):
            with self.subTest(role=role):
                self.cache.discard_all_pending()
                packet = (self.datagram(header=bytes(32)) if role == 'header'
                          else self.datagram(message=bytes(32)))
                self.incoming.put(packet)
                with self.assertRaisesRegex(RuntimeError, '^Invalid local key data\\.$'):
                    self.backend.import_local_key(self.local_key_protection_key.to_base10())
                self.assert_no_install()

    def test_persistence_failure_leaves_candidate_retryable_and_does_not_update_worker(self) -> None:
        """A database write failure cannot consume the candidate or claim its LKPK has already been used."""
        self.incoming.put(self.datagram())
        self.database.add_local_keyset.side_effect = OSError('disk full')
        with self.assertRaisesRegex(OSError, 'disk full'):
            self.backend.import_local_key(self.local_key_protection_key.to_base10())
        self.assertTrue(self.updates.empty())
        self.assertTrue(self.cache.has_pending_datagram())
        self.assertFalse(self.cache.has_lkpk_hash(LKPKHash.from_local_key_protection_key(self.local_key_protection_key)))
        self.database.add_local_keyset.side_effect = None
        self.assertEqual(self.backend.import_local_key(self.local_key_protection_key.to_base10()), 'a5')


if __name__ == '__main__':
    unittest.main()
