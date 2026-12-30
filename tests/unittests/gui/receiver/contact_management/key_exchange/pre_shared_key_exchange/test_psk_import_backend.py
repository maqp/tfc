"""Test authenticated PSK import, resource bounds and profile-scoped worker updates.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import tempfile
import unittest

from hashlib import blake2b
from multiprocessing.queues import Queue as ProcessQueue
from pathlib import Path
from queue import Empty, Queue
from typing import cast, Optional as O
from unittest.mock import call, Mock, patch

from argon2.exceptions import HashingError

from src.backend.transmitter.key_exchanges.pre_shared_key import PreSharedKeyBackend
from src.common.crypto.algorithms.argon2 import argon2_kdf
from src.common.crypto.argon2_salt import PSKArgon2Salt
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, MessageKeyContact, PSKEncryptionKey
from src.common.crypto.password import Password
from src.common.crypto.psk_printable import encode_printable_psk
from src.common.crypto.pt_ct import PSKPT
from src.common.entities.window_uid import WindowUID
from src.common.queues import RxQueue
from src.common.statics import Argon2Literals, DomainSeparator, KexStatus
from src.common.types_compound import ReceiverContactPSKUpdateTuple
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange import psk_import_backend
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_backend import ReceiverContactPSKImportBackend
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverContactPSKImportBackend(unittest.TestCase):
    """Keep PSK encryption/decryption real and mock database/worker boundaries and expensive KDF costs."""

    def setUp(self) -> None:
        """Use the same remote Alice in two profiles and a nonzero PSK root key."""
        self.work = create_contact(profile_pub_key=nick_to_profile_pub_key('Work'), kex_status=KexStatus.PSK_NO_RX_PSK)
        self.family = create_contact(profile_pub_key=nick_to_profile_pub_key('Family'), kex_status=KexStatus.PSK_NO_RX_PSK)
        self.contacts = {WindowUID.for_contact(contact): contact for contact in (self.work, self.family)}
        self.contact_list = Mock(spec=ContactList)
        self.contact_list.get_contact_by_window_uid.side_effect = self.contacts.__getitem__
        self.contact_list.has_pub_key.return_value = True
        self.key_store = Mock(spec=KeyStore)
        self.key_store.has_keyset.return_value = True
        self.key_store.has_rx_mk.return_value = False
        self.queue: Queue[ReceiverContactPSKUpdateTuple] = Queue()
        self.queues = Mock(spec=RxQueue)
        updates = Mock(wraps=self.queue)
        self.queues.receiver_contact_psk_updates = cast('ProcessQueue[ReceiverContactPSKUpdateTuple]', cast(object, updates))
        # Simulate the worker acknowledging the most recently queued import.
        self.queues.receiver_contact_psk_ack = Mock()
        self.queues.receiver_contact_psk_ack.get.side_effect = lambda timeout: (updates.put.call_args.args[0][-1], True)
        self.backend = ReceiverContactPSKImportBackend()
        self.backend.contact_list = self.contact_list
        self.backend.key_store = self.key_store
        self.backend.queues = self.queues
        self.backend._imported_contact_psks = set()
        self.psk_root_key = b'\x11' * 32
        self.encryption_key = PSKEncryptionKey(b'\x33' * 32)
        self.salt = PSKArgon2Salt(b'\x44' * 16)
        self.costs = (Argon2Literals.ARGON2_MIN_TIME_COST, 128 * 1024, 1)

        patcher  = patch.object(psk_import_backend, argon2_kdf.__name__, return_value=self.encryption_key.raw_bytes)
        self.kdf = patcher.start()
        self.addCleanup(patcher.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def encrypted_payload(self,
                          *,
                          time_cost      : int                 = 1,
                          memory_index   : int                 = 0,
                          lanes          : int                 = 1,
                          plaintext      : O[bytes]            = None,
                          encryption_key : O[PSKEncryptionKey] = None,
                          ) -> bytes:
        """Build authenticated ciphertext with independently chosen Argon2 parameters."""
        plaintext      = self.psk_root_key if plaintext is None else plaintext
        encryption_key = self.encryption_key if encryption_key is None else encryption_key

        costs      = time_cost.to_bytes(4) + bytes((memory_index,)) + lanes.to_bytes(2)
        ciphertext = encryption_key.encrypt_and_sign(PSKPT(plaintext))
        return self.salt.salt_bytes + costs + ciphertext.ct_bytes

    def assert_contact_keys(self, keys, contact) -> None:
        """Compare typed key bytes; key objects deliberately use object identity for equality."""
        header_key, message_key = keys
        self.assertIsInstance(header_key, HeaderKeyContact)
        self.assertIsInstance(message_key, MessageKeyContact)
        recipient = contact.profile_pub_key.public_bytes_raw
        self.assertEqual(header_key.raw_bytes, blake2b(recipient, key=self.psk_root_key,
                                                       person=DomainSeparator.HEADER_KEY, digest_size=32).digest())
        self.assertEqual(message_key.raw_bytes, blake2b(recipient, key=self.psk_root_key,
                                                        person=DomainSeparator.MESSAGE_KEY, digest_size=32).digest())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_file_import_queues_exact_keys_owner_and_path_and_returns_bound_contact(self) -> None:
        """Only the selected profile/contact receives the authenticated PSK and its import result."""
        path = self.directory / 'contact.psk'
        path.write_bytes(self.encrypted_payload())
        uid = str(WindowUID.for_contact(self.work))
        result = self.backend.import_contact_psk(uid, str(path), 'PSK password')
        self.assertEqual((result.uid, result.contact_name), (uid, self.work.nick.value))
        self.assertEqual(self.key_store.add_contact_psk.call_count, 1)
        arguments = self.key_store.add_contact_psk.call_args.args
        self.assertEqual(arguments[:2], (self.work.onion_pub_key, self.work.profile_pub_key))
        self.assert_contact_keys(arguments[2:], self.work)
        self.assertEqual(self.key_store.add_contact_psk.call_args.kwargs, {'store': False})
        update = self.queue.get_nowait()
        self.assertEqual(update[:2], (self.work.profile_pub_key, self.work.onion_pub_key))
        self.assertIs(update[2], arguments[2])
        self.assertIs(update[3], arguments[3])
        self.assertEqual(update[4], str(path))
        self.assertEqual(self.backend._imported_contact_psks, {WindowUID.for_contact(self.work)})
        password, salt, *costs = self.kdf.call_args.args
        self.assertEqual(password.password, 'PSK password')
        self.assertEqual(salt.salt_bytes, self.salt.salt_bytes)
        self.assertEqual(tuple(costs), self.costs)
        self.contact_list.has_pub_key.assert_called_once_with(self.work.onion_pub_key, self.work.profile_pub_key)
        self.key_store.has_keyset.assert_called_once_with(self.work.onion_pub_key, self.work.profile_pub_key)
        self.key_store.has_rx_mk.assert_called_once_with(self.work.onion_pub_key, self.work.profile_pub_key)

    def test_printed_imports_keep_identical_remote_contacts_separate_and_prevent_duplicate_work(self) -> None:
        """A Work import does not block Family's Alice, while retrying Work is rejected before KDF work."""
        encoded = encode_printable_psk(self.encrypted_payload())
        results = [self.backend.import_printed_contact_psk(str(WindowUID.for_contact(contact)), encoded, 'password')
                   for contact in (self.work, self.family)]
        self.assertNotEqual(results[0].uid, results[1].uid)
        self.assertEqual(self.key_store.add_contact_psk.call_count, 2)
        for contact, invocation in zip((self.work, self.family), self.key_store.add_contact_psk.call_args_list):
            self.assertEqual(invocation.args[:2], (contact.onion_pub_key, contact.profile_pub_key))
            self.assert_contact_keys(invocation.args[2:], contact)
            self.assertEqual(invocation.kwargs, {'store': False})
            update = self.queue.get_nowait()
            self.assertEqual(update[:2], (contact.profile_pub_key, contact.onion_pub_key))
            self.assertIs(update[2], invocation.args[2])
            self.assertIs(update[3], invocation.args[3])
            self.assertIsNone(update[4])
        with self.assertRaisesRegex(RuntimeError, 'already been imported'):
            self.backend.import_printed_contact_psk(str(WindowUID.for_contact(self.work)), encoded, 'password')
        self.assertEqual(self.kdf.call_count, 2)
        self.assertTrue(self.queue.empty())

    def test_ineligible_contacts_fail_before_file_read_or_key_derivation(self) -> None:
        """Removed contacts, non-PSK exchange, missing keysets and existing RX keys prohibit import."""
        normal = create_contact('Bob', profile_pub_key=self.work.profile_pub_key)
        self.contacts[WindowUID.for_contact(normal)] = normal
        cases = [('removed', self.work, False, True, False, 'no longer available'),
                 ('normal exchange', normal, True, True, False, 'does not use PSK'),
                 ('missing keyset', self.work, True, False, False, 'no keyset'),
                 ('existing RX keys', self.work, True, True, True, 'already been imported')]
        for name, contact, available, keyset, rx_keys, error in cases:
            with self.subTest(case=name):
                self.contact_list.has_pub_key.return_value = available
                self.key_store.has_keyset.return_value = keyset
                self.key_store.has_rx_mk.return_value = rx_keys
                with self.assertRaisesRegex(RuntimeError, error):
                    self.backend.import_contact_psk(str(WindowUID.for_contact(contact)), '/missing.psk', 'password')
        self.kdf.assert_not_called()
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())
        self.assertEqual(self.backend._imported_contact_psks, set())

    def test_worker_acknowledgements_require_current_request_and_persistence(self) -> None:
        """Reject stale, failed or missing acknowledgements without publishing imported keys."""
        encoded = encode_printable_psk(self.encrypted_payload())
        request_id = b'current request'
        for replies, message in (([(b'old request', True), Empty()], 'did not confirm'),
                                  ([(request_id, False)], 'could not save')):
            with self.subTest(message=message):
                self.queues.receiver_contact_psk_ack.get.side_effect = replies
                with patch.multiple(psk_import_backend,
                                    csprng=Mock(return_value=request_id),
                                    monotonic=Mock(side_effect=[100.0, 105.0, 111.0])):
                    with self.assertRaisesRegex(RuntimeError, message):
                        self.backend.import_printed_contact_psk(
                            str(WindowUID.for_contact(self.work)), encoded, 'password')
                self.key_store.add_contact_psk.assert_not_called()
                self.assertEqual(self.backend._imported_contact_psks, set())
                self.assertEqual(self.queue.get_nowait()[-1], request_id)
                self.assertEqual(self.queues.receiver_contact_psk_ack.get.call_args_list,
                                 [call(timeout=5.0), call(timeout=0.0)] if len(replies) == 2 else [call(timeout=5.0)])
                self.queues.receiver_contact_psk_ack.reset_mock()

    def test_file_size_is_checked_before_read_and_growth_is_rejected(self) -> None:
        """Reject wrong sizes and growth after fstat before deriving any key."""
        path = self.directory / 'contact.psk'
        payload = self.encrypted_payload()
        path.write_bytes(payload + b'x')
        with self.assertRaisesRegex(RuntimeError, r'^Invalid PSK file\.$'):
            self.backend.import_contact_psk(str(WindowUID.for_contact(self.work)), str(path), 'password')
        with patch.multiple(psk_import_backend, fstat=Mock(return_value=Mock(st_size=len(payload)))):
            with self.assertRaisesRegex(RuntimeError, r'^Invalid PSK file\.$'):
                self.backend.import_contact_psk(str(WindowUID.for_contact(self.work)), str(path), 'password')
        self.kdf.assert_not_called()
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())

    def test_missing_file_or_directory_is_rejected_before_derivation(self) -> None:
        """File selection must identify an existing regular file."""
        for path in (self.directory / 'missing.psk', self.directory):
            with self.subTest(path=path):
                with self.assertRaisesRegex(RuntimeError, 'Select an existing PSK file'):
                    self.backend.import_contact_psk(str(WindowUID.for_contact(self.work)), str(path), 'password')
        self.kdf.assert_not_called()
        self.key_store.add_contact_psk.assert_not_called()

    def test_file_read_error_is_reported_without_import_bookkeeping(self) -> None:
        """An unreadable selected file cannot install keys or mark the contact imported."""
        path = self.directory / 'contact.psk'
        path.write_bytes(self.encrypted_payload())
        with patch.object(Path, 'open', side_effect=OSError('read denied')):
            with self.assertRaisesRegex(RuntimeError, 'Unable to read PSK file: read denied') as raised:
                self.backend.import_contact_psk(str(WindowUID.for_contact(self.work)), str(path), 'password')
        self.assertIsInstance(raised.exception.__cause__, OSError)
        self.kdf.assert_not_called()
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())
        self.assertEqual(self.backend._imported_contact_psks, set())

    def test_invalid_printed_encoding_or_checksum_is_rejected_before_derivation(self) -> None:
        """Base32 input and checksum errors remain visible without installing any key material."""
        encoded = encode_printable_psk(self.encrypted_payload())
        altered = ('A' if encoded[0] != 'A' else 'B') + encoded[1:]
        for text in ('invalid!', altered):
            with self.subTest(text=text[:8]):
                with self.assertRaises(RuntimeError) as raised:
                    self.backend.import_printed_contact_psk(str(WindowUID.for_contact(self.work)), text, 'password')
                self.assertIsInstance(raised.exception.__cause__, ValueError)
        self.kdf.assert_not_called()
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())

    def test_malformed_file_lengths_are_rejected_before_key_derivation(self) -> None:
        """Truncated or extended files cannot supply incomplete fixed-width KDF headers."""
        valid = self.encrypted_payload()
        for payload in (b'invalid', valid[:-1], valid + b'x'):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(RuntimeError, r'^Invalid PSK file\.$'):
                    self.backend._load_contact_psk_data(payload, 'password', self.work.profile_pub_key)
        self.kdf.assert_not_called()

    def test_each_untrusted_kdf_cost_is_bounded_before_derivation(self) -> None:
        """Reject invalid time costs, memory indices and lane counts before Argon2."""
        for time_cost, memory_index, lanes in ((0, 0, 1), (1, 26, 1), (1, 255, 1), (1, 0, 0), (1, 0, 1025)):
            with self.subTest(time_cost=time_cost, memory_index=memory_index, lanes=lanes):
                payload = self.encrypted_payload(time_cost=time_cost, memory_index=memory_index, lanes=lanes)
                with self.assertRaisesRegex(RuntimeError, r'^Invalid PSK file\.$'):
                    self.backend._load_contact_psk_data(payload, 'password', self.work.profile_pub_key)
        self.kdf.assert_not_called()

    def test_minimum_and_maximum_valid_costs_reach_derivation_unchanged(self) -> None:
        """Pass the exact preset costs and lane counts to Argon2."""
        maxima = (2**32 - 1, 2**32 - 1, 1024)
        with patch('src.common.crypto.algorithms.argon2.get_available_memory', return_value=maxima[1]):
            for costs, memory_index in ((self.costs, 0), ((1, 2 * 1024**3, 1), 24), (maxima, 25)):
                with self.subTest(costs=costs):
                    payload = self.encrypted_payload(time_cost=costs[0], memory_index=memory_index, lanes=costs[2])
                    keys    = self.backend._load_contact_psk_data(payload, 'password', self.work.profile_pub_key)
                    self.assert_contact_keys(keys, self.work)
                    self.assertEqual(self.kdf.call_args.args[2:], costs)

    def test_psk_cost_above_available_memory_is_rejected_before_derivation(self) -> None:
        """Refuse to allocate more memory than reported available."""
        payload = self.encrypted_payload(memory_index=25)
        with patch('src.common.crypto.algorithms.argon2.get_available_memory', return_value=2**32 - 2), \
                self.assertRaisesRegex(RuntimeError, 'Not enough available memory'):
            self.backend._load_contact_psk_data(payload, 'password', self.work.profile_pub_key)
        self.kdf.assert_not_called()

    def test_wrong_key_and_tampered_ciphertext_fail_authentication_without_installing_keys(self) -> None:
        """Wrong passwords and modified PSK contents use the same error and leave import state untouched."""
        payload = self.encrypted_payload()
        tampered = payload[:-1] + bytes([payload[-1] ^ 1])
        for encrypted, derived_key in ((payload, b'\x55' * 32), (tampered, self.encryption_key.raw_bytes)):
            with self.subTest(tampered=encrypted is tampered):
                self.kdf.return_value = derived_key
                with self.assertRaisesRegex(RuntimeError, r'^Invalid PSK password or file\.$'):
                    self.backend.import_printed_contact_psk(str(WindowUID.for_contact(self.work)),
                                                           encode_printable_psk(encrypted), 'password')
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())
        self.assertEqual(self.backend._imported_contact_psks, set())

    def test_argon2_failure_preserves_file_and_leaves_import_pending(self) -> None:
        """Report a derivation failure so the user can retry with the same file."""
        path    = self.directory / 'contact.psk'
        payload = self.encrypted_payload()
        path.write_bytes(payload)

        error = HashingError('Threading failure')
        self.kdf.side_effect = error
        uid = str(WindowUID.for_contact(self.work))
        with self.assertRaisesRegex(RuntimeError, 'Unable to derive the PSK protection key') as raised:
            self.backend.import_contact_psk(uid, str(path), 'password')

        self.assertIs(raised.exception.__cause__, error)
        self.assertEqual(self.kdf.call_args.kwargs, {'strict': False})
        self.assertEqual(path.read_bytes(), payload)
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())
        self.assertEqual(self.backend._imported_contact_psks, set())

    def test_authenticated_zero_psk_root_key_is_rejected(self) -> None:
        """Authenticated ciphertext must still contain a nonzero PSK root key."""
        encoded = encode_printable_psk(self.encrypted_payload(plaintext=bytes(32)))
        with self.assertRaisesRegex(RuntimeError, r'^Invalid PSK file\.$'):
            self.backend.import_printed_contact_psk(str(WindowUID.for_contact(self.work)), encoded, 'password')
        self.key_store.add_contact_psk.assert_not_called()
        self.assertTrue(self.queue.empty())
        self.assertEqual(self.backend._imported_contact_psks, set())

    def test_transmitter_export_round_trips_through_both_receiver_imports(self) -> None:
        """Import binary and Base32 exports with real Argon2id and authenticated decryption."""
        password    = 'Actual PSK password'
        time_cost   = IntArgon2TimeCost(1)
        memory_cost = IntArgon2MemoryCost(128 * 1024)
        lanes       = IntArgon2Parallelism(1)

        encryption_key = PSKEncryptionKey(argon2_kdf(Password(password), self.salt, time_cost, memory_cost, lanes))
        ciphertext     = encryption_key.encrypt_and_sign(PSKPT(self.psk_root_key))
        payload        = PreSharedKeyBackend._serialize_psk_file(self.salt, time_cost, memory_cost, lanes, ciphertext.ct_bytes)
        file_path      = self.directory / 'contact.psk'
        file_path.write_bytes(payload)

        self.kdf.side_effect = argon2_kdf

        keys = self.backend._load_contact_psk_file(str(file_path), password, self.work.profile_pub_key)
        self.assert_contact_keys(keys, self.work)

        self.backend.import_printed_contact_psk(str(WindowUID.for_contact(self.work)), encode_printable_psk(payload), password)
        _profile, _contact, header_key, message_key, *_rest = self.queue.get_nowait()
        self.assert_contact_keys((header_key, message_key), self.work)


if __name__ == '__main__':
    unittest.main()
