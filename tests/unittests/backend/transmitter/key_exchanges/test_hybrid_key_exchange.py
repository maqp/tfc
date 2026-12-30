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

from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey

from src.backend.transmitter.key_exchanges.hybrid_key_exchange import HybridKeyExchangeBackend
from src.backend.transmitter.key_exchanges.hybrid_key_state import PendingHybridKeyStore, PendingMLKEM1024X448Exchange
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.backend.transmitter.sender.public_key_input import PublicKeyInputUpdate
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.hybrid_key_exchange import HybridPublicKey
from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMPrivateKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, LocalKeyProtectionKey, MessageKeyContact, MessageKeyUser, MLKEMSharedKey
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import ValidationError
from src.common.statics import FileReceptionMode, CryptoVarLength, KexStatus, KexMethod, KeyDBMgmt, KeyLength, MLKEMKeyMaterialType, PublicKeyEncoding, RxCommand
from src.common.utils.encoding import bound_public_key_encoded_length
from src.common.utils.validators import MAX_ONION_ADDRESS_INPUT_LENGTH
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from tests.factories import create_contact, nick_to_profile_pub_key


CONFIRMATION_CODE = ConfirmationCode(b'\xaf')


def hybrid_store(*, user_sends_public_key: bool = True) -> PendingHybridKeyStore:
    """Create deterministic X448 state and a valid ML-KEM key pair."""
    x448_private = X448PrivKey.from_private_bytes(b'X' * KeyLength.X448_PRIVATE_KEY)
    mlkem_private = MLKEMPrivateKey.generate()
    return PendingHybridKeyStore(x448_private, x448_private.x448_pub_key,
                                 mlkem_private, mlkem_private.public_key,
                                 user_sends_public_key)


def pending_exchange(*, store: O[PendingHybridKeyStore] = None) -> PendingMLKEM1024X448Exchange:
    """Bind pending keys to a profile-owned contact already confirmed by Receiver."""
    contact = create_contact(kex_status=KexStatus.PUB_KEY_PENDING)
    x448_private = X448PrivKey.from_private_bytes(b'X' * KeyLength.X448_PRIVATE_KEY)
    return PendingMLKEM1024X448Exchange(contact.onion_pub_key, Nick('Alice'), contact,
                                       x448_private, x448_private.x448_pub_key,
                                       hybrid_key_store=store, pending_contact_confirmed=True)


class Backend(HybridKeyExchangeBackend):
    """Compose hybrid exchange methods with narrow observable collaborators."""

    settings               : Any
    queues                 : Any
    contact_list           : Any
    group_list             : Any
    pending_keys           : Any
    onion_service          : Any
    _pending_mlkem1024x448 : Any

    def __init__(self, pending: O[PendingMLKEM1024X448Exchange] = None) -> None:
        contact = pending.contact if pending is not None else create_contact(kex_status=KexStatus.PUB_KEY_PENDING)
        profile = contact.profile_pub_key
        self.settings = SimpleNamespace(traffic_masking               = False,
                                        max_number_of_contacts        = 10,
                                        log_messages_by_default       = True,
                                        accept_files_by_default       = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                        show_notifications_by_default = True,
                                        local_testing_mode            = True,
                                        qubes                         = False)
        self.queues = SimpleNamespace(key_store_mgmt=Mock(), command_packet=Mock(),
                                      packet_tracking_events=Mock(), relay_packet=Mock())
        self.contact_list = Mock()
        self.contact_list.has_onion_pub_key.return_value = True
        self.contact_list.get_contacts_for_profile.return_value = [contact]
        self.contact_list.get_contact_by_pub_key.return_value = contact
        self.contact_list.get_contact_by_address_or_nick.return_value = contact
        self.group_list = Mock()
        self.pending_keys = Mock()
        self.pending_keys.get.return_value = None
        self.onion_service = SimpleNamespace(onion_addr_user    = profile.onion_address,
                                             onion_pub_key_user = profile,
                                             profiles           = SimpleNamespace(active_profile_pub_key=profile))
        self._pending_mlkem1024x448 = pending


class TestHybridExchangeStart(unittest.TestCase):
    """Test contact validation, retry state, and initial publications."""

    def test_rejects_unsupported_type_and_profile_contact_limit(self) -> None:
        """Stop before contact mutation for unsupported or over-limit setup."""
        backend = Backend()

        with self.assertRaisesRegex(NotImplementedError, 'supports MLKEM1024-X448'):
            backend.begin_mlkem1024x448_contact_add('address', 'Alice', KexMethod.PSK)
        backend.contact_list.has_onion_pub_key.side_effect = lambda *_args: False
        backend.settings.max_number_of_contacts = 1

        with self.assertRaisesRegex(RuntimeError, 'only allow 1 addresses'):
            backend.begin_mlkem1024x448_contact_add(
                backend.contact_list.get_contact_by_pub_key.return_value.onion_address,
                'Alice', KexMethod.MLKEM1024_X448)
        backend.contact_list.add_contact.assert_not_called()

    def test_new_exchange_adds_pending_contact_and_publishes_bound_state(self) -> None:
        """Store the contact before publishing Relay and Receiver records."""
        backend = Backend()
        contact = backend.contact_list.get_contact_by_pub_key.return_value
        contact.cached_x448_private_key = None
        backend.contact_list.has_onion_pub_key.side_effect = [True, False]
        store = hybrid_store()

        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.validate_onion_addr') as validate_address, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.validate_nick') as validate_nick, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.MLKEMPrivateKey.generate',
                      return_value=store.ml_kem_private_key_user), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.user_uses_ml_kem_public_key',
                      return_value=True), \
                patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key') as queue_key, \
                patch.object(HybridKeyExchangeBackend, '_queue_pending_contact_to_receiver') as queue_pending, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as relay:
            display = backend.begin_mlkem1024x448_contact_add(
                f' {contact.onion_address} ', '', KexMethod.MLKEM1024_X448)

        validate_address.assert_called_once_with(contact.onion_address, backend.onion_service.onion_addr_user)
        validate_nick.assert_called_once()
        backend.contact_list.add_contact.assert_called_once()
        self.assertEqual(display.contact_address, contact.onion_address)
        self.assertEqual(display.contact_nick, contact.onion_address[:5])
        self.assertFalse(display.contact_public_key_is_partial)
        self.assertIsInstance(relay.call_args.args[1], DatagramRelayAddContact)
        queue_key.assert_called_once_with(silent_wait=True)
        queue_pending.assert_called_once()
        self.assertIsNotNone(backend._pending_mlkem1024x448)
        self.assertIs(contact.cached_x448_private_key, backend._pending_mlkem1024x448.x448_private_key_user)
        backend.pending_keys.add_local_hybrid_key_state.assert_called_once()

    def test_resume_prefers_in_memory_then_persisted_private_state(self) -> None:
        """Reuse the in-memory exchange state and keep its existing exchange kind."""
        active_store = hybrid_store()
        active       = pending_exchange(store=active_store)
        backend      = Backend(active)

        backend.contact_list.get_contact_by_pub_key.return_value = active.contact

        persisted = Mock(record_state        = PendingKeyState.LOCAL_EXCHANGE,
                         is_new_key_exchange = False,
                         public_key_input    = 'cached',
                         encoding            = PublicKeyEncoding.BASE58)

        backend.pending_keys.get.return_value = persisted

        with patch.object(HybridKeyExchangeBackend, '_cached_pending_hybrid_key_store') as restore, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.validate_nick'), \
                patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key'), \
                patch.object(HybridKeyExchangeBackend, '_queue_pending_contact_to_receiver'), \
                patch.object(HybridKeyExchangeBackend, '_format_public_key_exchange_key', return_value='key'), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram'):
            display = backend.begin_mlkem1024x448_contact_add(
                active.contact.onion_address, ' Alice ', KexMethod.MLKEM1024_X448,
                queue_receiver_pending=False)

        restore.assert_not_called()
        self.assertFalse(backend._pending_mlkem1024x448.is_new_key_exchange)
        self.assertEqual(display.contact_public_key, 'cached')
        self.assertIs(display.contact_public_key_encoding, PublicKeyEncoding.BASE58)

    def test_resume_reconstructs_persisted_store_and_honors_explicit_exchange_kind(self) -> None:
        """Restore private state when no matching in-memory exchange is available."""
        backend = Backend()
        contact = backend.contact_list.get_contact_by_pub_key.return_value
        contact.cached_x448_private_key = None
        store = hybrid_store()

        backend.pending_keys.get.return_value = Mock(record_state     = PendingKeyState.LOCAL_EXCHANGE,
                                                     public_key_input = '',
                                                     encoding         = PublicKeyEncoding.BASE32)

        with patch.object(HybridKeyExchangeBackend, '_cached_pending_hybrid_key_store', return_value=store), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.validate_nick'), \
                patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key'), \
                patch.object(HybridKeyExchangeBackend, '_queue_pending_contact_to_receiver'), \
                patch.object(HybridKeyExchangeBackend, '_format_public_key_exchange_key', return_value='key'), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram'):
            backend.begin_mlkem1024x448_contact_add(
                contact.onion_address, 'Alice', KexMethod.MLKEM1024_X448,
                queue_receiver_pending=False, is_new_key_exchange=False)

        self.assertIs(backend._pending_mlkem1024x448.hybrid_key_store, store)
        self.assertIs(contact.cached_x448_private_key, store.x448_private_key_user)
        self.assertFalse(backend._pending_mlkem1024x448.is_new_key_exchange)


class TestPartialInputAndRelayOutput(unittest.TestCase):
    """Test bounded manual input and role-sensitive Relay datagrams."""

    def test_partial_address_is_trimmed_lowercase_and_profile_bound(self) -> None:
        """Send only the lower-case bounded address prefix."""
        backend = Backend(pending_exchange(store=hybrid_store()))
        text    = ' A B C ' * 3 + 'A' * 50
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as queue:
            backend.queue_partial_tfc_address(text)
        datagram = queue.call_args.args[1]
        self.assertIsInstance(datagram, DatagramRelayPartialTFCAddress)
        self.assertEqual(datagram.partial_address, ''.join(text.split()).lower()[:56].encode())
        self.assertEqual(datagram.profile_pub_key, backend.onion_service.profiles.active_profile_pub_key)

    def test_oversized_raw_address_is_rejected_before_relay_feedback(self) -> None:
        """Reject excessive formatting without sending an address prefix."""
        backend = Backend()
        address = ' ' * MAX_ONION_ADDRESS_INPUT_LENGTH + 'a'
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as queue, \
                self.assertRaisesRegex(ValidationError, 'Invalid address length'):
            backend.queue_partial_tfc_address(address)
        queue.assert_not_called()

    def test_partial_key_is_bounded_persisted_and_optionally_transient(self) -> None:
        """Save the input and always publish the same bounded bytes."""
        pending = pending_exchange(store=hybrid_store())
        backend = Backend(pending)
        with patch.object(HybridKeyExchangeBackend, '_store_pending_hybrid_state') as store:
            backend.queue_partial_mlkem1024x448_public_key('A' * 5000)
            backend.queue_partial_mlkem1024x448_public_key('B' * 5000, PublicKeyEncoding.BASE58, store=False)
        store.assert_called_once()
        updates = [item.args[0] for item in backend.queues.relay_packet.put.call_args_list]
        self.assertTrue(all(isinstance(item, PublicKeyInputUpdate) and item.sync for item in updates))
        datagrams = [item.snapshot for item in updates]
        self.assertTrue(all(isinstance(item, DatagramRelayPartialMLKEM1024X448PublicKey) for item in datagrams))
        self.assertEqual(len(datagrams[0].partial_key), CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
        self.assertEqual(len(datagrams[1].partial_key), CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)

    def test_partial_and_clear_fall_back_without_hybrid_store(self) -> None:
        """Keep manual input recoverable before private KEM state is attached."""
        pending = pending_exchange()
        backend = Backend(pending)
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as queue:
            backend.queue_partial_mlkem1024x448_public_key('partial')
            backend.clear_mlkem1024x448_public_key_input(PublicKeyEncoding.BASE58)
        update = backend.queues.relay_packet.put.call_args.args[0]
        self.assertIsInstance(update, PublicKeyInputUpdate)
        self.assertEqual(update.snapshot.partial_key, b'partial')
        self.assertFalse(update.sync)
        self.assertEqual(backend.pending_keys.add_partial_public_key.call_count, 2)
        backend.pending_keys.add_partial_public_key.assert_any_call(
            pending.pub_key_contact.onion_address, 'partial', PublicKeyEncoding.BASE32,
            pending.contact.profile_pub_key, persist=False)
        backend.pending_keys.add_partial_public_key.assert_any_call(
            pending.pub_key_contact.onion_address, '', PublicKeyEncoding.BASE58, pending.contact.profile_pub_key)
        self.assertIsInstance(queue.call_args.args[1], DatagramRelayClearPublicKeyInput)

    def test_explicit_sync_and_draft_save_preserve_current_input(self) -> None:
        """Force a short draft to synchronize and persist it after typing pauses."""
        backend = Backend(pending_exchange())
        backend.queue_partial_mlkem1024x448_public_key('ABC', sync=True)
        update = backend.queues.relay_packet.put.call_args.args[0]
        self.assertEqual(update.snapshot.partial_key, b'ABC')
        self.assertTrue(update.sync)
        backend.pending_keys.store_keys.assert_not_called()
        backend.save_mlkem1024x448_public_key_input()
        backend.pending_keys.store_keys.assert_called_once_with()

    def test_clear_with_hybrid_store_persists_empty_input(self) -> None:
        """Retain retry-safe private state while clearing only manual text."""
        pending = pending_exchange(store=hybrid_store())
        backend = Backend(pending)
        with patch.object(HybridKeyExchangeBackend, '_store_pending_hybrid_state') as store, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram'):
            backend.clear_mlkem1024x448_public_key_input()
        store.assert_called_once_with(pending.contact, '', PublicKeyEncoding.BASE32,
                                      pending.hybrid_key_store, pending.is_new_key_exchange)

    def test_public_key_queue_requires_hybrid_state_and_obeys_roles(self) -> None:
        """Require ML-KEM state before publishing role-correct hybrid material."""
        pending        = pending_exchange()
        backend        = Backend(pending)
        response_store = hybrid_store(user_sends_public_key=False)
        response       = pending_exchange(store=response_store)
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as queue:
            with self.assertRaisesRegex(RuntimeError, 'key exchange has not been started'):
                backend._queue_mlkem1024x448_public_key()
            queue.assert_not_called()

            backend._pending_mlkem1024x448 = response
            backend._queue_mlkem1024x448_public_key(silent_wait=True)
            queue.assert_not_called()

            with self.assertRaisesRegex(RuntimeError, 'Wait for contact request'):
                backend._queue_mlkem1024x448_public_key()

            response.is_new_key_exchange = False
            backend._queue_mlkem1024x448_public_key()
            self.assertIsInstance(queue.call_args.args[1], DatagramHybridPublicKey)

            ready = pending_exchange(store=hybrid_store())
            backend._pending_mlkem1024x448 = ready
            backend._queue_mlkem1024x448_public_key()
            self.assertIsInstance(queue.call_args.args[1], DatagramHybridPublicKey)

    def test_resend_delegates_to_role_sensitive_queue(self) -> None:
        """Reuse staged material without generating new private keys."""
        backend = Backend(pending_exchange(store=hybrid_store()))
        with patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key') as queue:
            backend.resend_mlkem1024x448_public_key()
        queue.assert_called_once_with()


class TestPublicKeyAcceptance(unittest.TestCase):
    """Test decoding, KEM roles, derivation, and safe invalid-key feedback."""

    def test_empty_submission_resends_without_deriving(self) -> None:
        """Treat an empty string as an explicit request to resend local material."""
        backend = Backend(pending_exchange(store=hybrid_store()))
        with patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key') as queue, \
                self.assertRaisesRegex(RuntimeError, 'Public key resent'):
            backend.submit_contact_mlkem1024x448_public_key('')
        queue.assert_called_once_with()

    def test_invalid_key_text_is_rejected_before_decode_or_resend(self) -> None:
        """Apply the exact length and alphabet for both backend entry points."""
        backend = Backend(pending_exchange(store=hybrid_store()))
        with patch('src.common.utils.encoding.b32decode') as decode_base32, \
                patch('src.common.utils.encoding.b58decode') as decode_base58, \
                patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key') as resend:
            for encoding in PublicKeyEncoding:
                key = 'a' * bound_public_key_encoded_length(encoding)
                for text in (' ', key + '\n', key[:-1], key[:-1] + ' ', key[:-1] + 'ſ'):
                    with self.subTest(encoding=encoding, text_length=len(text)), \
                            self.assertRaisesRegex(RuntimeError, 'Checksum error'):
                        backend.submit_contact_mlkem1024x448_public_key(text, encoding)
                    with self.subTest(encoding=encoding, text_length=len(text)), \
                            self.assertRaisesRegex(RuntimeError, 'Checksum error'):
                        backend.validate_contact_mlkem1024x448_public_key(text, encoding)
        decode_base32.assert_not_called()
        decode_base58.assert_not_called()
        resend.assert_not_called()

    def test_invalid_submission_keeps_the_candidate_local(self) -> None:
        """Translate checksum failure without sending the submitted text to Relay."""
        backend = Backend(pending_exchange(store=hybrid_store()))
        lkpk = LocalKeyProtectionKey(b'K' * KeyLength.SYMMETRIC_KEY).to_base10()
        with self.assertRaisesRegex(RuntimeError, 'Checksum error'):
            backend.submit_contact_mlkem1024x448_public_key(lkpk, PublicKeyEncoding.BASE58)
        backend.queues.relay_packet.put.assert_not_called()

    def test_submission_rejects_exchange_without_hybrid_store_after_decode(self) -> None:
        """Refuse derivation when classical pending state lacks ML-KEM private material."""
        backend = Backend(pending_exchange())
        parts   = SimpleNamespace(x448_public_key = X448PubKey(X448PrivateKey.generate().public_key()),
                                  ml_kem_type     = MLKEMKeyMaterialType.PUBLIC_KEY)

        with patch.object(HybridKeyExchangeBackend, '_decode_contact_public_key', return_value=b'key'), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.HybridPublicKey.from_bytes', return_value=parts), \
                patch.object(HybridKeyExchangeBackend, '_validate_contact_ml_kem_role'), \
                self.assertRaisesRegex(RuntimeError, 'has not been started'):
            backend.submit_contact_mlkem1024x448_public_key('key')

    def test_submission_derives_and_retains_all_directional_results(self) -> None:
        """Bind derived keys and fingerprints to the pending contact exchange."""
        pending       = pending_exchange(store=hybrid_store(user_sends_public_key=False))
        pending.confirmation_code = CONFIRMATION_CODE

        backend       = Backend(pending)
        pending_store = cast(PendingHybridKeyStore, pending.hybrid_key_store)
        material      = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + pending_store.ml_kem_private_key_user.public_key.public_bytes
        parts         = HybridPublicKey(x448_public_key = pending_store.x448_public_key_user,
                                        ml_kem_type     = MLKEMKeyMaterialType.PUBLIC_KEY,
                                        ml_kem_value    = material[1:])
        subkeys       = SimpleNamespace(tx_header_key  = HeaderKeyUser(     b'A' * 32),
                                        tx_message_key = MessageKeyUser(    b'B' * 32),
                                        rx_header_key  = HeaderKeyContact(  b'C' * 32),
                                        rx_message_key = MessageKeyContact( b'D' * 32),
                                        tx_fingerprint = FingerprintUser(   b'E' * 32),
                                        rx_fingerprint = FingerprintContact(b'F' * 32))
        with patch.object(HybridKeyExchangeBackend, '_decode_contact_public_key', return_value=b'public'), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.HybridPublicKey.from_bytes', return_value=parts), \
                patch.object(HybridKeyExchangeBackend, '_process_contact_ml_kem_key_material', return_value=MLKEMSharedKey(b'M' * 32)), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.X448.shared_key', return_value=b'X' * 32), \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.derive_hybrid_subkeys', return_value=subkeys), \
                patch.object(HybridKeyExchangeBackend, '_store_pending_hybrid_state') as store:
            display = backend.submit_contact_mlkem1024x448_public_key('public')
        self.assertEqual((pending.tx_hk, pending.tx_mk, pending.rx_hk, pending.rx_mk),
                         (subkeys.tx_header_key, subkeys.tx_message_key,
                          subkeys.rx_header_key, subkeys.rx_message_key))
        self.assertNotEqual(display.user, display.contact)
        self.assertTrue(display.user.replace(' ', '').replace('\n', '').isdigit())
        self.assertTrue(display.contact.replace(' ', '').replace('\n', '').isdigit())
        store.assert_called_once()
        self.assertIsNone(pending.confirmation_code)

    def test_validation_handles_empty_classical_and_hybrid_material(self) -> None:
        """Accept empty input and hybrid keys, but reject a bare X448 key."""
        store   = hybrid_store(user_sends_public_key=False)
        pending = pending_exchange(store=store)
        backend = Backend(pending)
        backend.validate_contact_mlkem1024x448_public_key('')
        x448 = store.x448_public_key_user.x448_public_key.public_bytes_raw()
        public_key = HybridPublicKey(x448_public_key = store.x448_public_key_user,
                                     ml_kem_type     = MLKEMKeyMaterialType.PUBLIC_KEY,
                                     ml_kem_value    = store.ml_kem_private_key_user.public_key.public_bytes)
        with patch.object(HybridKeyExchangeBackend, '_decode_contact_public_key',
                          side_effect=[x448, public_key.serialize()]), \
                patch.object(HybridKeyExchangeBackend, '_validate_contact_ml_kem_role') as validate:
            with self.assertRaisesRegex(RuntimeError, 'Invalid public key length'):
                backend.validate_contact_mlkem1024x448_public_key('classical')
            backend.validate_contact_mlkem1024x448_public_key('hybrid')
        validate.assert_called_once_with(pending, MLKEMKeyMaterialType.PUBLIC_KEY)

    def test_validation_keeps_the_rejected_candidate_local(self) -> None:
        """Reject legacy-length input without queuing a Relay comparison."""
        backend = Backend(pending_exchange(store=hybrid_store()))
        candidate = 'A' * CryptoVarLength.ENCODED_B58_PUB_KEY
        with self.assertRaisesRegex(RuntimeError, 'Checksum error'):
            backend.validate_contact_mlkem1024x448_public_key(candidate, PublicKeyEncoding.BASE58)
        backend.queues.relay_packet.put.assert_not_called()


class TestContactDeliveryAndCompletion(unittest.TestCase):
    """Test trust selection, Receiver delivery, and confirmed key installation."""

    def setUp(self) -> None:
        """Create a pending exchange with complete typed directional material."""
        self.pending       = pending_exchange(store=hybrid_store())
        self.pending.tx_hk = HeaderKeyUser(     b'A' * 32)
        self.pending.tx_mk = MessageKeyUser(    b'B' * 32)
        self.pending.rx_hk = HeaderKeyContact(  b'C' * 32)
        self.pending.rx_mk = MessageKeyContact( b'D' * 32)
        self.pending.tx_fp = FingerprintUser(   b'E' * 32)
        self.pending.rx_fp = FingerprintContact(b'F' * 32)

        self.pending.confirmation_code = CONFIRMATION_CODE

        self.backend = Backend(self.pending)

    def test_trust_selection_requires_accepted_keys_and_valid_level(self) -> None:
        """Reject premature or PSK-only trust before queueing contact data."""
        incomplete = Backend(pending_exchange(store=hybrid_store()))
        with self.assertRaisesRegex(RuntimeError, 'has not been accepted'):
            incomplete.queue_mlkem1024x448_contact_data(TrustLevel.TOFU)
        with self.assertRaisesRegex(RuntimeError, 'not valid'):
            self.backend.queue_mlkem1024x448_contact_data(cast(TrustLevel, cast(object, 99)))

    def test_trust_selection_and_resend_queue_exact_receiver_contact_data(self) -> None:
        """Retain authentication status and return the contact-bound confirmation code."""
        with patch.object(HybridKeyExchangeBackend, '_queue_pending_mlkem1024x448_contact_data',
                          return_value=CONFIRMATION_CODE) as queue:
            code = self.backend.queue_mlkem1024x448_contact_data(TrustLevel.TOFU)
            self.backend.resend_mlkem1024x448_contact_data()
        self.assertEqual(code, CONFIRMATION_CODE.hr_code)
        self.assertIs(self.pending.kex_status, KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        self.assertEqual(queue.call_count, 2)

    def test_wrong_confirmation_preserves_keys_and_pending_state(self) -> None:
        """Reject another contact's code before persistence or key installation."""
        self.assertFalse(self.backend.complete_mlkem1024x448_contact_add('00'))
        self.backend.contact_list.store_contacts.assert_not_called()
        self.backend.queues.key_store_mgmt.put.assert_not_called()
        self.assertIs(self.backend._pending_mlkem1024x448, self.pending)

    def test_confirmation_requires_receiver_delivery(self) -> None:
        """Reject confirmation before contact data has been sent to Receiver."""
        self.pending.confirmation_code = None
        with self.assertRaisesRegex(RuntimeError, 'has not been sent to Receiver'):
            self.backend.complete_mlkem1024x448_contact_add(CONFIRMATION_CODE.hr_code)
        self.backend.contact_list.store_contacts.assert_not_called()
        self.backend.queues.key_store_mgmt.put.assert_not_called()
        self.assertIs(self.backend._pending_mlkem1024x448, self.pending)

    def test_key_entry_view_requires_matching_contact_and_profile(self) -> None:
        """Accept the owning view and reject a stale contact or profile view."""
        contact_address = self.pending.pub_key_contact.onion_address
        user_address    = self.pending.contact.profile_pub_key.onion_address

        self.backend.validate_mlkem1024x448_exchange(contact_address, user_address)
        for contact, user in (('stale', user_address), (contact_address, 'stale')):
            with self.subTest(contact=contact, user=user), self.assertRaisesRegex(
                    RuntimeError, 'no longer belongs to the active key exchange'):
                self.backend.validate_mlkem1024x448_exchange(contact, user)
        self.assertIs(self.backend._pending_mlkem1024x448, self.pending)

    def test_key_entry_requires_active_owning_profile(self) -> None:
        """Reject continuation after switching away from the exchange's profile."""
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')
        with self.assertRaisesRegex(RuntimeError, 'Select the profile that owns this key exchange'):
            self.backend.validate_mlkem1024x448_exchange(
                self.pending.pub_key_contact.onion_address,
                self.pending.contact.profile_pub_key.onion_address)
        self.assertIs(self.backend._pending_mlkem1024x448, self.pending)

    def test_confirmation_requires_derived_material_and_profile_owner(self) -> None:
        """Reject incomplete results and unowned contacts before committing state."""
        code               = CONFIRMATION_CODE.hr_code
        self.pending.tx_hk = None

        with self.assertRaisesRegex(RuntimeError, 'has not been accepted'):
            self.backend.complete_mlkem1024x448_contact_add(code)
        self.pending.tx_hk = HeaderKeyUser(b'A' * 32)

        setattr(self.pending.contact, '_Contact__profile_pub_key', None)
        with self.assertRaisesRegex(RuntimeError, 'no profile ownership'):
            self.backend.complete_mlkem1024x448_contact_add(code)

    def test_confirmed_contact_commits_sender_key_and_clears_relay_state(self) -> None:
        """Persist fingerprints and install only the outgoing directional key pair."""
        code = CONFIRMATION_CODE.hr_code
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as relay:
            self.assertTrue(self.backend.complete_mlkem1024x448_contact_add(code))

        self.assertIsNone(self.pending.contact.cached_x448_private_key)

        self.assertIs(self.pending.contact.tx_fingerprint, self.pending.tx_fp)
        self.assertIs(self.pending.contact.rx_fingerprint, self.pending.rx_fp)

        self.backend.contact_list.store_contacts.assert_called_once_with()
        key_record = self.backend.queues.key_store_mgmt.put.call_args.args[0]

        self.assertEqual(key_record[:4], (KeyDBMgmt.INSERT_ROW, self.pending.pub_key_contact,
                                         self.pending.tx_hk, self.pending.tx_mk))
        self.assertEqual(key_record[-1], self.pending.contact.profile_pub_key)

        self.backend.pending_keys.remove.assert_called_once_with(
            self.pending.pub_key_contact.onion_address, self.pending.contact.profile_pub_key)

        self.assertIsInstance(relay.call_args.args[1], DatagramRelayDeletePublicKey)
        self.assertIsNone(self.backend._pending_mlkem1024x448)

    def test_pending_receiver_commands_include_profile_contact_and_key_material(self) -> None:
        """Queue exact command headers for pending identity and accepted keyset."""
        snapshot = SerializedCommand(RxCommand.PROFILE_SNAPSHOT, b'profile directory')
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_command') as queue, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.profile_snapshot_command',
                      return_value=snapshot):
            self.backend._queue_pending_contact_to_receiver(self.pending.pub_key_contact, self.pending.nick)
            self.backend._queue_pending_mlkem1024x448_contact_data()
        self.assertEqual([item.args[2].raw_bytes[:2] for item in queue.call_args_list],
                         [bytes(RxCommand.PROFILE_SNAPSHOT), bytes(RxCommand.ADD_PENDING_CONTACT),
                          bytes(RxCommand.KEY_EX_ECDHE)])
        self.assertIs(queue.call_args_list[0].args[2], snapshot)
        self.assertIn(self.pending.contact.profile_pub_key.public_bytes_raw, queue.call_args_list[2].args[2].command_bytes)

    def test_automatic_key_delivery_reuses_confirmation_code_and_queues_identical_command_content(self) -> None:
        """Requeue keys for fresh encryption without invalidating the code being typed."""
        self.pending.confirmation_code = None
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_command') as queue, \
                patch.object(ConfirmationCode, 'generate', return_value=CONFIRMATION_CODE) as generate:
            code = self.backend.queue_mlkem1024x448_contact_data(TrustLevel.TOFU)
            self.backend.resend_mlkem1024x448_contact_data()
            self.backend.resend_mlkem1024x448_contact_data()
        generate.assert_called_once_with()
        self.assertEqual(code, CONFIRMATION_CODE.hr_code)
        self.assertIs(self.pending.confirmation_code, CONFIRMATION_CODE)
        commands = [item.args[2].raw_bytes for item in queue.call_args_list]
        self.assertEqual(len(commands), 3)
        self.assertEqual(commands, [commands[0]] * 3)
        self.assertTrue(commands[0].startswith(bytes(RxCommand.KEY_EX_ECDHE)))
        self.assertTrue(commands[0].endswith(CONFIRMATION_CODE.raw_bytes))

    def test_key_delivery_failure_does_not_publish_a_new_confirmation_code(self) -> None:
        """Expose confirmation state only after queueing succeeds, and retain it on retry failure."""
        for existing in (None, CONFIRMATION_CODE):
            with self.subTest(existing_code=existing), \
                    patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_command',
                          side_effect=OSError('Queue unavailable')):
                self.pending.confirmation_code = existing
                with self.assertRaisesRegex(OSError, 'Queue unavailable'):
                    self.backend.resend_mlkem1024x448_contact_data()
                self.assertIs(self.pending.confirmation_code, existing)

    def test_pending_contact_retries_retain_the_code_until_receiver_confirms_creation(self) -> None:
        """Repeat profile/contact data and open key entry only after the correct Receiver code."""
        self.pending.pending_contact_confirmed = False
        self.assertTrue(self.backend.pending_contact_confirmation_required())
        with self.assertRaisesRegex(RuntimeError, 'has not been sent'):
            self.backend.confirm_pending_contact(CONFIRMATION_CODE.hr_code)

        snapshot = SerializedCommand(RxCommand.PROFILE_SNAPSHOT, b'profile directory')
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_command') as queue, \
                patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.profile_snapshot_command',
                      return_value=snapshot), \
                patch.object(ConfirmationCode, 'generate', return_value=CONFIRMATION_CODE) as generate:
            self.backend.resend_pending_contact()
            self.backend.resend_pending_contact()
            generate.assert_called_once_with()
            self.assertEqual(queue.call_args_list[1].args[2].raw_bytes, queue.call_args_list[3].args[2].raw_bytes)
            self.assertIs(queue.call_args_list[0].args[2], snapshot)
            self.assertIs(queue.call_args_list[2].args[2], snapshot)
            self.assertFalse(self.backend.confirm_pending_contact('00'))
            self.assertTrue(self.backend.pending_contact_confirmation_required())
            self.assertTrue(self.backend.confirm_pending_contact(CONFIRMATION_CODE.hr_code))
            self.assertEqual(queue.call_args_list[-1].args[2].raw_bytes[:2], bytes(RxCommand.KEY_EX_CONFIRM))
        self.assertFalse(self.backend.pending_contact_confirmation_required())
        with self.assertRaisesRegex(RuntimeError, 'already been confirmed'):
            self.backend.resend_pending_contact()

    def test_public_key_entry_and_key_delivery_require_pending_contact_confirmation(self) -> None:
        """Reject both operations until Receiver has acknowledged contact creation."""
        self.pending.pending_contact_confirmed = False
        with self.assertRaisesRegex(RuntimeError, 'Confirm pending contact delivery'):
            self.backend.submit_contact_mlkem1024x448_public_key('public key')
        with self.assertRaisesRegex(RuntimeError, 'Confirm pending contact delivery'):
            self.backend.queue_mlkem1024x448_contact_data(TrustLevel.TOFU)

    def test_pending_receiver_data_rejects_incomplete_or_unowned_state(self) -> None:
        """Avoid emitting a Receiver keyset until every required field is available."""
        self.pending.rx_mk = None
        with self.assertRaisesRegex(RuntimeError, 'has not been accepted'):
            self.backend._queue_pending_mlkem1024x448_contact_data()
        self.pending.rx_mk = MessageKeyContact(b'D' * 32)
        setattr(self.pending.contact, '_Contact__profile_pub_key', None)
        with self.assertRaisesRegex(RuntimeError, 'no profile ownership'):
            self.backend._queue_pending_mlkem1024x448_contact_data()

    def test_fingerprint_export_requires_authenticated_public_key_exchange(self) -> None:
        """Export only fingerprints, without nick or account metadata."""
        self.pending.contact.kex_status = KexStatus.PUB_KEY_PENDING
        with self.assertRaisesRegex(RuntimeError, 'No fingerprints'):
            self.backend.export_contact_fingerprints_to_relay('Alice')
        self.pending.contact.kex_status = KexStatus.PUB_KEY_UNVERIFIED_TOFU
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.queue_relay_datagram') as queue:
            self.backend.export_contact_fingerprints_to_relay('Alice')
        datagram = queue.call_args.args[1]
        self.assertIsInstance(datagram, DatagramRelayExportFingerprints)
        self.assertEqual(datagram.user_fingerprint, self.pending.contact.tx_fingerprint.to_bytes())


class TestKEMRoleAndRecoveryHelpers(unittest.TestCase):
    """Test protocol roles, persisted state reconstruction, and formatting."""

    def test_role_validation_accepts_expected_material_and_explains_opposite_role(self) -> None:
        """Distinguish request public keys from response ciphertexts."""
        for sends_public, accepted, rejected, message in (
                (True, MLKEMKeyMaterialType.CIPHERTEXT, MLKEMKeyMaterialType.PUBLIC_KEY, 'Wait for contact response'),
                (False, MLKEMKeyMaterialType.PUBLIC_KEY, MLKEMKeyMaterialType.CIPHERTEXT, 'contact request public key')):
            pending = pending_exchange(store=hybrid_store(user_sends_public_key=sends_public))
            with self.subTest(sends_public=sends_public):
                HybridKeyExchangeBackend._validate_contact_ml_kem_role(pending, accepted)
                with self.assertRaisesRegex(RuntimeError, message):
                    HybridKeyExchangeBackend._validate_contact_ml_kem_role(pending, rejected)

        no_store = pending_exchange()
        with self.assertRaisesRegex(RuntimeError, 'has not been started'):
            HybridKeyExchangeBackend._validate_contact_ml_kem_role(no_store, MLKEMKeyMaterialType.PUBLIC_KEY)

    def test_kem_processing_encapsulates_reuses_and_decapsulates_shared_secrets(self) -> None:
        """Exercise both roles and preserve retry-safe response secrets."""
        backend         = Backend()
        responder_store = hybrid_store(user_sends_public_key=False)
        responder       = pending_exchange(store=responder_store)
        remote          = MLKEMPrivateKey.generate().public_key
        material        = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + remote.public_bytes

        with patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key') as queue:
            secret = backend._process_contact_ml_kem_key_material(responder, MLKEMKeyMaterialType.PUBLIC_KEY, material[1:])
        self.assertIs(responder_store.ml_kem_shared_secret, secret)
        queue.assert_called_once_with()

        with patch.object(HybridKeyExchangeBackend, '_queue_mlkem1024x448_public_key') as queue:
            self.assertIs(backend._process_contact_ml_kem_key_material(responder, MLKEMKeyMaterialType.PUBLIC_KEY, material[1:]), secret)
        queue.assert_called_once_with()

        initiator_store = hybrid_store()
        initiator       = pending_exchange(store=initiator_store)
        ciphertext      = initiator_store.ml_kem_private_key_user.public_key.encapsulate()[1]
        tagged          = bytes(MLKEMKeyMaterialType.CIPHERTEXT) + ciphertext.raw_bytes
        derived         = backend._process_contact_ml_kem_key_material(initiator, MLKEMKeyMaterialType.CIPHERTEXT, tagged[1:])
        self.assertIs(initiator_store.ml_kem_shared_secret, derived)

    def test_missing_retry_secret_and_store_are_rejected(self) -> None:
        """Reject incomplete persisted responder state before deriving keys."""
        backend = Backend()
        with self.assertRaisesRegex(RuntimeError, 'has not been started'):
            backend._process_contact_ml_kem_key_material(
                pending_exchange(), MLKEMKeyMaterialType.PUBLIC_KEY, b'')

        original            = hybrid_store(user_sends_public_key=False)
        ciphertext_material = bytes(MLKEMKeyMaterialType.CIPHERTEXT) + b'C' * CryptoVarLength.ML_KEM_CIPHERTEXT

        missing_secret_store = PendingHybridKeyStore(original.x448_private_key_user,
                                                     original.x448_public_key_user,
                                                     original.ml_kem_private_key_user,
                                                     original.ml_kem_private_key_user.public_key,
                                                     False,
                                                     ciphertext_material)

        responder = pending_exchange(store=missing_secret_store)
        material  = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + missing_secret_store.ml_kem_private_key_user.public_key.public_bytes
        with self.assertRaisesRegex(RuntimeError, 'missing its ML-KEM shared secret'):
            backend._process_contact_ml_kem_key_material(responder, MLKEMKeyMaterialType.PUBLIC_KEY, material[1:])

    def test_cached_helpers_distinguish_local_exchange_records(self) -> None:
        """Expose only resumable manual input and its original encoding."""
        other = Mock(record_state=PendingKeyState.PUBLIC_KEY_INPUT)
        local = Mock(record_state=PendingKeyState.LOCAL_EXCHANGE, public_key_input='partial', encoding=PublicKeyEncoding.BASE58)

        self.assertEqual(HybridKeyExchangeBackend._cached_contact_public_key_from_pending(None), '')
        self.assertEqual(HybridKeyExchangeBackend._cached_contact_public_key_from_pending(other), '')
        self.assertEqual(HybridKeyExchangeBackend._cached_contact_public_key_from_pending(local), 'partial')

        self.assertIs(HybridKeyExchangeBackend._cached_contact_public_key_encoding_from_pending(None),  PublicKeyEncoding.BASE32)
        self.assertIs(HybridKeyExchangeBackend._cached_contact_public_key_encoding_from_pending(other), PublicKeyEncoding.BASE32)
        self.assertIs(HybridKeyExchangeBackend._cached_contact_public_key_encoding_from_pending(local), PublicKeyEncoding.BASE58)

        self.assertFalse(HybridKeyExchangeBackend._cached_contact_public_key_is_partial_from_pending(None))
        self.assertFalse(HybridKeyExchangeBackend._cached_contact_public_key_is_partial_from_pending(other))
        self.assertTrue(HybridKeyExchangeBackend._cached_contact_public_key_is_partial_from_pending(local))

    def test_cached_store_reconstructs_private_material_and_rejects_mismatch(self) -> None:
        """Restore exact persisted KEM state only when public and private keys agree."""
        store   = hybrid_store()
        secret  = MLKEMSharedKey(b'S' * 32)
        pending = PendingKey.from_local_hybrid_state(
            address= create_contact().onion_address,
            public_key_text                = 'partial',
            encoding                       = PublicKeyEncoding.BASE32,
            x448_private_key               = store.x448_private_key_user.x448_private_key.private_bytes_raw(),
            ml_kem_private_key             = store.ml_kem_private_key_user.private_bytes,
            local_ml_kem_key_material      = store.ml_kem_key_material_user,
            use_user_pubkey_and_contact_ct = True,
            profile_pub_key                = create_contact().profile_pub_key,
            ml_kem_shared_secret           = secret.raw_bytes)

        restored = HybridKeyExchangeBackend._cached_pending_hybrid_key_store(pending)
        restored_store = cast(PendingHybridKeyStore, restored)
        restored_secret = cast(MLKEMSharedKey, restored_store.ml_kem_shared_secret)
        self.assertEqual(restored_secret.raw_bytes, secret.raw_bytes)
        self.assertIsNone(HybridKeyExchangeBackend._cached_pending_hybrid_key_store(None))
        self.assertIsNone(HybridKeyExchangeBackend._cached_pending_hybrid_key_store(
            Mock(record_state=PendingKeyState.PUBLIC_KEY_INPUT)))

        bad = Mock(record_state                   = PendingKeyState.LOCAL_EXCHANGE,
                   x448_private_key               = store.x448_private_key_user.x448_private_key.private_bytes_raw(),
                   ml_kem_private_key             = store.ml_kem_private_key_user.private_bytes,
                   ml_kem_shared_secret           = b'',
                   local_ml_kem_key_material      = (bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + b'Z' * CryptoVarLength.ML_KEM_PUBLIC_KEY),
                   use_user_pubkey_and_contact_ct = True)
        with self.assertRaisesRegex(RuntimeError, 'does not match'):
            HybridKeyExchangeBackend._cached_pending_hybrid_key_store(bad)

        response_store = hybrid_store()
        shared_secret, ciphertext = response_store.ml_kem_private_key_user.public_key.encapsulate()
        response_store.set_response_ciphertext(shared_secret, ciphertext)
        response = PendingKey.from_local_hybrid_state(
            address= create_contact().onion_address,
            public_key_text                = '',
            encoding                       = PublicKeyEncoding.BASE32,
            x448_private_key               = response_store.x448_private_key_user.x448_private_key.private_bytes_raw(),
            ml_kem_private_key             = response_store.ml_kem_private_key_user.private_bytes,
            local_ml_kem_key_material      = response_store.ml_kem_key_material_user,
            use_user_pubkey_and_contact_ct = False,
            profile_pub_key                = create_contact().profile_pub_key,
            ml_kem_shared_secret           = shared_secret.raw_bytes)
        reconstructed = HybridKeyExchangeBackend._cached_pending_hybrid_key_store(response)
        reconstructed_store = cast(PendingHybridKeyStore, reconstructed)
        self.assertEqual(reconstructed_store.ml_kem_key_material_user, response_store.ml_kem_key_material_user)

    def test_decode_requires_profile_owner_and_binds_both_addresses(self) -> None:
        """Prevent a key copied from another profile or contact from decoding."""
        pending = pending_exchange(store=hybrid_store())
        backend = Backend(pending)
        key     = 'a' * bound_public_key_encoded_length(PublicKeyEncoding.BASE32)
        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.decode_bound_public_key',
                   return_value=b'decoded') as decode:
            self.assertEqual(backend._decode_contact_public_key(key, PublicKeyEncoding.BASE32), b'decoded')
        decode.assert_called_once_with(key, PublicKeyEncoding.BASE32,
                                       pending.pub_key_contact.onion_address,
                                       pending.contact.profile_pub_key.onion_address)
        setattr(pending.contact, '_Contact__profile_pub_key', None)
        with self.assertRaisesRegex(ValueError, 'no profile ownership'):
            backend._decode_contact_public_key(key, PublicKeyEncoding.BASE32)

    def test_formatting_returns_compact_or_grouped_bound_public_key(self) -> None:
        """Bind both endpoint accounts and group only production visual output."""
        store   = hybrid_store()
        backend = Backend()

        with patch('src.backend.transmitter.key_exchanges.hybrid_key_exchange.encode_bound_public_key',
                   return_value='1234567890') as encode:
            self.assertEqual(backend._format_public_key_exchange_key(
                store.x448_public_key_user, None, 'owner', 'recipient'), '1234567890')

            backend.settings.local_testing_mode = False
            self.assertEqual(backend._format_public_key_exchange_key(store.x448_public_key_user, store, 'owner', 'recipient'),
                             '1234567 890')

            backend.settings.qubes = True
            self.assertEqual(backend._format_public_key_exchange_key(store.x448_public_key_user, store, 'owner', 'recipient'),
                             '1234567890')

        self.assertEqual(encode.call_count, 3)

    def test_pending_state_and_persistence_encode_exact_private_material(self) -> None:
        """Reject absent state and persist retry material with an empty or present secret."""
        backend = Backend()
        with self.assertRaisesRegex(RuntimeError, 'has not been started'):
            backend._require_pending_mlkem1024x448()

        store = hybrid_store()
        backend._store_pending_hybrid_state(create_contact(), 'key', PublicKeyEncoding.BASE32, store, True)
        self.assertEqual(backend.pending_keys.add_local_hybrid_key_state.call_args.args[7], b'')

        store.set_decapsulated_shared_secret(MLKEMSharedKey(b'S' * 32))
        backend._store_pending_hybrid_state(create_contact(), 'key', PublicKeyEncoding.BASE32, store, False)
        self.assertEqual(backend.pending_keys.add_local_hybrid_key_state.call_args.args[7], b'S' * 32)


if __name__ == '__main__':
    unittest.main()
