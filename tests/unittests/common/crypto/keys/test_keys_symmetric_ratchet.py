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

from typing import Any
from unittest import mock
from unittest.mock import MagicMock

import nacl.exceptions

from src.common.crypto.algorithms.aead import auth_and_decrypt
from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyContact, RatchetKeyLocal, RatchetKeyUser
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.crypto.pt_ct import (
    CommandAssemblyPacketCT,
    CommandAssemblyPacketPT,
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketContactPT,
    MessageAssemblyPacketUserCT,
    MessageAssemblyPacketUserPT,
    MessageHeaderUserPT,
    PassthroughFileCT,
    PassthroughFilePT,
)
from src.common.exceptions import SoftError
from src.common.statics import DatagramHeader, EncodingLiteral, HashRatchet, KeyLength
from tests.utils import TFCTestCase


# ┌───────────────────────────────────────────────────────────────────────────────┐
# │                                    Helpers                                    │
# └───────────────────────────────────────────────────────────────────────────────┘

VALID_KEY   = KeyLength.SYMMETRIC_KEY * b'a'
DERIVED_KEY = KeyLength.SYMMETRIC_KEY * b'b'

PLAINTEXT  = b'TFC ratchet-key plaintext'
CIPHERTEXT = b'TFC ratchet-key ciphertext'

INITIAL_STATE = 7
MAX_STATE_ERROR = ("Expected the value for 'ratchet state' to be at most "
                   f'{int(EncodingLiteral.MAX_INT)} but was {int(EncodingLiteral.MAX_INT) + 1}.')

RATCHET_KEY_CASES = (
    (RatchetKeyUser,    MessageAssemblyPacketUserPT,    MessageAssemblyPacketUserCT),
    (RatchetKeyContact, MessageAssemblyPacketContactPT, MessageAssemblyPacketContactCT),
    (RatchetKeyLocal, CommandAssemblyPacketPT, CommandAssemblyPacketCT),
)


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


def reference_derive(key_bytes: bytes, state_value: int) -> bytes:
    """Derive a ratchet key independently with Python's BLAKE2b primitive."""
    state_bytes = RatchetState(state_value).serialize()
    return hashlib.blake2b(key_bytes + state_bytes, digest_size=KeyLength.SYMMETRIC_KEY).digest()


class TestRatchetKeyConstruction(TFCTestCase):
    """Test concrete ratchet roles, initialization, and typed encryption."""

    def test_concrete_roles_preserve_initial_key_and_state(self) -> None:
        """Initialize every ratchet role with the supplied key and state."""
        for key_type, plaintext_type, ciphertext_type in RATCHET_KEY_CASES:
            with self.subTest(key_type=key_type.__name__):
                state = RatchetState(INITIAL_STATE)
                key   = key_type(VALID_KEY, state)

                self.assertEqual(key.raw_bytes, VALID_KEY)
                self.assertIs(key.ratchet_state, state)
                self.assertIs(key.PLAINTEXT_TYPE,  plaintext_type)
                self.assertIs(key.CIPHERTEXT_TYPE, ciphertext_type)

    @mock.patch('src.common.crypto.keys.keys_symmetric.encrypt_and_sign', return_value=CIPHERTEXT)
    def test_concrete_roles_encrypt_into_their_assigned_ciphertext_types(self, mock_encrypt: MagicMock) -> None:
        """Preserve every plaintext/ciphertext mapping during inherited AEAD encryption."""
        for key_type, plaintext_type, ciphertext_type in RATCHET_KEY_CASES:
            with self.subTest(key_type=key_type.__name__):
                key        = key_type(VALID_KEY, RatchetState(INITIAL_STATE))
                ciphertext = key.encrypt_and_sign(plaintext_type(PLAINTEXT))

                self.assertIs(type(ciphertext), ciphertext_type)
                self.assertEqual(ciphertext.ct_bytes, CIPHERTEXT)
                mock_encrypt.assert_called_once_with(plaintext=PLAINTEXT, key=VALID_KEY)
                mock_encrypt.reset_mock()


class TestRatchetKeyAdvancement(TFCTestCase):
    """Test deterministic key derivation and immutable state advancement."""

    @mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.blake2b', return_value=DERIVED_KEY)
    def test_key_derivation_hashes_key_and_serialized_state_to_symmetric_length(self, mock_blake2b: MagicMock) -> None:
        """Bind each derivation to both the current secret and ratchet state."""
        state       = RatchetState(INITIAL_STATE)
        derived_key = RatchetKeyUser._derive_next_key(VALID_KEY, state)

        self.assertEqual(derived_key, DERIVED_KEY)
        mock_blake2b.assert_called_once_with(VALID_KEY + state.serialize(), digest_size=KeyLength.SYMMETRIC_KEY)

    def test_next_key_advances_every_concrete_role_without_mutating_the_source(self) -> None:
        """Return the same concrete role at the next key and state."""
        for key_type, _plaintext_type, _ciphertext_type in RATCHET_KEY_CASES:
            with self.subTest(key_type=key_type.__name__):
                state    = RatchetState(INITIAL_STATE)
                key      = key_type(VALID_KEY, state)
                next_key = key.next_key()

                self.assertIs(key.ratchet_state, state)
                self.assertIs(type(next_key), key_type)
                self.assertEqual(key     .raw_bytes, VALID_KEY)
                self.assertEqual(next_key.raw_bytes, reference_derive(VALID_KEY, INITIAL_STATE))
                self.assertEqual(key     .ratchet_state.value, INITIAL_STATE)
                self.assertEqual(next_key.ratchet_state.value, INITIAL_STATE + 1)

    def test_next_key_rejects_state_overflow_before_derivation(self) -> None:
        """Fail safely instead of advancing beyond the serializable ratchet-state range."""
        key = RatchetKeyUser(VALID_KEY, RatchetState(EncodingLiteral.MAX_INT))

        with mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.blake2b') as mock_blake2b:
            self.assert_se(MAX_STATE_ERROR, key.next_key)

        mock_blake2b.assert_not_called()

    def test_ratchet_plaintext_serializes_the_current_state_as_a_typed_header(self) -> None:
        """Expose the current counter in the exact header type expected by message framing."""
        state = RatchetState(INITIAL_STATE)
        key   = RatchetKeyUser(VALID_KEY, state)

        plaintext = key.ratchet_plaintext

        self.assertIs(type(plaintext), MessageHeaderUserPT)
        self.assertEqual(plaintext.pt_bytes, state.serialize())


class TestRatchetKeyCatchUp(TFCTestCase):
    """Test offset validation, catch-up derivation, and authenticated decryption."""

    def test_passthrough_file_authenticates_its_header_and_advances_the_ratchet(self) -> None:
        """Authenticate a file with its datagram header at the sender's ratchet position."""
        initial_key = RatchetKeyLocal(VALID_KEY, RatchetState(INITIAL_STATE))
        sender_key  = initial_key.next_key()
        ciphertext  = sender_key.encrypt_passthrough_file(PassthroughFilePT(PLAINTEXT))

        authenticated = auth_and_decrypt(ciphertext.ct_bytes, sender_key.raw_bytes, ad=DatagramHeader.PASSTHROUGH_FILE)
        self.assertIs(type(ciphertext), PassthroughFileCT)
        self.assertEqual(authenticated, PLAINTEXT)

        plaintext, next_key = initial_key.decrypt_passthrough_file(ciphertext, offset=1)

        self.assertIs(type(plaintext), PassthroughFilePT)
        self.assertEqual(plaintext.pt_bytes, PLAINTEXT)
        self.assertEqual(next_key.raw_bytes, sender_key.next_key().raw_bytes)
        self.assertEqual(next_key.ratchet_state.value, INITIAL_STATE + 2)

    @mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.auth_and_decrypt', return_value=PLAINTEXT)
    def test_catch_up_decrypts_with_the_requested_key_and_returns_the_next_key(self, mock_decrypt: MagicMock) -> None:
        """Support both synchronized and delayed packets without mutating the source ratchet."""
        for offset in (0, 3):
            for key_type, plaintext_type, ciphertext_type in RATCHET_KEY_CASES:
                with self.subTest(offset=offset, key_type=key_type.__name__):
                    state        = RatchetState(INITIAL_STATE)
                    key          = key_type(VALID_KEY, state)
                    catch_up_key = VALID_KEY

                    for state_value in range(INITIAL_STATE, INITIAL_STATE + offset):
                        catch_up_key = reference_derive(catch_up_key, state_value)

                    plaintext, next_key = key.catch_up_and_decrypt(ciphertext_type(CIPHERTEXT), offset)

                    self.assertIs(type(plaintext), plaintext_type)
                    self.assertIs(type(next_key), key_type)
                    self.assertIs(key.ratchet_state, state)
                    self.assertEqual(plaintext.pt_bytes, PLAINTEXT)
                    self.assertEqual(key.raw_bytes, VALID_KEY)
                    self.assertEqual(next_key.raw_bytes,           reference_derive(catch_up_key, INITIAL_STATE + offset)   )
                    self.assertEqual(next_key.ratchet_state.value,                                INITIAL_STATE + offset + 1)
                    mock_decrypt.assert_called_once_with(nonce_ct_tag=CIPHERTEXT, key=catch_up_key, ad=b'')
                    mock_decrypt.reset_mock()

    def test_approved_jump_checks_cancellation_before_payload_authentication(self) -> None:
        """Stop after the first 10,000 derivations when progress raises cancellation."""
        key      = RatchetKeyContact(VALID_KEY, RatchetState(INITIAL_STATE))
        progress = MagicMock(side_effect=SoftError('Cancelled', output=False))

        with mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.blake2b', return_value=DERIVED_KEY) as hash_key, \
                mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.auth_and_decrypt') as decrypt:
            with self.assertRaisesRegex(SoftError, 'Cancelled'):
                key.catch_up_and_decrypt(MessageAssemblyPacketContactCT(CIPHERTEXT), 20_001,
                                         max_offset=20_001, progress=progress)

        progress.assert_called_once_with(10_000)
        self.assertEqual(hash_key.call_count, 10_000)
        self.assertEqual(key.ratchet_state.value, INITIAL_STATE)
        self.assertEqual(key.raw_bytes, VALID_KEY)
        decrypt.assert_not_called()

    def test_approved_jump_reports_final_partial_batch_and_decrypts(self) -> None:
        """Decrypt a legitimate advanced packet and report its final partial batch."""
        key = RatchetKeyContact(VALID_KEY, RatchetState(INITIAL_STATE))
        offset = 10_002
        sender_key = key
        for _ in range(offset):
            sender_key = sender_key.next_key()
        ciphertext = sender_key.encrypt_and_sign(MessageAssemblyPacketContactPT(PLAINTEXT))
        progress: list[int] = []

        plaintext, next_key = key.catch_up_and_decrypt(ciphertext, offset, max_offset=offset, progress=progress.append)

        self.assertEqual(progress, [10_000, offset])
        self.assertEqual(plaintext.pt_bytes, PLAINTEXT)
        self.assertEqual(next_key.raw_bytes, sender_key.next_key().raw_bytes)

    def test_ratchet_exhaustion_is_rejected_before_derivation(self) -> None:
        """Reject an offset with no representable successor counter."""
        key = RatchetKeyContact(VALID_KEY, RatchetState(EncodingLiteral.MAX_INT))
        with mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.blake2b') as hash_key:
            with self.assertRaisesRegex(SoftError, MAX_STATE_ERROR):
                key.catch_up_and_decrypt(MessageAssemblyPacketContactCT(CIPHERTEXT))
        hash_key.assert_not_called()

    def test_benchmark_times_real_derivations_with_40_byte_inputs(self) -> None:
        """Benchmark the same key and encoded counter width as production."""
        timer = 'src.common.crypto.keys.keys_symmetric_ratchet.perf_counter_ns'
        with mock.patch(timer, side_effect=[100, 550]), \
                mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.blake2b', return_value=DERIVED_KEY) as derive:
            self.assertEqual(RatchetKeyContact.benchmark_catchup(2), 450)

        self.assertEqual(derive.call_args_list, [
            mock.call(bytes(40), digest_size=32),
            mock.call(DERIVED_KEY + RatchetState(1).serialize(), digest_size=32),
        ])

    @mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.auth_and_decrypt')
    def test_invalid_offsets_raise_nonprinting_soft_error_before_decryption(self, mock_decrypt: MagicMock) -> None:
        """Reject invalid offset types and bounds without attempting authentication."""
        key = RatchetKeyContact(VALID_KEY, RatchetState(INITIAL_STATE))

        for invalid_offset in (None, 1.5, -1, HashRatchet.MAX_CATCHUP_OFFSET + 1, EncodingLiteral.MAX_INT + 1):
            with self.subTest(invalid_offset=invalid_offset):
                self.assert_se('Message key had invalid offset.',
                               key.catch_up_and_decrypt,
                               MessageAssemblyPacketContactCT(CIPHERTEXT),
                               unchecked(invalid_offset))

        mock_decrypt.assert_not_called()

    def test_authentication_error_leaves_ratchet_state_unchanged(self) -> None:
        """Expose contact authentication failure and avoid creating a successor key."""
        key          = RatchetKeyContact(VALID_KEY, RatchetState(INITIAL_STATE))
        crypto_error = nacl.exceptions.CryptoError('Authentication failed.')

        with mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.auth_and_decrypt', side_effect=crypto_error) as mock_decrypt, \
             mock.patch('src.common.crypto.keys.keys_symmetric_ratchet.blake2b')                                    as mock_blake2b:
            with self.assertRaises(nacl.exceptions.CryptoError) as context:
                key.catch_up_and_decrypt(MessageAssemblyPacketContactCT(CIPHERTEXT))

        self.assertIs(context.exception, crypto_error)
        mock_decrypt.assert_called_once_with(nonce_ct_tag=CIPHERTEXT, key=VALID_KEY, ad=b'')
        mock_blake2b.assert_not_called()
        self.assertEqual(key.raw_bytes, VALID_KEY)
        self.assertEqual(key.ratchet_state.value, INITIAL_STATE)
