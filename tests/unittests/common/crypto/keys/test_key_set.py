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

from typing import Any
from unittest.mock import MagicMock

from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.keys.key_set import KeySet, LocalKeySet
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyLocal, HeaderKeyUser, MessageKeyContact, MessageKeyLocal, MessageKeyUser
from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyContact, RatchetKeyLocal, RatchetKeyUser
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.crypto.pt_ct import CommandAssemblyPacketPT, LocalKeySetPT
from src.common.exceptions import ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, KeyLength
from tests.factories import nick_to_private_key

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

TX_HEADER_BYTES     = KeyLength.SYMMETRIC_KEY * b'a'
TX_MESSAGE_BYTES    = KeyLength.SYMMETRIC_KEY * b'b'
RX_HEADER_BYTES     = KeyLength.SYMMETRIC_KEY * b'c'
RX_MESSAGE_BYTES    = KeyLength.SYMMETRIC_KEY * b'd'
LOCAL_HEADER_BYTES  = KeyLength.SYMMETRIC_KEY * b'e'
LOCAL_MESSAGE_BYTES = KeyLength.SYMMETRIC_KEY * b'f'
LKPK_HASH_BYTES     = CryptoVarLength.BLAKE2_DIGEST * b'g'
ZERO_KEY_BYTES      = bytes(KeyLength.SYMMETRIC_KEY)

TX_RATCHET_VALUE    = 5
RX_RATCHET_VALUE    = 9
LOCAL_RATCHET_VALUE = 13

PROFILE_PRIVATE_KEY = nick_to_private_key('Alice')
CONTACT_PRIVATE_KEY = nick_to_private_key('Bob')

CONTACT              = OnionPublicKeyContact(CONTACT_PRIVATE_KEY.public_key())
PROFILE_PUBLIC_KEY   = OnionPublicKeyProfile(PROFILE_PRIVATE_KEY.public_key())


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


def create_key_set(**overrides: Any) -> KeySet:
    """Create a complete profile-bound keyset with deterministic key material."""
    arguments = dict(onion_pub_key_profile = PROFILE_PUBLIC_KEY,
                     onion_pub_key_contact = CONTACT,
                     tx_hk                 = HeaderKeyUser(TX_HEADER_BYTES),
                     tx_mk                 = MessageKeyUser(TX_MESSAGE_BYTES),
                     rx_hk                 = HeaderKeyContact(RX_HEADER_BYTES),
                     rx_mk                 = MessageKeyContact(RX_MESSAGE_BYTES),
                     tx_harac              = RatchetState(TX_RATCHET_VALUE),
                     rx_harac              = RatchetState(RX_RATCHET_VALUE),
                     store_keys            = MagicMock())
    arguments.update(overrides)
    return KeySet(**arguments)


class TestKeySetConstruction(unittest.TestCase):
    """Test profile-bound keyset construction and identity validation."""

    def test_constructor_preserves_static_keys_and_builds_directional_ratchets(self) -> None:
        """Wrap each message key with its direction-specific ratchet and supplied state."""
        tx_hk      = HeaderKeyUser    (TX_HEADER_BYTES)
        tx_mk      = MessageKeyUser   (TX_MESSAGE_BYTES)
        rx_hk      = HeaderKeyContact (RX_HEADER_BYTES)
        rx_mk      = MessageKeyContact(RX_MESSAGE_BYTES)
        tx_state   = RatchetState     (TX_RATCHET_VALUE)
        rx_state   = RatchetState     (RX_RATCHET_VALUE)
        store_keys = MagicMock()
        profile_key = OnionPublicKeyProfile(nick_to_private_key('Carol').public_key())

        key_set = create_key_set(onion_pub_key_profile = profile_key,
                                 tx_hk                 = tx_hk,
                                 tx_mk                 = tx_mk,
                                 rx_hk                 = rx_hk,
                                 rx_mk                 = rx_mk,
                                 tx_harac              = tx_state,
                                 rx_harac              = rx_state,
                                 store_keys            = store_keys)

        self.assertIs(type(key_set.tx_rk),                RatchetKeyUser)
        self.assertIs(type(key_set.rx_rk),                RatchetKeyContact)
        self.assertIs     (key_set.onion_pub_key_profile, profile_key)
        self.assertIs     (key_set.onion_pub_key_contact, CONTACT)
        self.assertIs     (key_set.tx_hk,                 tx_hk)
        self.assertIs     (key_set.tx_mk,                 tx_mk)
        self.assertIs     (key_set.rx_hk,                 rx_hk)
        self.assertIs     (key_set.rx_mk,                 rx_mk)
        self.assertIs     (key_set.tx_rk.ratchet_state,   tx_state)
        self.assertIs     (key_set.rx_rk.ratchet_state,   rx_state)
        self.assertIs     (key_set.store_keys,            store_keys)
        self.assertEqual  (key_set.tx_rk.raw_bytes,       TX_MESSAGE_BYTES)
        self.assertEqual  (key_set.rx_rk.raw_bytes,       RX_MESSAGE_BYTES)
        store_keys.assert_not_called()

    def test_constructor_rejects_every_invalid_argument_type(self) -> None:
        """Require the exact identity, directional-key, and ratchet-state wrappers."""
        cases = (
            ('onion_pub_key_profile', CONTACT,                              OnionPublicKeyProfile),
            ('onion_pub_key_contact', PROFILE_PUBLIC_KEY,                   OnionPublicKeyContact),
            ('tx_hk',                 HeaderKeyContact(TX_HEADER_BYTES),     HeaderKeyUser),
            ('tx_mk',                 MessageKeyContact(TX_MESSAGE_BYTES),   MessageKeyUser),
            ('rx_hk',                 HeaderKeyUser(RX_HEADER_BYTES),        HeaderKeyContact),
            ('rx_mk',                 MessageKeyUser(RX_MESSAGE_BYTES),      MessageKeyContact),
            ('tx_harac',              TX_RATCHET_VALUE,                      RatchetState),
            ('rx_harac',              RX_RATCHET_VALUE,                      RatchetState),
        )

        for argument, invalid_value, expected_type in cases:
            with self.subTest(argument=argument, invalid_type=type(invalid_value).__name__):
                with self.assertRaises(ValidationError) as context:
                    create_key_set(**{argument: unchecked(invalid_value)})

                self.assertEqual(str(context.exception),
                                 f"Expected <class '{expected_type.__qualname__}'>, "
                                 f"but type of '{argument}' was <class '{type(invalid_value).__qualname__}'>")


class TestKeySetSerialization(unittest.TestCase):
    """Test keyset encoding for storage and transport."""

    def test_serialize_outputs_keys_and_ratchet_states_in_protocol_order(self) -> None:
        """Preserve the established contact, directional-key, and counter field order."""
        key_set    = create_key_set()
        serialized = key_set.serialize()
        expected   = (PROFILE_PUBLIC_KEY.serialize()
                      + CONTACT.serialize()
                      + TX_HEADER_BYTES
                      + TX_MESSAGE_BYTES
                      + RX_HEADER_BYTES
                      + RX_MESSAGE_BYTES
                      + RatchetState(TX_RATCHET_VALUE).serialize()
                      + RatchetState(RX_RATCHET_VALUE).serialize())

        self.assertIs(type(serialized),   bytes)
        self.assertEqual(len(serialized), CompoundFieldLength.PROFILE_KEYSET)
        self.assertEqual(serialized,      expected)

    def test_serialize_uses_zero_placeholders_and_initial_states_without_ratchets(self) -> None:
        """Serialize pending PSK placeholders without inventing active ratchet state."""
        zero_tx_mk = MessageKeyUser(ZERO_KEY_BYTES, allow_zero_key=True)
        zero_rx_mk = MessageKeyContact.generate_zero_key()
        key_set    = create_key_set(tx_mk=zero_tx_mk, rx_mk=zero_rx_mk)
        serialized = key_set.serialize()
        expected   = (PROFILE_PUBLIC_KEY.serialize()
                      + CONTACT.serialize()
                      + TX_HEADER_BYTES
                      + ZERO_KEY_BYTES
                      + RX_HEADER_BYTES
                      + ZERO_KEY_BYTES
                      + RatchetState().serialize()
                      + RatchetState().serialize())

        self.assertIsNone(key_set.tx_rk)
        self.assertIsNone(key_set.rx_rk)
        self.assertEqual(serialized, expected)

    def test_serialization_tracks_advanced_ratchets_without_changing_static_keys(self) -> None:
        """Carry the old rotation behavior through the current RatchetKey-owned state."""
        key_set        = create_key_set()
        original_tx_hk = key_set.tx_hk
        original_rx_hk = key_set.rx_hk

        key_set.tx_rk = key_set.tx_rk.next_key()

        serialized = key_set.serialize()
        expected   = (PROFILE_PUBLIC_KEY.serialize()
                      + CONTACT.serialize()
                      + TX_HEADER_BYTES
                      + key_set.tx_rk.raw_bytes
                      + RX_HEADER_BYTES
                      + RX_MESSAGE_BYTES
                      + key_set.tx_rk.ratchet_state.serialize()
                      + RatchetState(RX_RATCHET_VALUE).serialize())

        self.assertIs(key_set.tx_hk, original_tx_hk)
        self.assertIs(key_set.rx_hk, original_rx_hk)
        self.assertEqual(serialized, expected)

    def test_hash_binds_profile_and_contact_public_keys(self) -> None:
        """Hash the exact pair of Onion keys that scopes the keyset."""
        key_set = create_key_set()

        expected = hash(PROFILE_PUBLIC_KEY.serialize() + CONTACT.serialize())
        self.assertEqual(hash(key_set), expected)

    def test_export_to_receiver_wraps_complete_serialization(self) -> None:
        """Transport the complete profile-scoped keyset serialization."""
        key_set  = create_key_set()
        exported = key_set.export_to_receiver_program()

        self.assertIs(type(exported), CommandAssemblyPacketPT)
        self.assertEqual(exported.pt_bytes, key_set.serialize())


class TestKeySetContactKeys(unittest.TestCase):
    """Test contact receive-key availability and PSK activation."""

    def test_contact_key_requires_nonzero_header_and_message_keys(self) -> None:
        """Report receive availability only when both contact key components exist."""
        cases = ((HeaderKeyContact(RX_HEADER_BYTES),    MessageKeyContact(RX_MESSAGE_BYTES),   True),
                 (HeaderKeyContact.generate_zero_key(), MessageKeyContact(RX_MESSAGE_BYTES),   False),
                 (HeaderKeyContact(RX_HEADER_BYTES),    MessageKeyContact.generate_zero_key(), False))

        for rx_hk, rx_mk, expected in cases:
            with self.subTest(header_is_zero  = rx_hk.is_zero_key,
                              message_is_zero = rx_mk.is_zero_key):
                key_set = create_key_set(rx_hk=rx_hk,
                                         rx_mk=rx_mk)
                self.assertIs(key_set.has_contact_key(), expected)

    def test_add_contact_psk_replaces_placeholders_and_starts_receive_ratchet(self) -> None:
        """Activate contact receive keys at the initial ratchet state without storing directly."""
        store_keys = MagicMock()
        key_set    = create_key_set(rx_hk      = HeaderKeyContact.generate_zero_key(),
                                    rx_mk      = MessageKeyContact.generate_zero_key(),
                                    store_keys = store_keys)

        rx_hk = HeaderKeyContact(RX_HEADER_BYTES)
        rx_mk = MessageKeyContact(RX_MESSAGE_BYTES)

        key_set.add_contact_psk(rx_hk, rx_mk)

        self.assertIs(type(key_set.rx_rk),                    RatchetKeyContact)
        self.assertIs(     key_set.rx_hk,                     rx_hk)
        self.assertIs(     key_set.rx_mk,                     rx_mk)
        self.assertEqual(  key_set.rx_rk.raw_bytes,           RX_MESSAGE_BYTES)
        self.assertEqual(  key_set.rx_rk.ratchet_state.value, 0)
        self.assertTrue(   key_set.has_contact_key())
        store_keys.assert_not_called()


class TestLocalKeySet(unittest.TestCase):
    """Test local TCB-synchronization key construction and representations."""

    def test_constructor_rewraps_keys_and_preserves_state_hash_and_callback(self) -> None:
        """Build dedicated local key roles without retaining the transport wrappers."""
        header_key  = HeaderKeyLocal(LOCAL_HEADER_BYTES)
        message_key = MessageKeyLocal(LOCAL_MESSAGE_BYTES)
        state       = RatchetState(LOCAL_RATCHET_VALUE)
        lkpk_hash   = LKPKHash(LKPK_HASH_BYTES)
        store_keys  = MagicMock()

        key_set = LocalKeySet(header_key, message_key, state, lkpk_hash, store_keys)

        self.assertIs(type (key_set.header_key), HeaderKeyLocal)
        self.assertIs(type (key_set.ratchet_key), RatchetKeyLocal)
        self.assertIs      (key_set.ratchet_key.ratchet_state, state)
        self.assertIs      (key_set.lkpk_hash,                 lkpk_hash)
        self.assertIs      (key_set.store_keys,                store_keys)
        self.assertIsNot   (key_set.header_key,                header_key)
        self.assertEqual   (key_set.header_key.raw_bytes,      LOCAL_HEADER_BYTES)
        self.assertEqual   (key_set.ratchet_key.raw_bytes,     LOCAL_MESSAGE_BYTES)
        store_keys.assert_not_called()

    def test_storage_serialization_includes_state_and_lkpk_hash(self) -> None:
        """Persist both local keys followed by the ratchet counter and LKPK digest."""
        state   = RatchetState(LOCAL_RATCHET_VALUE)
        key_set = LocalKeySet(HeaderKeyLocal(LOCAL_HEADER_BYTES),
                              MessageKeyLocal(LOCAL_MESSAGE_BYTES),
                              state,
                              LKPKHash(LKPK_HASH_BYTES),
                              MagicMock())

        serialized = key_set.serialize()
        expected   = (LOCAL_HEADER_BYTES
                      + LOCAL_MESSAGE_BYTES
                      + state.serialize()
                      + LKPK_HASH_BYTES)

        self.assertIs(type(serialized), bytes)
        self.assertEqual(serialized, expected)
        self.assertEqual(len(serialized), (2 * KeyLength.SYMMETRIC_KEY
                                           + CryptoVarLength.RATCHET_CTR
                                           + CryptoVarLength.BLAKE2_DIGEST))

    def test_receiver_export_contains_only_header_and_message_keys(self) -> None:
        """Exclude database-only ratchet state and LKPK hash from Receiver transport."""
        key_set = LocalKeySet(HeaderKeyLocal(LOCAL_HEADER_BYTES),
                              MessageKeyLocal(LOCAL_MESSAGE_BYTES),
                              RatchetState(LOCAL_RATCHET_VALUE),
                              LKPKHash(LKPK_HASH_BYTES),
                              MagicMock())

        exported = key_set.export_to_receiver_program()

        self.assertIs(type(exported), LocalKeySetPT)
        self.assertEqual(exported.pt_bytes, LOCAL_HEADER_BYTES + LOCAL_MESSAGE_BYTES)
