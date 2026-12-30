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

from typing import Callable, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyLocal, HeaderKeyUser, MessageKeyContact, MessageKeyLocal, MessageKeyUser
from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyContact, RatchetKeyLocal, RatchetKeyUser
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.utils.validators import validate_type

if TYPE_CHECKING:
    from src.common.crypto.keys.lkpk_hash import LKPKHash
    from src.common.crypto.pt_ct import CommandAssemblyPacketPT, LocalKeySetPT


class KeySet:
    """KeySet object contains frequently changing keys and hash ratchet counters.

        onion_pub_key_profile: The public key that corresponds to user profile's
                               Tor Onion Service address. Used to uniquely identify
                               the KeySet object.

        onion_pub_key_contact: The public key that corresponds to the contact's
                               Tor Onion Service address. Used to uniquely identify
                               the KeySet object.

        tx_hk:                 The static header key used to encrypt and sign the hash
                               ratchet counter provided along the encrypted assembly
                               packet.

        tx_mk:                 The forward secret message key for sent messages.

        rx_hk:                 The static header key used to authenticate and decrypt
                               the hash ratchet counter of received messages. Used
                               only by the Receiver Program.

        rx_mk:                 The forward secret message key for received messages.
                               Used only by the Receiver Program.

        tx_harac:              The hash ratchet counter for sent messages.

        rx_harac:              The hash ratchet counter for received messages. Used
                               only by the Receiver Program.
    """

    def __init__(self,
                 onion_pub_key_profile : OnionPublicKeyProfile,
                 onion_pub_key_contact : OnionPublicKeyContact,
                 tx_hk                 : HeaderKeyUser,
                 tx_mk                 : MessageKeyUser,
                 rx_hk                 : HeaderKeyContact,
                 rx_mk                 : MessageKeyContact,
                 tx_harac              : RatchetState,
                 rx_harac              : RatchetState,
                 store_keys            : Callable[..., None],
                 ) -> None:
        """Create new KeySet object."""
        validate_type(label='onion_pub_key_profile', purported_type=onion_pub_key_profile, expected_type=OnionPublicKeyProfile)
        validate_type(label='onion_pub_key_contact', purported_type=onion_pub_key_contact, expected_type=OnionPublicKeyContact)
        validate_type(label='tx_hk',                 purported_type=tx_hk,                 expected_type=HeaderKeyUser)
        validate_type(label='tx_mk',                 purported_type=tx_mk,                 expected_type=MessageKeyUser)
        validate_type(label='rx_hk',                 purported_type=rx_hk,                 expected_type=HeaderKeyContact)
        validate_type(label='rx_mk',                 purported_type=rx_mk,                 expected_type=MessageKeyContact)
        validate_type(label='tx_harac',              purported_type=tx_harac,              expected_type=RatchetState)
        validate_type(label='rx_harac',              purported_type=rx_harac,              expected_type=RatchetState)

        self.onion_pub_key_profile = onion_pub_key_profile
        self.onion_pub_key_contact = onion_pub_key_contact

        self.tx_hk = tx_hk
        self.tx_mk = tx_mk
        self.rx_hk = rx_hk
        self.rx_mk = rx_mk

        # Ratchet keys
        self.tx_rk = None if self.tx_mk.is_zero_key else RatchetKeyUser   (tx_mk.raw_bytes, tx_harac)
        self.rx_rk = None if self.rx_mk.is_zero_key else RatchetKeyContact(rx_mk.raw_bytes, rx_harac)

        self.store_keys = store_keys

    def __hash__(self) -> int:
        """Determine the hash value of the keyset."""
        return hash(  self.onion_pub_key_profile.serialize()
                    + self.onion_pub_key_contact.serialize())

    def serialize(self) -> bytes:
        """Serialize KeySet object for storage/transport."""
        # If ratchet state hasn't been set, use MessageKey instead.
        tx_rk = self.tx_mk if self.tx_rk is None else self.tx_rk
        rx_rk = self.rx_mk if self.rx_rk is None else self.rx_rk

        tx_ratchet_state = RatchetState() if self.tx_rk is None else self.tx_rk.ratchet_state
        rx_ratchet_state = RatchetState() if self.rx_rk is None else self.rx_rk.ratchet_state

        return (  self.onion_pub_key_profile.serialize()
                + self.onion_pub_key_contact.serialize()
                + self.tx_hk.raw_bytes
                + tx_rk.raw_bytes
                + self.rx_hk.raw_bytes
                + rx_rk.raw_bytes
                + tx_ratchet_state.serialize()
                + rx_ratchet_state.serialize())

    def export_to_receiver_program(self) -> 'CommandAssemblyPacketPT':
        """Serialize KeySet into CommandAssemblyPacketPT object."""
        from src.common.crypto.pt_ct import CommandAssemblyPacketPT
        return CommandAssemblyPacketPT(self.serialize())

    def has_contact_key(self) -> bool:
        """Return true if contact's key is present.

        Mainly used for PSKs where PSK exchange happens
        only some time after the contact has been added.
        """
        return not self.rx_hk.is_zero_key and not self.rx_mk.is_zero_key

    def add_contact_psk(self,
                        rx_hk: 'HeaderKeyContact',
                        rx_mk: 'MessageKeyContact'
                        ) -> None:
        """Add contact's header and message pre-shared keys."""
        self.rx_hk = rx_hk
        self.rx_mk = rx_mk
        self.rx_rk = RatchetKeyContact(rx_mk.raw_bytes, RatchetState())


class LocalKeySet:
    """KeySet for local key used for TCB-synchronization."""

    def __init__(self,
                 header_key    : HeaderKeyLocal,
                 message_key   : MessageKeyLocal,
                 ratchet_state : RatchetState,
                 lkpk_hash     : 'LKPKHash',
                 store_keys    : Callable[..., None]
                 ) -> None:
        """Create new LocalKeySet object."""
        self.header_key  = HeaderKeyLocal(header_key.raw_bytes)
        self.ratchet_key = RatchetKeyLocal(message_key.raw_bytes, ratchet_state)
        self.__lkpk_hash = lkpk_hash
        self.store_keys  = store_keys

    def serialize(self) -> bytes:
        """Serialize LocalKeySet object for storage."""
        return (  self.header_key .raw_bytes
                + self.ratchet_key.raw_bytes
                + self.ratchet_key.ratchet_plaintext.pt_bytes
                + self.__lkpk_hash.lkpk_bytes)

    def export_to_receiver_program(self) -> 'LocalKeySetPT':
        """Serialize LocalKeySet into LocalKeySetPT object for transport to Receiver Program."""
        from src.common.crypto.pt_ct import LocalKeySetPT
        return LocalKeySetPT(  self.header_key .raw_bytes
                             + self.ratchet_key.raw_bytes)

    @property
    def lkpk_hash(self) -> 'LKPKHash':
        """Return the Local Key Protection Key hash.

        This is used to detect accidental export of full LKPK to Networked Computer.
        """
        return self.__lkpk_hash
