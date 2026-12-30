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

from datetime import datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.statics import CryptoVarLength, DatagramHeader, FieldLength, RelayCommand
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayDiffComparisonPublicKey(DatagramRelayCommand):
    """Carry a profile-scoped public-key input comparison request."""

    def __init__(self,
                 profile_pub_key       : OnionPublicKeyProfile,
                 onion_pub_key_contact : 'OnionPublicKeyContact',
                 invalid_key           : bytes,
                 ) -> None:
        """Create a comparison request for one profile-owned contact key."""
        self.__onion_pub_key_contact = onion_pub_key_contact
        self.__invalid_key           = invalid_key
        self.__profile_id            = profile_pub_key

    @property
    def onion_pub_key_contact(self) -> 'OnionPublicKeyContact':
        """Return the contact public key."""
        return self.__onion_pub_key_contact

    @property
    def invalid_key(self) -> bytes:
        """Return the invalid public key payload."""
        return self.__invalid_key

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Get the profile ID."""
        return self.__profile_id

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.CHECK_PUBLIC_KEY_INPUT
                + self.__profile_id.public_bytes_raw
                + self.__onion_pub_key_contact.serialize()
                + self.__invalid_key)

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramRelayDiffComparisonPublicKey':
        """Deserialize the datagram from `Transmitter Program to Relay Program` bytes."""
        profile_prefix_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        validate_bytes(datagram_bytes, min_length=profile_prefix_length + FieldLength.ONION_ADDRESS + 1)

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_prefix_length]))
        datagram_bytes  = datagram_bytes[profile_prefix_length:]

        enc_onion_addr, invalid_key = separate_header(datagram_bytes, FieldLength.ONION_ADDRESS)
        onion_pub_key_contact       = OnionPublicKeyContact.from_onion_address_bytes(enc_onion_addr)

        return DatagramRelayDiffComparisonPublicKey(profile_pub_key, onion_pub_key_contact, invalid_key)
