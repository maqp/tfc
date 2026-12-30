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
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, FieldLength, RelayCommand
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayDeletePublicKey(DatagramRelayCommand):
    """Command that removes a completed MLKEM1024-X448 public key from Relay cache."""

    def __init__(self,
                 onion_pub_key_contact : OnionPublicKeyContact,
                 profile_pub_key       : OnionPublicKeyProfile,
                 timestamp             : O[datetime] = None,
                 ) -> None:
        """Create a new public-key deletion datagram."""
        if not isinstance(onion_pub_key_contact, OnionPublicKeyContact):
            raise ValidationError('Public-key deletion command had an invalid contact public key.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Public-key deletion command had an invalid timestamp.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Public-key deletion command had an invalid OnionPublicKeyProfile.')

        self.__onion_pub_key_contact = onion_pub_key_contact
        self._timestamp              = timestamp
        self.__profile_id            = profile_pub_key

    @property
    def onion_pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the contact public key."""
        return self.__onion_pub_key_contact

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the pending key."""
        return self.__profile_id

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.DELETE_PUBLIC_KEY
                + self.__profile_id.public_bytes_raw
                + self.__onion_pub_key_contact.serialize())

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact profile-scoped public-key deletion command."""
        contact_length  = FieldLength.ONION_ADDRESS
        profile_length  = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        profiled_length = profile_length + contact_length

        validate_bytes(datagram_bytes,
                       label     = 'public_key_deletion',
                       is_length = profiled_length)

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_length]))
        datagram_bytes  = datagram_bytes[profile_length:]

        try:
            onion_pub_key_contact = OnionPublicKeyContact.from_onion_address_bytes(datagram_bytes)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Public-key deletion command had an invalid Onion Address.') from exc

        return cls(onion_pub_key_contact, profile_pub_key, timestamp)
