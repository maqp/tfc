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
from src.common.utils.encoding import bool_to_bytes, bytes_to_bool
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayAddContact(DatagramRelayCommand):
    """Profile-scoped command that adds one contact to Relay state."""

    def __init__(self,
                 onion_pub_key                  : OnionPublicKeyContact,
                 profile_pub_key                : OnionPublicKeyProfile,
                 use_user_pubkey_and_contact_ct : O[bool]     = None,
                 timestamp                      : O[datetime] = None,
                 ) -> None:
        """Create a contact-addition datagram."""
        if not isinstance(onion_pub_key, OnionPublicKeyContact):
            raise ValidationError('Contact-addition command had an invalid contact public key.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Contact-addition command had an invalid OnionPublicKeyProfile.')
        if use_user_pubkey_and_contact_ct is not None and not isinstance(use_user_pubkey_and_contact_ct, bool):
            raise ValidationError('Contact-addition command had an invalid hybrid-key role.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Contact-addition command had an invalid timestamp.')

        self.__onion_pub_key                  = onion_pub_key
        self.__profile_id                     = profile_pub_key
        self.__use_user_pubkey_and_contact_ct = use_user_pubkey_and_contact_ct
        self._timestamp                       = timestamp

    @property
    def onion_pub_key(self) -> OnionPublicKeyContact:
        """Return the contact public key."""
        return self.__onion_pub_key

    @property
    def use_user_pubkey_and_contact_ct(self) -> O[bool]:
        """Return public-key/ciphertext role preference for hybrid setup."""
        return self.__use_user_pubkey_and_contact_ct

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the Relay client."""
        return self.__profile_id

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        role = (b'' if self.__use_user_pubkey_and_contact_ct is None
                else bool_to_bytes(self.__use_user_pubkey_and_contact_ct))

        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.ADD_NEW_CONTACT
                + self.__profile_id.public_bytes_raw
                + self.__onion_pub_key.serialize()
                + role)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact profile-scoped contact-addition command."""
        profile_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        address_length = FieldLength.ONION_ADDRESS
        payload_length = profile_length + address_length
        validate_bytes(datagram_bytes,
                       label      = 'contact_addition',
                       min_length = payload_length,
                       max_length = payload_length + FieldLength.ENCODED_BOOLEAN)

        profile_bytes, onion_address_bytes, role_byte \
            = separate_headers(datagram_bytes, header_length_list=[profile_length, address_length])

        try:
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
        except ValidationError as exc:
            raise ValidationError('Contact-addition command had an invalid OnionPublicKeyProfile.') from exc

        try:
            onion_pub_key = OnionPublicKeyContact.from_onion_address_bytes(onion_address_bytes)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Contact-addition command had an invalid Onion Address.') from exc

        use_user_pubkey_and_contact_ct = None
        if role_byte:
            validate_bytes(role_byte, is_length=FieldLength.ENCODED_BOOLEAN)
            if role_byte not in (b'\x00', b'\x01'):
                raise ValidationError('Contact-addition command had an invalid hybrid-key role.')
            use_user_pubkey_and_contact_ct = bytes_to_bool(role_byte)

        return cls(onion_pub_key,
                   profile_pub_key,
                   use_user_pubkey_and_contact_ct,
                   timestamp)
