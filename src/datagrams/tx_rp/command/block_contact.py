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
from src.common.types_custom import BoolContactIsBlocked
from src.common.utils.encoding import bool_to_bytes, bytes_to_bool
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes, validate_type
from src.datagrams.datagram import DatagramRelayCommand


class DatagramBlockContact(DatagramRelayCommand):
    """Carry one profile's contact blocking state to Relay Program."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 onion_pub_key   : OnionPublicKeyContact,
                 is_blocked      : BoolContactIsBlocked,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Validate the contact identity and blocking state before Relay export."""
        validate_type(label='profile_pub_key', purported_type=profile_pub_key, expected_type=OnionPublicKeyProfile)
        validate_type(label='onion_pub_key',   purported_type=onion_pub_key,   expected_type=OnionPublicKeyContact)
        validate_type(label='is_blocked',      purported_type=is_blocked,      expected_type=bool)
        if timestamp is not None:
            validate_type(label='timestamp', purported_type=timestamp, expected_type=datetime)

        self.__profile_pub_key = profile_pub_key
        self.__onion_pub_key   = onion_pub_key
        self.__is_blocked      = is_blocked
        self._timestamp        = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the contact."""
        return self.__profile_pub_key

    @property
    def onion_pub_key(self) -> OnionPublicKeyContact:
        """Return the remote contact public key."""
        return self.__onion_pub_key

    @property
    def is_blocked(self) -> BoolContactIsBlocked:
        """Return whether Relay should block this contact."""
        return self.__is_blocked

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the profile key, contact address, and boolean blocking byte."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.BLOCK_CONTACT
                + self.__profile_pub_key.public_bytes_raw
                + self.__onion_pub_key.serialize()
                + bool_to_bytes(self.__is_blocked))

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse an exact profile-scoped contact-blocking command payload."""
        profile_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        payload_length = profile_length + FieldLength.ONION_ADDRESS + FieldLength.ENCODED_BOOLEAN
        validate_bytes(datagram_bytes, label='contact_blocking', is_length=payload_length)
        validate_type(label='timestamp', purported_type=timestamp, expected_type=datetime)

        profile_bytes, contact_fields = separate_header(datagram_bytes, profile_length)

        onion_address_bytes = contact_fields[:-FieldLength.ENCODED_BOOLEAN]
        blocked_byte        = contact_fields[-FieldLength.ENCODED_BOOLEAN:]
        if blocked_byte not in (b'\x00', b'\x01'):
            raise ValidationError('Contact-blocking command requires a boolean byte of 0x00 or 0x01.')

        try:
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            onion_pub_key   = OnionPublicKeyContact.from_onion_address_bytes(onion_address_bytes)
        except (CheckInputError, UnicodeError, ValidationError) as exc:
            raise ValidationError('Contact-blocking command had an invalid profile or contact identity.') from exc

        return cls(profile_pub_key, onion_pub_key, BoolContactIsBlocked(bytes_to_bool(blocked_byte)), timestamp)
