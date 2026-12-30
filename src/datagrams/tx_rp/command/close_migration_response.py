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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, FieldLength, RelayCommand
from src.common.utils.validators import validate_bytes, validate_type
from src.datagrams.datagram import DatagramRelayCommand


class DatagramCloseMigrationResponse(DatagramRelayCommand):
    """Close one contact's migration response under its original local profile."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 contact_pub_key : OnionPublicKeyContact,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Validate the public identities of the response being closed."""
        validate_type(label='profile_pub_key', purported_type=profile_pub_key, expected_type=OnionPublicKeyProfile)
        validate_type(label='contact_pub_key', purported_type=contact_pub_key, expected_type=OnionPublicKeyContact)
        if timestamp is not None:
            validate_type(label='timestamp', purported_type=timestamp, expected_type=datetime)

        self.__profile_pub_key = profile_pub_key
        self.__contact_pub_key = contact_pub_key
        self._timestamp        = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the original local profile that owns the response."""
        return self.__profile_pub_key

    @property
    def contact_pub_key(self) -> OnionPublicKeyContact:
        """Return the contact whose response has been confirmed."""
        return self.__contact_pub_key

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the command with two 56-byte Onion Addresses."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.CLOSE_MIGRATION_RESPONSE
                + self.profile_pub_key.serialize()
                + self.contact_pub_key.serialize())

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse the profile and contact Onion Addresses from the payload."""
        address_length = FieldLength.ONION_ADDRESS
        validate_bytes(datagram_bytes, label='close_migration_response', is_length=2 * address_length)

        try:
            profile_pub_key = OnionPublicKeyProfile.from_onion_address(datagram_bytes[:address_length].decode('ascii'))
            contact_pub_key = OnionPublicKeyContact.from_onion_address_bytes(datagram_bytes[address_length:])
        except (CheckInputError, UnicodeError, ValidationError) as error:
            raise ValidationError('Migration response close command contained an invalid address.') from error
        return cls(profile_pub_key, contact_pub_key, timestamp)
