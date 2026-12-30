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


class DatagramHideMigrationCCode(DatagramRelayCommand):
    """Hide one response's confirmation code for the current Relay session."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 contact_pub_key : OnionPublicKeyContact,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Validate the profile and contact whose response code should be hidden."""
        validate_type(label='profile_pub_key', purported_type=profile_pub_key, expected_type=OnionPublicKeyProfile)
        validate_type(label='contact_pub_key', purported_type=contact_pub_key, expected_type=OnionPublicKeyContact)
        if timestamp is not None:
            validate_type(label='timestamp', purported_type=timestamp, expected_type=datetime)

        self.__profile_pub_key = profile_pub_key
        self.__contact_pub_key = contact_pub_key
        self._timestamp        = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the migration response."""
        return self.__profile_pub_key

    @property
    def contact_pub_key(self) -> OnionPublicKeyContact:
        """Return the contact whose response code should be hidden."""
        return self.__contact_pub_key

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the hide command with the profile and contact Onion Addresses."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.HIDE_MIGRATION_CCODE
                + self.profile_pub_key.serialize()
                + self.contact_pub_key.serialize())

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse the profile and contact Onion Addresses from the payload."""
        address_length = FieldLength.ONION_ADDRESS
        validate_bytes(datagram_bytes, label='hide_migration_ccode', is_length=2 * address_length)

        try:
            profile_pub_key = OnionPublicKeyProfile.from_onion_address(datagram_bytes[:address_length].decode('ascii'))
            contact_pub_key = OnionPublicKeyContact.from_onion_address_bytes(datagram_bytes[address_length:])
        except (CheckInputError, UnicodeError, ValidationError) as error:
            raise ValidationError('Migration code hide command contained an invalid address.') from error
        return cls(profile_pub_key, contact_pub_key, timestamp)
