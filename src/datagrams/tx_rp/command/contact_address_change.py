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


class DatagramRelayChangeContactAddress(DatagramRelayCommand):
    """Replace one profile's remote address using only public address fields."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 old_address     : OnionPublicKeyContact,
                 new_address     : OnionPublicKeyContact,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Validate an address-change command before exporting it to Relay."""
        validate_type(label='profile_pub_key', purported_type=profile_pub_key, expected_type=OnionPublicKeyProfile)
        validate_type(label='old_address', purported_type=old_address, expected_type=OnionPublicKeyContact)
        validate_type(label='new_address', purported_type=new_address, expected_type=OnionPublicKeyContact)
        if timestamp is not None:
            validate_type(label='timestamp', purported_type=timestamp, expected_type=datetime)
        if new_address.onion_address == profile_pub_key.onion_address:
            raise ValidationError('Address change requires a remote address.')

        self.__profile_pub_key = profile_pub_key
        self.__old_address     = old_address
        self.__new_address     = new_address
        self._timestamp        = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the client being replaced."""
        return self.__profile_pub_key

    @property
    def old_address(self) -> OnionPublicKeyContact:
        """Return the remote address whose client is being retired."""
        return self.__old_address

    @property
    def new_address(self) -> OnionPublicKeyContact:
        """Return the remote address whose client will fetch future ciphertexts."""
        return self.__new_address

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize three 56-byte Onion Addresses in profile, old, new order."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.CHANGE_CONTACT_ACCOUNT
                + self.profile_pub_key.serialize()
                + self.old_address.serialize()
                + self.new_address.serialize())

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse the profile, old contact, and new contact Onion Addresses."""
        address_length = FieldLength.ONION_ADDRESS
        validate_bytes(datagram_bytes, label='contact_address_change', is_length=3 * address_length)

        try:
            profile_pub_key = OnionPublicKeyProfile.from_onion_address(datagram_bytes[:address_length].decode('ascii'))
            old_address     = OnionPublicKeyContact.from_onion_address_bytes(datagram_bytes[address_length:2 * address_length])
            new_address     = OnionPublicKeyContact.from_onion_address_bytes(datagram_bytes[2 * address_length:])
        except (CheckInputError, UnicodeError, ValidationError) as exc:
            raise ValidationError('Address-change command contained an invalid address.') from exc
        return cls(profile_pub_key, old_address, new_address, timestamp)
