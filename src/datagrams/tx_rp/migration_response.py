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

import base64

from datetime import datetime
from typing import Optional as O, Self

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, FieldLength
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes, validate_type
from src.datagrams.datagram import DatagramUser


class DatagramMigrationResponse(DatagramUser):
    """Tell a migrating contact that this profile now uses their new address.

    Keep the optional delivery code on the responding user's Relay. An unchanged
    address acknowledges only local delivery and is never forwarded remotely.
    """

    DATAGRAM_TYPE_HR = DatagramTypeHR.MIGRATION_RESPONSE

    def __init__(self,
                 profile_pub_key   : OnionPublicKeyProfile,
                 existing_address  : OnionPublicKeyContact,
                 new_address       : OnionPublicKeyContact,
                 recipient         : O[OnionPublicKeyContact] = None,
                 timestamp         : O[datetime]              = None,
                 confirmation_code : O[ConfirmationCode]      = None,
                 ) -> None:
        """Create a response for both addresses or a recipient-specific Relay copy."""
        validate_type('profile_pub_key',  profile_pub_key,  OnionPublicKeyProfile)
        validate_type('existing_address', existing_address, OnionPublicKeyContact)
        validate_type('new_address',      new_address,      OnionPublicKeyContact)
        if confirmation_code is not None:
            validate_type('confirmation_code', confirmation_code, ConfirmationCode)
            validate_bytes(confirmation_code.raw_bytes, is_length=FieldLength.CONFIRM_CODE)
        if existing_address == new_address and confirmation_code is None:
            raise ValidationError('Migration response requires a different destination address.')
        if profile_pub_key.onion_address in (existing_address.onion_address, new_address.onion_address):
            raise ValidationError('Migration response must address a remote profile.')
        if recipient is not None:
            validate_type('recipient', recipient, OnionPublicKeyContact)
            if recipient not in (existing_address, new_address):
                raise ValidationError('Migration response recipient was not an addressed address.')
        if timestamp is not None:
            validate_type('timestamp', timestamp, datetime)

        self.__profile_pub_key  = profile_pub_key
        self.__existing_address = existing_address
        self.__new_address      = new_address
        self._recipient         = recipient
        self._timestamp         = timestamp

        self.__confirmation_code = confirmation_code

    @property
    def confirmation_code(self) -> O[ConfirmationCode]:
        """Return the local delivery code, which never leaves the responding Relay."""
        return self.__confirmation_code

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the responder profile whose server carries the response."""
        return self.__profile_pub_key

    @property
    def existing_address(self) -> OnionPublicKeyContact:
        """Return the migrating contact's old address."""
        return self.__existing_address

    @property
    def new_address(self) -> OnionPublicKeyContact:
        """Return the migrating contact's new address."""
        return self.__new_address

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the old or new address addressed by this Relay copy."""
        if self._recipient is None:
            raise CriticalError('Migration response recipient is missing.')
        return self._recipient

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize three 56-byte public addresses and the optional local delivery code."""
        payload = (bytes(DatagramHeader.MIGRATION_RESPONSE)
                   + self.__profile_pub_key.serialize()
                   + self.__existing_address.serialize()
                   + self.__new_address.serialize())
        if self.__confirmation_code is not None:
            payload += self.__confirmation_code.raw_bytes
        return payload

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> list[Self]:
        """Validate the response and create copies for the old and new addresses."""
        payload_length = 3 * FieldLength.ONION_ADDRESS
        validate_bytes(datagram_bytes,
                       min_length = payload_length,
                       max_length = payload_length + FieldLength.CONFIRM_CODE)
        code     = ConfirmationCode(datagram_bytes[payload_length:]) if len(datagram_bytes) > payload_length else None
        response = cls._from_payload(timestamp, datagram_bytes[:payload_length], code)

        recipients = (response.existing_address,) if response.existing_address == response.new_address else (
            response.existing_address, response.new_address)
        return [cls(response.profile_pub_key, response.existing_address, response.new_address,
                    recipient, timestamp, code) for recipient in recipients]

    def to_server_b85(self) -> bytes:
        """Serialize the public response for delivery through the responder's server."""
        if self.existing_address == self.new_address:
            raise ValidationError('An unchanged address acknowledgement is local to Relay.')
        payload = self.profile_pub_key.serialize() + self.existing_address.serialize() + self.new_address.serialize()
        return bytes(DatagramHeader.MIGRATION_RESPONSE) + base64.b85encode(payload)

    @classmethod
    def from_server_b85(cls,
                        timestamp : datetime,
                        b85_data  : bytes,
                        ) -> Self:
        """Validate and deserialize the response received from a contact server."""
        payload_length = 3 * FieldLength.ONION_ADDRESS
        validate_bytes(b85_data, is_length=payload_length * 5 // 4)
        try:
            payload = base64.b85decode(b85_data)
        except ValueError as error:
            raise ValidationError('Migration response contained invalid Base85.') from error
        return cls._from_payload(timestamp, payload)

    @classmethod
    def _from_payload(cls,
                      timestamp : datetime,
                      payload   : bytes,
                      code      : O[ConfirmationCode] = None,
                      ) -> Self:
        """Parse the profile, old contact, and new contact Onion Addresses."""
        address_length = FieldLength.ONION_ADDRESS
        validate_bytes(payload, is_length=3 * address_length)
        profile_bytes, old_bytes, new_bytes = separate_headers(payload, [address_length, address_length])
        try:
            profile_pub_key  = OnionPublicKeyProfile.from_onion_address(profile_bytes.decode('ascii'))
            existing_address = OnionPublicKeyContact.from_onion_address_bytes(old_bytes)
            new_address      = OnionPublicKeyContact.from_onion_address_bytes(new_bytes)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as error:
            raise ValidationError('Migration response contained an invalid Onion Address.') from error
        return cls(profile_pub_key, existing_address, new_address, timestamp=timestamp, confirmation_code=code)
