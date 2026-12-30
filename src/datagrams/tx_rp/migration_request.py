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

from dataclasses import dataclass
from datetime import datetime
from typing import Optional as O, Self

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, FieldLength, SettingLimitsInt
from src.common.utils.strings import separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes, validate_type
from src.datagrams.datagram import DatagramUser


@dataclass(frozen=True, slots=True)
class MigrationRequestRecord:
    """Identify the source, destination, and contacts of a profile migration."""

    existing_profile    : OnionPublicKeyProfile
    new_profile         : OnionPublicKeyProfile
    contacts_to_migrate : tuple[OnionPublicKeyContact, ...]

    def __post_init__(self) -> None:
        """Validate the profile roles and bounded recipient list at construction."""
        validate_type('existing_profile',    self.existing_profile,    OnionPublicKeyProfile)
        validate_type('new_profile',         self.new_profile,         OnionPublicKeyProfile)
        validate_type('contacts_to_migrate', self.contacts_to_migrate, tuple)

        for contact in self.contacts_to_migrate:
            validate_type('contact', contact, OnionPublicKeyContact)

        if self.existing_profile == self.new_profile:
            raise ValidationError('Migration requires a different destination profile.')
        if len(self.contacts_to_migrate) > SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX:
            raise ValidationError('Migration recipient count exceeded its bound.')
        if len(set(self.contacts_to_migrate)) != len(self.contacts_to_migrate):
            raise ValidationError('Migration request contained duplicate contacts.')

    def serialize(self) -> bytes:
        """Serialize public identities as 56-byte Base32 addresses, never raw keys."""
        return (self.existing_profile.serialize()
                + self.new_profile.serialize()
                + b''.join(contact.serialize() for contact in self.contacts_to_migrate))

    @classmethod
    def deserialize(cls, payload: bytes) -> Self:
        """Parse two profile addresses followed by whole 56-byte contact addresses."""
        address_length = FieldLength.ONION_ADDRESS
        validate_bytes(payload,
                       min_length    = 2 * address_length,
                       max_length    = (2 + SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX) * address_length,
                       len_is_mul_of = address_length)
        old_address, new_address, contact_addresses = separate_headers(payload, [address_length, address_length])

        try:
            old_key = OnionPublicKeyContact.from_onion_address_bytes(old_address)
            new_key = OnionPublicKeyContact.from_onion_address_bytes(new_address)

            existing_profile = OnionPublicKeyProfile(old_key.ed_25519_pub_key)
            new_profile      = OnionPublicKeyProfile(new_key.ed_25519_pub_key)
            contacts         = tuple(OnionPublicKeyContact.from_onion_address_bytes(address)
                                     for address in split_byte_string(contact_addresses, address_length))
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as error:
            raise ValidationError('Migration request contained an invalid Onion Address.') from error
        return cls(existing_profile, new_profile, contacts)


class DatagramMigrationRequest(DatagramUser):
    """Announce a new address to contacts through the existing profile's server."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.MIGRATION_REQUEST

    def __init__(self,
                 migration_request : MigrationRequestRecord,
                 recipient         : O[OnionPublicKeyContact]     = None,
                 timestamp         : O[datetime]                  = None,
                 *,
                 confirmation_code : O[ConfirmationCodeMigration] = None,
                 ) -> None:
        """Create a multicast request or its recipient-specific Relay copy."""
        validate_type('migration_request', migration_request, MigrationRequestRecord)
        if recipient is not None:
            validate_type('recipient', recipient, OnionPublicKeyContact)
            if recipient not in migration_request.contacts_to_migrate:
                raise ValidationError('Migration recipient was absent from the contact list.')
        if timestamp is not None:
            validate_type('timestamp', timestamp, datetime)
        if confirmation_code is not None:
            validate_type('confirmation_code', confirmation_code, ConfirmationCodeMigration)
            if len(migration_request.contacts_to_migrate) != 1:
                raise ValidationError('A migration confirmation code must identify exactly one contact.')

        self.migration_request = migration_request
        self.confirmation_code = confirmation_code
        self._recipient        = recipient
        self._timestamp        = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the source profile whose server buffer carries the request."""
        return self.migration_request.existing_profile

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the selected recipient of the Relay copy."""
        if self._recipient is None:
            raise CriticalError('Migration request recipient is missing.')
        return self._recipient

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize public addresses and an optional code only for the user's Relay."""
        if not self.migration_request.contacts_to_migrate:
            raise ValidationError('Migration request had no contacts.')
        payload = self.migration_request.serialize()
        if self.confirmation_code is not None:
            payload += self.confirmation_code.raw_bytes
        return bytes(DatagramHeader.MIGRATION_REQUEST) + payload

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes
                           ) -> list[Self]:
        """Deserialize the record and create one Relay copy per selected contact."""
        # Address fields are multiples of 56 bytes. The optional local code occupies two bytes.
        code_length       = FieldLength.MIGRATION_CONFIRM_CODE
        confirmation_code = None
        if len(datagram_bytes) % FieldLength.ONION_ADDRESS == code_length:
            confirmation_code = ConfirmationCodeMigration(datagram_bytes[-code_length:])
            datagram_bytes    = datagram_bytes[:-code_length]

        record = MigrationRequestRecord.deserialize(datagram_bytes)
        if not record.contacts_to_migrate:
            raise ValidationError('Migration request had no contacts.')
        return [cls(record, contact, timestamp, confirmation_code=confirmation_code)
                for contact in record.contacts_to_migrate]

    def to_server_b85(self) -> bytes:
        """Serialize only the profile addresses; keep other recipients private."""
        payload = self.migration_request.existing_profile.serialize() + self.migration_request.new_profile.serialize()
        return bytes(DatagramHeader.MIGRATION_REQUEST) + base64.b85encode(payload)

    @classmethod
    def from_server_b85(cls,
                        timestamp : datetime,
                        b85_data  : bytes
                        ) -> Self:
        """Deserialize the old and new addresses received from a contact server."""
        address_length = FieldLength.ONION_ADDRESS
        validate_bytes(b85_data, is_length=2 * address_length * 5 // 4)
        try:
            payload = base64.b85decode(b85_data)
        except ValueError as error:
            raise ValidationError('Migration request contained invalid Base85.') from error
        validate_bytes(payload, is_length=2 * address_length)
        return cls(MigrationRequestRecord.deserialize(payload), timestamp=timestamp)
