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

from collections.abc import Sequence
from datetime import datetime
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength, SettingLimitsInt
from src.common.utils.strings import separate_header, split_byte_string
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramUser


CONTACT_CARD_PROFILE_ID_LENGTH  = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
CONTACT_CARD_ACCOUNT_LENGTH     = FieldLength.ONION_ADDRESS
CONTACT_CARD_PROFILE_MIN_LENGTH = CONTACT_CARD_PROFILE_ID_LENGTH + 2 * CONTACT_CARD_ACCOUNT_LENGTH
CONTACT_CARD_SERVER_B85_LENGTH  = 5 * CONTACT_CARD_ACCOUNT_LENGTH // 4
MAX_CONTACT_CARD_RECIPIENTS     = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX


class DatagramRelayContactCard(DatagramUser):
    """Relay-visible address-sharing datagram.

    The Transmitter-to-Relay form carries the profile key, shared address, and
    recipient address list. The server form is recipient-specific and carries
    only the shared address; the recipient Relay learns the sender from the
    contact whose server it is reading.
    """

    DATAGRAM_TYPE_HR = DatagramTypeHR.CONTACT_CARD

    def __init__(self,
                 shared_pub_key     : OnionPublicKeyContact,
                 recipient_pub_keys : O[Sequence[OnionPublicKeyContact]] = None,
                 recipient          : O[OnionPublicKeyContact]           = None,
                 timestamp          : O[datetime]                        = None,
                 profile_pub_key    : O[OnionPublicKeyProfile]           = None,
                 ) -> None:
        """Create a validated Source multicast or recipient-specific card."""
        if not isinstance(shared_pub_key, OnionPublicKeyContact):
            raise ValidationError('Contact-card datagram had an invalid shared contact.')

        if (recipient_pub_keys is not None
                and (not isinstance(recipient_pub_keys, Sequence)
                     or  isinstance(recipient_pub_keys, (bytes, bytearray, memoryview, str)))):
            raise ValidationError('Contact-card recipients must be a sequence.')

        recipients = tuple(recipient_pub_keys or ())

        if not all(isinstance(item, OnionPublicKeyContact) for item in recipients):
            raise ValidationError('Contact-card datagram had an invalid recipient.')
        if len(recipients) > MAX_CONTACT_CARD_RECIPIENTS:
            raise ValidationError('Contact-card recipient count exceeded its bound.')
        if len(set(recipients)) != len(recipients):
            raise ValidationError('Contact-card datagram had duplicate recipients.')
        if shared_pub_key in recipients:
            raise ValidationError('Contact-card datagram included the shared contact as a recipient.')
        if recipient is not None and not isinstance(recipient, OnionPublicKeyContact):
            raise ValidationError('Contact-card datagram had an invalid selected recipient.')
        if recipient is not None and recipient not in recipients:
            raise ValidationError('Contact-card selected recipient was absent from the recipient list.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Contact-card datagram had an invalid timestamp.')
        if profile_pub_key is not None and not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Contact-card datagram had an invalid OnionPublicKeyProfile.')
        if recipients and profile_pub_key is None:
            raise ValidationError('Contact-card datagram requires profile ownership.')

        self.__shared_pub_key                      = shared_pub_key
        self.__recipient_pub_keys                  = recipients
        self.__recipient: O[OnionPublicKeyContact] = recipient
        self._timestamp                            = timestamp
        self.__profile_id                          = profile_pub_key

    @property
    def shared_pub_key(self) -> OnionPublicKeyContact:
        """Return the contact address being shared."""
        return self.__shared_pub_key

    @property
    def recipient_pub_keys(self) -> tuple[OnionPublicKeyContact, ...]:
        """Return the contact addresses that should receive the card."""
        return self.__recipient_pub_keys

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the recipient of this recipient-specific datagram."""
        if self.__recipient is None:
            raise CriticalError('Contact-card datagram recipient is missing.')
        return self.__recipient

    @property
    def profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the local profile whose server buffer stores this card."""
        return self.__profile_id

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the multicasting datagram from Transmitter to Relay."""
        if not self.__recipient_pub_keys:
            raise ValidationError('Contact-card datagram had no recipients.')

        if self.__profile_id is None:
            raise ValidationError('Contact-card datagram requires profile ownership.')

        return (bytes(DatagramHeader.CONTACT_CARD)
                + self.__profile_id.public_bytes_raw
                + self.__shared_pub_key.serialize()
                + b''.join(recipient.serialize() for recipient in self.__recipient_pub_keys))

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> list[Self]:
        """Parse a Transmitter-originated contact-card datagram into recipient datagrams."""
        if (len(datagram_bytes) < CONTACT_CARD_PROFILE_MIN_LENGTH
                or (len(datagram_bytes) - CONTACT_CARD_PROFILE_ID_LENGTH)
                % CONTACT_CARD_ACCOUNT_LENGTH != 0):
            raise ValidationError('Contact-card datagram had invalid framing.')
        profile_id_bytes, address_bytes = separate_header(datagram_bytes, CONTACT_CARD_PROFILE_ID_LENGTH)
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_id_bytes))

        shared_address_bytes, recipient_bytes = separate_header(address_bytes, CONTACT_CARD_ACCOUNT_LENGTH)

        recipient_count = len(recipient_bytes) // CONTACT_CARD_ACCOUNT_LENGTH
        if not 1 <= recipient_count <= MAX_CONTACT_CARD_RECIPIENTS:
            raise ValidationError('Contact-card recipient count was invalid.')

        recipient_chunks = split_byte_string(recipient_bytes, CONTACT_CARD_ACCOUNT_LENGTH)

        try:
            shared_pub_key = OnionPublicKeyContact.from_onion_address_bytes(shared_address_bytes)
            recipients     = tuple(OnionPublicKeyContact.from_onion_address_bytes(chunk)
                                   for chunk in recipient_chunks)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Contact-card datagram contained an invalid Onion Address.') from exc

        return [cls(shared_pub_key, recipients, recipient, timestamp, profile_pub_key) for recipient in recipients]

    def to_server_b85(self) -> bytes:
        """Serialize a recipient-specific contact-card datagram for server storage."""
        if self.__recipient is None:
            raise ValidationError('Contact-card server datagram had no selected recipient.')
        return bytes(DatagramHeader.CONTACT_CARD) + base64.b85encode(self.__shared_pub_key.serialize())

    @classmethod
    def from_server_b85(cls, timestamp: datetime, b85_data: bytes) -> Self:
        """Parse the contact-card datagram received from a contact server."""
        validate_bytes(b85_data, is_length=CONTACT_CARD_SERVER_B85_LENGTH, label='contact_card_server_payload')

        try:
            datagram_bytes = base64.b85decode(b85_data)
        except ValueError as exc:
            raise ValidationError('Contact-card server payload was not valid Base85.') from exc

        validate_bytes(datagram_bytes, is_length=CONTACT_CARD_ACCOUNT_LENGTH)

        try:
            shared_pub_key = OnionPublicKeyContact.from_onion_address_bytes(datagram_bytes)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Contact-card server payload contained an invalid Onion Address.') from exc

        return cls(shared_pub_key, timestamp=timestamp)
