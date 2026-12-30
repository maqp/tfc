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
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.strings import separate_header
from src.datagrams.datagram import Datagram


WHOIS_PROFILE_ID_LENGTH      = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
WHOIS_ACCOUNT_LENGTH         = FieldLength.ONION_ADDRESS
WHOIS_PROFILE_PAYLOAD_LENGTH = WHOIS_PROFILE_ID_LENGTH + WHOIS_ACCOUNT_LENGTH


class DatagramWhoisGroupMember(Datagram):
    """Relay-to-Receiver request to resolve a known group member's nickname."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.WHOIS

    def __init__(self,
                 member_pub_key  : OnionPublicKeyContact,
                 timestamp       : datetime,
                 profile_pub_key : OnionPublicKeyProfile,
                 ) -> None:
        """Create a whois request from one typed, public member identity."""
        if not isinstance(member_pub_key, OnionPublicKeyContact):
            raise ValidationError('Group-member whois had an invalid contact key.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Group-member whois had an invalid profile key.')
        if not isinstance(timestamp, datetime):
            raise ValidationError('Group-member whois had an invalid timestamp.')

        self.__member_pub_key  = member_pub_key
        self.__profile_pub_key = profile_pub_key
        self._timestamp        = timestamp

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the group member's validated Onion Service public key."""
        return self.__member_pub_key

    @property
    def onion_address(self) -> str:
        """Return the group member's full TFC address."""
        return self.pub_key_contact.onion_address

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile through which the member is known."""
        return self.__profile_pub_key

    def to_txp_rep_bytes(self) -> bytes:
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramWhoisGroupMember':
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize only the member's typed public identity."""
        return (bytes(DatagramHeader.WHOIS_GROUP_MEMBER)
                + ts_to_bytes(self.ts)
                + self.__profile_pub_key.public_bytes_raw
                + self.pub_key_contact.serialize())

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramWhoisGroupMember':
        """Parse one exact profile-scoped member identity."""
        if len(datagram_bytes) != WHOIS_PROFILE_PAYLOAD_LENGTH:
            raise ValidationError('Group-member whois datagram had an invalid length.')
        profile_id_bytes, address_bytes = separate_header(datagram_bytes, WHOIS_PROFILE_ID_LENGTH)

        try:
            contact_pub_key = OnionPublicKeyContact.from_onion_address_bytes(address_bytes)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Group-member whois datagram had an invalid Onion Address.') from exc

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_id_bytes))
        return cls(contact_pub_key, timestamp, profile_pub_key)
