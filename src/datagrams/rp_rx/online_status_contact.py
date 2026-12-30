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
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength
from src.common.types_custom import BoolIsOnline
from src.common.utils.encoding import bool_to_bytes, bytes_to_bool, ts_to_bytes
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import Datagram


CONTACT_STATUS_PROFILE_ID_LENGTH      = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
CONTACT_STATUS_ACCOUNT_LENGTH         = FieldLength.ONION_ADDRESS
CONTACT_STATUS_ONLINE_LENGTH          = FieldLength.ENCODED_BOOLEAN
CONTACT_STATUS_PROFILE_PAYLOAD_LENGTH = (CONTACT_STATUS_PROFILE_ID_LENGTH
                                         + CONTACT_STATUS_ACCOUNT_LENGTH
                                         + CONTACT_STATUS_ONLINE_LENGTH)


class DatagramContactOnlineStatus(Datagram):
    """Relay-to-Receiver observation of one contact server's availability."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.CONTACT_STATUS

    def __init__(self,
                 contact_pub_key : OnionPublicKeyContact,
                 is_online       : BoolIsOnline,
                 timestamp       : datetime,
                 profile_pub_key : OnionPublicKeyProfile,
                 ) -> None:
        """Create a status datagram from typed, Relay-observed contact state."""
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise ValidationError('Contact status had an invalid contact key.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Contact status had an invalid profile key.')
        if not isinstance(is_online, bool):
            raise ValidationError('Contact status online value must be boolean.')
        if not isinstance(timestamp, datetime):
            raise ValidationError('Contact status had an invalid timestamp.')

        self.__contact_pub_key = contact_pub_key
        self.__profile_pub_key = profile_pub_key
        self.__is_online       = is_online
        self._timestamp        = timestamp

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the remote contact's validated Onion Service public key."""
        return self.__contact_pub_key

    @property
    def onion_address(self) -> str:
        """Return the contact's full TFC address."""
        return self.pub_key_contact.onion_address

    @property
    def is_online(self) -> BoolIsOnline:
        """Return True when contact is online."""
        return self.__is_online

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile through which this contact is reachable."""
        return self.__profile_pub_key

    @property
    def uid(self) -> str:
        """Return the Receiver conversation UID for the contact."""
        return str(WindowUID.for_profile_contact(self.__profile_pub_key, self.__contact_pub_key))

    def to_txp_rep_bytes(self) -> bytes:
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramContactOnlineStatus':
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize only the typed public identity and Relay-observed status."""
        return (bytes(DatagramHeader.CONTACT_STATUS)
                + ts_to_bytes(self.ts)
                + self.__profile_pub_key.public_bytes_raw
                + self.pub_key_contact.serialize()
                + bool_to_bytes(self.__is_online))

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramContactOnlineStatus':
        """Parse one exact profile-scoped contact status payload."""
        if len(datagram_bytes) != CONTACT_STATUS_PROFILE_PAYLOAD_LENGTH:
            raise ValidationError('Contact online status datagram had an invalid length.')
        profile_id_bytes, address_bytes, status_byte = separate_headers(
            datagram_bytes,
            [CONTACT_STATUS_PROFILE_ID_LENGTH,
             CONTACT_STATUS_ACCOUNT_LENGTH])

        # Reconstruct validated public domain objects from the untrusted payload.
        contact_pub_key = OnionPublicKeyContact.from_onion_address_bytes(address_bytes)
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_id_bytes))

        # Accept only 0x00 and 0x01 as online status bytes.
        validate_bytes(status_byte, is_length=CONTACT_STATUS_ONLINE_LENGTH, label='online_status')
        if status_byte not in (b'\x00', b'\x01'):
            raise ValidationError('Contact online status byte must be 0x00 or 0x01.')

        return cls(contact_pub_key, BoolIsOnline(bytes_to_bool(status_byte)), timestamp, profile_pub_key)
