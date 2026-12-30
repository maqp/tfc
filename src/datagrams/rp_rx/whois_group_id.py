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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.strings import separate_header
from src.datagrams.datagram import Datagram


WHOIS_PROFILE_ID_LENGTH       = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
WHOIS_GROUP_ID_PAYLOAD_LENGTH = WHOIS_PROFILE_ID_LENGTH + FieldLength.GROUP_ID


class DatagramWhoisGroupID(Datagram):
    """Relay-to-Receiver request to resolve a profile-owned group's name."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.WHOIS

    def __init__(self,
                 group_id        : GroupID,
                 timestamp       : datetime,
                 profile_pub_key : OnionPublicKeyProfile,
                 ) -> None:
        """Create a group-name lookup bound to one local profile."""
        if not isinstance(group_id, GroupID):
            raise ValidationError('Group-ID whois had an invalid group ID.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Group-ID whois had an invalid profile key.')
        if not isinstance(timestamp, datetime):
            raise ValidationError('Group-ID whois had an invalid timestamp.')

        self.__group_id        = group_id
        self.__profile_pub_key = profile_pub_key
        self._timestamp        = timestamp

    @property
    def group_id(self) -> GroupID:
        """Return the group's validated public identifier."""
        return self.__group_id

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the group."""
        return self.__profile_pub_key

    def to_txp_rep_bytes(self) -> bytes:
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramWhoisGroupID':
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the group identifier and its owning profile."""
        return (bytes(DatagramHeader.WHOIS_GROUP_ID)
                + ts_to_bytes(self.ts)
                + self.__profile_pub_key.public_bytes_raw
                + self.__group_id.raw_bytes)

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramWhoisGroupID':
        """Parse one exact profile-scoped group identifier."""
        if len(datagram_bytes) != WHOIS_GROUP_ID_PAYLOAD_LENGTH:
            raise ValidationError('Group-ID whois datagram had an invalid length.')
        profile_id_bytes, group_id_bytes = separate_header(datagram_bytes, WHOIS_PROFILE_ID_LENGTH)

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_id_bytes))
        return cls(GroupID(group_id_bytes), timestamp, profile_pub_key)
