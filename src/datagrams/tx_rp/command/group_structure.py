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

from collections.abc import Sequence
from datetime import datetime
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, FieldLength, RelayCommand, SettingLimitsInt
from src.common.utils.strings import separate_header, split_byte_string
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayGroupStructure(DatagramRelayCommand):
    """Local Relay command carrying one complete group member list."""

    def __init__(self,
                 group_id        : GroupID,
                 members         : Sequence[OnionPublicKeyContact],
                 profile_pub_key : OnionPublicKeyProfile,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Create a group-structure snapshot datagram."""
        if not isinstance(group_id, GroupID):
            raise ValidationError('Group-structure command had an invalid GroupID.')
        if (not isinstance(members, Sequence)
                or isinstance(members, (bytes, bytearray, memoryview, str))):
            raise ValidationError('Group-structure members must be a sequence.')

        member_tuple = tuple(members)

        if len(member_tuple) > SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX:
            raise ValidationError('Group-structure member count exceeded its bound.')
        if not all(isinstance(member, OnionPublicKeyContact) for member in member_tuple):
            raise ValidationError('Group-structure command had an invalid member.')
        if len(set(member_tuple)) != len(member_tuple):
            raise ValidationError('Group-structure command had duplicate members.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Group-structure command had an invalid timestamp.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Group-structure command had an invalid OnionPublicKeyProfile.')

        self.__group_id   = group_id
        self.__members    = member_tuple
        self._timestamp   = timestamp
        self.__profile_id = profile_pub_key

    @property
    def group_id(self) -> GroupID:
        """Return the group ID."""
        return self.__group_id

    @property
    def members(self) -> tuple[OnionPublicKeyContact, ...]:
        """Return the complete list of contact members in the group."""
        return self.__members

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the profile ID."""
        return self.__profile_id

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.GROUP_STRUCTURE
                + self.__profile_id.public_bytes_raw
                + self.__group_id.raw_bytes
                + b''.join(member.serialize() for member in self.__members))

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact profile-scoped group snapshot."""
        group_id_length  = FieldLength.GROUP_ID
        member_length    = FieldLength.ONION_ADDRESS
        profile_length   = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        group_max_length = (group_id_length
                            + SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX * member_length)

        validate_bytes(datagram_bytes,
                       label      = 'group_structure',
                       min_length = profile_length + group_id_length,
                       max_length = profile_length + group_max_length)

        if (len(datagram_bytes) - profile_length - group_id_length) % member_length != 0:
            raise ValidationError('Group-structure command had invalid framing.')

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_length]))
        datagram_bytes  = datagram_bytes[profile_length:]

        group_id_bytes, member_onion_addr_bytes = separate_header(datagram_bytes, group_id_length)

        group_id = GroupID(group_id_bytes)
        member_addr_enc = split_byte_string(member_onion_addr_bytes, member_length)
        try:
            members = tuple(OnionPublicKeyContact.from_onion_address_bytes(address)
                            for address in member_addr_enc)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Group-structure command contained an invalid Onion Address.') from exc

        return cls(group_id, members, profile_pub_key, timestamp)
