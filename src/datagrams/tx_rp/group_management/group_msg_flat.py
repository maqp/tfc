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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength
from src.common.utils.strings import separate_header, split_byte_string
from src.common.utils.validators import validate_bytes
from src.datagrams.tx_rp.group_management.group_msg import DatagramGroupMessage


class DatagramGroupMessageFlat(DatagramGroupMessage):
    """Flat group management messages.

    These have single list of group members as context, and are shared by
        * Group creation messages,
        * Group join messages, and
        * Group exit messages
    """

    GROUP_DATAGRAM_HEADER : DatagramHeader

    def __init__(self,
                 group_id        : GroupID,
                 members         : list[OnionPublicKeyContact],
                 recipient       : O[OnionPublicKeyContact] = None,
                 timestamp       : O[datetime]              = None,
                 profile_pub_key : O[OnionPublicKeyProfile] = None,
                 ) -> None:
        """Create new DatagramGroupMessageFlat object."""
        super().__init__(group_id, members, recipient, timestamp=timestamp, profile_pub_key=profile_pub_key)

    def to_txp_rep_bytes(self) -> bytes:
        """Return the multicasting datagram serialized to bytes."""
        profile_pub_key = self.profile_pub_key
        if profile_pub_key is None:
            raise ValidationError('Group-management datagram had no profile key.')

        return (self.GROUP_DATAGRAM_HEADER.value
                + profile_pub_key.public_bytes_raw
                + self.group_id_bytes
                + self.serialized_members_all)

    @staticmethod
    def bytes_to_group_and_members(datagram_bytes: bytes) -> tuple[OnionPublicKeyProfile, GroupID, list[OnionPublicKeyContact]]:
        """Parse a flat Transmitter group payload into its group ID and complete member list."""
        profile_end = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        base_length = profile_end + FieldLength.GROUP_ID
        validate_bytes(datagram_bytes, min_length=base_length)
        validate_bytes(datagram_bytes[base_length:],
                       empty_allowed=True,
                       len_is_mul_of=FieldLength.ONION_ADDRESS)

        profile_pub_key = OnionPublicKeyProfile(
            Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_end]))
        datagram_bytes = datagram_bytes[profile_end:]

        group_id_bytes, member_onion_addr_bytes = separate_header(datagram_bytes, FieldLength.GROUP_ID)

        group_id = GroupID(group_id_bytes)
        validate_bytes(member_onion_addr_bytes, empty_allowed=True, len_is_mul_of=FieldLength.ONION_ADDRESS)

        member_addr_enc = split_byte_string(member_onion_addr_bytes, FieldLength.ONION_ADDRESS)
        members         = [OnionPublicKeyContact.from_onion_address_bytes(addr_bytes) for addr_bytes in member_addr_enc]
        return profile_pub_key, group_id, members

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> list[Self]:
        """Parse the group message datagram from Transmitter Program's multi-casted bytes."""
        profile_pub_key, group_id, members = cls.bytes_to_group_and_members(datagram_bytes)

        datagrams = []
        for recipient in members:
            other_group_members = [m for m in members if m != recipient]
            datagrams.append(cls(group_id, other_group_members, recipient, timestamp, profile_pub_key))

        return datagrams

    def to_server_b85(self) -> bytes:
        """Return the per-recipient datagram serialized to bytes."""
        return self.GROUP_DATAGRAM_HEADER.value + base64.b85encode(self.group_id_bytes + self.serialized_members_other)

    @classmethod
    def from_server_b85(cls, timestamp: datetime, b85_data: bytes) -> Self:
        """Parse the group message datagram from contact's server bytes."""
        datagram_bytes                          = base64.b85decode(b85_data)
        group_id_bytes, member_onion_addr_bytes = separate_header(datagram_bytes, FieldLength.GROUP_ID)

        group_id        = GroupID(group_id_bytes)
        member_addr_enc = split_byte_string(member_onion_addr_bytes, FieldLength.ONION_ADDRESS)
        members         = [OnionPublicKeyContact.from_onion_address_bytes(addr_bytes) for addr_bytes in member_addr_enc]

        return cls(group_id, members, timestamp=timestamp)


# ┌─────────────┐
# │ Subclassing │
# └─────────────┘

class DatagramGroupInvite(DatagramGroupMessageFlat):
    """Announce a group invitation to each profile-scoped recipient."""
    GROUP_DATAGRAM_HEADER = DatagramHeader.GROUP_INVITE
    DATAGRAM_TYPE_HR      = DatagramTypeHR.GROUP_INVITE


class DatagramGroupJoin(DatagramGroupMessageFlat):
    """Announce a group join to each profile-scoped recipient."""
    GROUP_DATAGRAM_HEADER = DatagramHeader.GROUP_JOIN
    DATAGRAM_TYPE_HR      = DatagramTypeHR.GROUP_JOIN


class DatagramGroupExit(DatagramGroupMessageFlat):
    """Announce a group exit to each profile-scoped recipient."""
    GROUP_DATAGRAM_HEADER = DatagramHeader.GROUP_EXIT_GROUP
    DATAGRAM_TYPE_HR      = DatagramTypeHR.GROUP_EXIT
