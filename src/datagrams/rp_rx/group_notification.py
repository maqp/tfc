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

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength, SettingLimitsInt
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.strings import separate_headers, split_byte_string
from src.datagrams.datagram import Datagram


KEY_LENGTH                        = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
GROUP_NOTIFICATION_PAYLOAD_LENGTH = 2 * KEY_LENGTH + FieldLength.GROUP_ID
GROUP_NOTIFICATION_PAYLOAD_MAX    = (GROUP_NOTIFICATION_PAYLOAD_LENGTH
                                     + SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX * KEY_LENGTH)


@dataclass(frozen=True, slots=True)
class DatagramReceiverGroupNotification(Datagram):
    """Carry a contact's group announcement into the owning Receiver profile."""
    HEADER      : ClassVar[DatagramHeader]
    HAS_MEMBERS : ClassVar[bool] = False

    group_id        : GroupID
    profile_pub_key : OnionPublicKeyProfile
    actor           : OnionPublicKeyContact
    timestamp       : datetime
    members         : tuple[OnionPublicKeyContact, ...] = ()

    @property
    def ts(self) -> datetime:
        """Return the Relay's receipt timestamp for the announcement."""
        return self.timestamp

    def __post_init__(self) -> None:
        """Require a bounded member list for add and remove notifications."""
        if bool(self.members) != self.HAS_MEMBERS or len(self.members) > SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX:
            raise ValidationError('Invalid group notification member count.')

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the profile, group, actor and any changed members."""
        member_bytes = b''.join(member.public_bytes_raw for member in self.members)
        return (bytes(self.HEADER)
                + ts_to_bytes(self.ts)
                + self.profile_pub_key.public_bytes_raw
                + self.group_id.raw_bytes
                + self.actor.public_bytes_raw
                + member_bytes)

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse exact public-key fields and a bounded member list."""
        payload_length = len(datagram_bytes)
        member_length  = payload_length - GROUP_NOTIFICATION_PAYLOAD_LENGTH
        if (member_length < 0 or member_length % KEY_LENGTH
                or payload_length > GROUP_NOTIFICATION_PAYLOAD_MAX
                or bool(member_length) != cls.HAS_MEMBERS):
            raise ValidationError('Invalid group notification payload length.')

        profile_bytes, group_bytes, actor_bytes, member_bytes = separate_headers(
            datagram_bytes, [KEY_LENGTH, FieldLength.GROUP_ID, KEY_LENGTH])

        profile = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
        group   = GroupID(group_bytes)
        actor   = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(actor_bytes))
        members = tuple(OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(key_bytes))
                        for key_bytes in split_byte_string(member_bytes, KEY_LENGTH))
        return cls(group, profile, actor, timestamp, members)


class DatagramReceiverNotifyGroupJoin(DatagramReceiverGroupNotification):
    """Announce that a contact joined a group."""
    __slots__        = ()
    HEADER           = DatagramHeader.NOTIFY_GROUP_JOIN
    DATAGRAM_TYPE_HR = DatagramTypeHR.GROUP_JOIN


class DatagramReceiverNotifyGroupExit(DatagramReceiverGroupNotification):
    """Announce that a contact left a group."""
    __slots__        = ()
    HEADER           = DatagramHeader.NOTIFY_GROUP_EXIT
    DATAGRAM_TYPE_HR = DatagramTypeHR.GROUP_EXIT


class DatagramReceiverNotifyGroupAddMember(DatagramReceiverGroupNotification):
    """Announce the members a contact added to a group."""
    __slots__        = ()
    HEADER           = DatagramHeader.NOTIFY_GROUP_ADD_MEMBER
    DATAGRAM_TYPE_HR = DatagramTypeHR.GROUP_ADD_MEMBER
    HAS_MEMBERS      = True


class DatagramReceiverNotifyGroupRemMember(DatagramReceiverGroupNotification):
    """Announce the members a contact removed from a group."""
    __slots__        = ()
    HEADER           = DatagramHeader.NOTIFY_GROUP_REM_MEMBER
    DATAGRAM_TYPE_HR = DatagramTypeHR.GROUP_REM_MEMBER
    HAS_MEMBERS      = True


GROUP_NOTIFICATION_TYPES: Mapping[bytes, type[DatagramReceiverGroupNotification]] = {
    bytes(notification.HEADER): notification
    for notification in (DatagramReceiverNotifyGroupJoin,
                         DatagramReceiverNotifyGroupExit,
                         DatagramReceiverNotifyGroupAddMember,
                         DatagramReceiverNotifyGroupRemMember)
}
