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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, Separator


def serialize_group_identity_payload(profile_pub_key : OnionPublicKeyProfile,
                                     group_id        : GroupID,
                                     ) -> bytes:
    """Serialize the profile public key and group ID addressed by a command."""
    return _serialize_group_identity(profile_pub_key, group_id)


def serialize_group_create_payload(profile_pub_key : OnionPublicKeyProfile,
                                   group_id        : GroupID,
                                   group_name      : GroupName,
                                   members         : Sequence[OnionPublicKeyContact],
                                   ) -> bytes:
    """Serialize a complete Receiver group-creation payload."""
    name_bytes = _serialize_group_name(group_name)
    return (_serialize_group_identity(profile_pub_key, group_id)
            + name_bytes
            + bytes(Separator.US_BYTE)
            + _serialize_group_members(members))


def serialize_group_add_payload(profile_pub_key : OnionPublicKeyProfile,
                                group_id        : GroupID,
                                members         : Sequence[OnionPublicKeyContact],
                                ) -> bytes:
    """Serialize a complete Receiver group-member addition payload."""
    return _serialize_group_members_payload(profile_pub_key, group_id, members)


def serialize_group_remove_payload(profile_pub_key : OnionPublicKeyProfile,
                                   group_id        : GroupID,
                                   members         : Sequence[OnionPublicKeyContact],
                                   ) -> bytes:
    """Serialize a complete Receiver group-member removal payload."""
    return _serialize_group_members_payload(profile_pub_key, group_id, members)


def serialize_group_rename_payload(profile_pub_key : OnionPublicKeyProfile,
                                   group_id        : GroupID,
                                   group_name      : GroupName,
                                   ) -> bytes:
    """Serialize a complete Receiver group-rename payload."""
    return _serialize_group_identity(profile_pub_key, group_id) + _serialize_group_name(group_name)


def _serialize_group_members_payload(profile_pub_key : OnionPublicKeyProfile,
                                     group_id        : GroupID,
                                     members         : Sequence[OnionPublicKeyContact],
                                     ) -> bytes:
    """Serialize the common identity-and-members command shape."""
    return _serialize_group_identity(profile_pub_key, group_id) + _serialize_group_members(members)


def _serialize_group_identity(profile_pub_key : OnionPublicKeyProfile,
                              group_id        : GroupID,
                              ) -> bytes:
    """Serialize the private framing prefix shared by profile/group commands."""
    if not isinstance(profile_pub_key, OnionPublicKeyProfile):
        raise ValidationError('Group command payload requires an OnionPublicKeyProfile.')
    if not isinstance(group_id, GroupID):
        raise ValidationError('Group command payload requires a GroupID.')

    return profile_pub_key.public_bytes_raw + group_id.raw_bytes


def _serialize_group_name(group_name: GroupName) -> bytes:
    """Validate the group name and encode it as UTF-8."""
    if not isinstance(group_name, GroupName) or not isinstance(group_name.value, str):
        raise ValidationError('Group command payload requires a GroupName.')

    if (not group_name.value
            or len(group_name.value) >= CryptoVarLength.PADDING
            or not group_name.value.isprintable()):
        raise ValidationError('Group command name must be non-empty, printable, and fit its command field.')

    name_bytes = group_name.value.encode()

    if bytes(Separator.US_BYTE) in name_bytes:
        raise ValidationError('Group command name contained the field separator.')

    return name_bytes


def _serialize_group_members(members: Sequence[OnionPublicKeyContact]) -> bytes:
    """Serialize a checked sequence of public contact identities."""
    if not isinstance(members, Sequence) or isinstance(members, (bytes, bytearray, memoryview, str)):
        raise ValidationError('Group command members must be a sequence.')

    if not all(isinstance(member, OnionPublicKeyContact) for member in members):
        raise ValidationError('Group command contained an invalid member identity.')

    serialized_members = tuple(member.serialize() for member in members)

    if len(set(serialized_members)) != len(serialized_members):
        raise ValidationError('Group command contained duplicate member identities.')

    return b''.join(serialized_members)
