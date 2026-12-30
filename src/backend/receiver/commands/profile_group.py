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

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, Separator
from src.common.utils.validators import validate_bytes

PROFILE_GROUP_PREFIX_LENGTH = (CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
                               + FieldLength.GROUP_ID)
ONION_ADDRESS_LENGTH = FieldLength.ONION_ADDRESS


@dataclass(frozen=True, slots=True)
class ParsedGroupCreatePayload:
    """Validated profile, group name, ID, and members for a creation command."""
    profile_pub_key : OnionPublicKeyProfile
    group_id        : GroupID
    group_name      : GroupName
    members         : tuple[OnionPublicKeyContact, ...]


@dataclass(frozen=True, slots=True)
class ParsedGroupMembersPayload:
    """Validated profile, group ID, and members for a membership command."""
    profile_pub_key : OnionPublicKeyProfile
    group_id        : GroupID
    members         : tuple[OnionPublicKeyContact, ...]


@dataclass(frozen=True, slots=True)
class ParsedGroupRenamePayload:
    """Validated profile, group ID, and new name for a rename command."""
    profile_pub_key : OnionPublicKeyProfile
    group_id        : GroupID
    group_name      : GroupName


def parse_group_identity_payload(payload: bytes) -> tuple[OnionPublicKeyProfile, GroupID]:
    """Parse the profile public key and group ID addressed by a command."""
    profile_pub_key, group_id, remainder = _parse_group_identity_prefix(payload)
    if remainder:
        raise ValidationError('Trailing profile group command data.')
    return profile_pub_key, group_id


def parse_group_create_payload(payload: bytes) -> ParsedGroupCreatePayload:
    """Parse one complete group-creation payload."""
    profile_pub_key, group_id, fields = _parse_group_identity_prefix(payload)
    try:
        name_bytes, member_bytes = fields.split(bytes(Separator.US_BYTE), 1)
    except ValueError as exc:
        raise ValidationError('Group creation payload had no field separator.') from exc

    return ParsedGroupCreatePayload(profile_pub_key,
                                    group_id,
                                    _parse_group_name(name_bytes),
                                    _parse_group_members(member_bytes))


def parse_group_add_payload(payload: bytes) -> ParsedGroupMembersPayload:
    """Parse one complete group-member addition payload."""
    return _parse_group_members_payload(payload)


def parse_group_remove_payload(payload: bytes) -> ParsedGroupMembersPayload:
    """Parse one complete group-member removal payload."""
    return _parse_group_members_payload(payload)


def parse_group_rename_payload(payload: bytes) -> ParsedGroupRenamePayload:
    """Parse one complete group-rename payload."""
    profile_pub_key, group_id, name_bytes = _parse_group_identity_prefix(payload)
    return ParsedGroupRenamePayload(profile_pub_key, group_id, _parse_group_name(name_bytes))


def _parse_group_members_payload(payload: bytes) -> ParsedGroupMembersPayload:
    """Parse the common identity-and-members command shape."""
    profile_pub_key, group_id, member_bytes = _parse_group_identity_prefix(payload)
    return ParsedGroupMembersPayload(profile_pub_key, group_id, _parse_group_members(member_bytes))


def _parse_group_identity_prefix(payload: bytes) -> tuple[OnionPublicKeyProfile, GroupID, bytes]:
    """Parse and remove the private framing prefix shared by group commands."""
    validate_bytes(payload, min_length=PROFILE_GROUP_PREFIX_LENGTH)
    identity_bytes   = payload[:PROFILE_GROUP_PREFIX_LENGTH]
    profile_key_size = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
    profile_pub_key  = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(identity_bytes[:profile_key_size]))
    group_id         = GroupID(identity_bytes[profile_key_size:])
    return profile_pub_key, group_id, payload[PROFILE_GROUP_PREFIX_LENGTH:]


def _parse_group_name(name_bytes: bytes) -> GroupName:
    """Decode and validate a UTF-8 group name."""
    validate_bytes(name_bytes)
    try:
        name = name_bytes.decode()
    except UnicodeError as exc:
        raise ValidationError('Group command name was not valid UTF-8.') from exc
    if (len(name) >= CryptoVarLength.PADDING
            or not name.isprintable()
            or bytes(Separator.US_BYTE) in name_bytes):
        raise ValidationError('Group command name was too long, non-printable, or contained a separator.')
    return GroupName(name)


def _parse_group_members(member_bytes: bytes) -> tuple[OnionPublicKeyContact, ...]:
    """Parse a complete sequence of fixed-length Onion Addresses."""
    validate_bytes(member_bytes,
                   empty_allowed=True,
                   len_is_mul_of=ONION_ADDRESS_LENGTH)

    encoded_addresses = tuple(member_bytes[offset:offset + ONION_ADDRESS_LENGTH]
                              for offset in range(0, len(member_bytes), ONION_ADDRESS_LENGTH))
    if len(set(encoded_addresses)) != len(encoded_addresses):
        raise ValidationError('Group command contained duplicate member identities.')

    members: list[OnionPublicKeyContact] = []
    for encoded_address in encoded_addresses:
        try:
            member = OnionPublicKeyContact.from_onion_address_bytes(encoded_address)
        except (CheckInputError, UnicodeError, ValidationError, ValueError) as exc:
            raise ValidationError('Group command contained an invalid Onion Address.') from exc
        members.append(member)
    return tuple(members)
