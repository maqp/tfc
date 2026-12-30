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
from typing import Optional as O, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.profile import PROFILE_REPLICA_RECORD_LENGTH, ProfileReplica
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, SettingLimitsInt
from src.common.utils.encoding import bytes_to_int
from src.common.utils.strings import separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes
from src.database.rekeying import profile_database_update

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_profiles import ProfileDirectory

PROFILE_SNAPSHOT_COUNT_LENGTH  = FieldLength.ENCODED_INTEGER
PROFILE_ID_LENGTH              = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
PROFILE_SNAPSHOT_HEADER_LENGTH = PROFILE_SNAPSHOT_COUNT_LENGTH + PROFILE_ID_LENGTH
MAX_PROFILE_SNAPSHOT_RECORDS   = SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX
PROFILE_RENAME_UNUSED_ORDER    = 0


@dataclass(frozen=True, slots=True)
class ParsedProfileSnapshot:
    """Validated complete Receiver profile directory and active selection."""

    profiles               : tuple[ProfileReplica, ...]
    active_profile_pub_key : OnionPublicKeyProfile

    def __post_init__(self) -> None:
        """Check record types, unique IDs and names, order, and active profile."""
        if not isinstance(self.profiles, tuple):
            raise ValidationError('Profile snapshot records must be a tuple.')
        if not 1 <= len(self.profiles) <= MAX_PROFILE_SNAPSHOT_RECORDS:
            raise ValidationError('Profile snapshot count is invalid.')
        if not all(isinstance(profile, ProfileReplica) for profile in self.profiles):
            raise ValidationError('Profile snapshot contained an invalid record.')
        if not isinstance(self.active_profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Profile snapshot had an invalid active OnionPublicKeyProfile.')

        profile_pub_keys = tuple(profile.profile_pub_key for profile in self.profiles)
        if len(set(profile_pub_keys)) != len(profile_pub_keys):
            raise ValidationError('Profile snapshot contained duplicate IDs.')
        if len({profile.name.casefold() for profile in self.profiles}) != len(self.profiles):
            raise ValidationError('Profile snapshot contained duplicate names.')
        if {profile.order_no for profile in self.profiles} != set(range(len(self.profiles))):
            raise ValidationError('Profile snapshot ordering is invalid.')
        if self.active_profile_pub_key not in profile_pub_keys:
            raise ValidationError('Profile snapshot active ID is absent.')


def parse_profile_snapshot(payload: bytes) -> ParsedProfileSnapshot:
    """Parse one exact, bounded snapshot from authenticated command bytes."""
    # Require the fixed header and at least one complete profile before slicing.
    validate_bytes(payload,
                   min_length=PROFILE_SNAPSHOT_HEADER_LENGTH + PROFILE_REPLICA_RECORD_LENGTH)
    count_bytes, active_bytes, records = separate_headers(
        payload,
        [PROFILE_SNAPSHOT_COUNT_LENGTH,
         PROFILE_ID_LENGTH])

    # Bound the declared count before using it to frame the variable record section.
    count = bytes_to_int(count_bytes)
    if not 1 <= count <= MAX_PROFILE_SNAPSHOT_RECORDS:
        raise ValidationError('Profile snapshot count is invalid.')
    validate_bytes(records, is_length=count * PROFILE_REPLICA_RECORD_LENGTH)

    # Decode the Receiver's public records before checking the complete snapshot.
    profiles = tuple(ProfileReplica.deserialize(record)
                     for record in split_byte_string(records, PROFILE_REPLICA_RECORD_LENGTH))
    return ParsedProfileSnapshot(profiles, OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(active_bytes)))


def parse_profile_create(payload: bytes) -> ProfileReplica:
    """Parse one exact Receiver-safe profile creation record."""
    return ProfileReplica.deserialize(payload)


def parse_profile_rename(payload: bytes) -> ProfileReplica:
    """Parse one exact profile rename record and reject spare fields."""
    profile = ProfileReplica.deserialize(payload)
    if profile.order_no != PROFILE_RENAME_UNUSED_ORDER:
        raise ValidationError('Profile rename command had a non-zero unused order.')
    if profile.order_no_pinned != PROFILE_RENAME_UNUSED_ORDER:
        raise ValidationError('Profile rename command had a non-zero unused pinned order.')
    return profile


def parse_profile_id(payload: bytes) -> OnionPublicKeyProfile:
    """Parse one exact public profile identifier."""
    validate_bytes(payload, is_length=PROFILE_ID_LENGTH)
    return OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(payload))


def profile_snapshot(ser_cmd      : 'SerializedCommand',
                     profiles     : 'ProfileDirectory',
                     contact_list : O['ContactList'] = None,
                     group_list   : O['GroupList']   = None,
                     key_store    : O['KeyStore']    = None,
                     ) -> None:
    """Replace the Receiver profile directory with an authenticated snapshot."""
    try:
        snapshot = parse_profile_snapshot(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid profile snapshot command.') from exc

    with profile_database_update(profiles, contact_list, group_list, key_store):
        profiles.apply_snapshot(snapshot.profiles, snapshot.active_profile_pub_key)
        if contact_list is not None:
            contact_list.store_contacts()
        if group_list is not None:
            group_list.store_groups()
        if key_store is not None:
            key_store.update_profiles(tuple(profiles.profile_pub_keys()))


def profile_create(ser_cmd      : 'SerializedCommand',
                   profiles     : 'ProfileDirectory',
                   contact_list : O['ContactList'] = None,
                   group_list   : O['GroupList']   = None,
                   key_store    : O['KeyStore']    = None,
                   ) -> None:
    """Add a ProfileReplica object received from Transmitter."""
    try:
        profile = parse_profile_create(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid profile creation command.') from exc

    with profile_database_update(profiles, contact_list, group_list, key_store):
        profiles.add_profile(profile)
        if contact_list is not None: contact_list.store_contacts()
        if group_list   is not None: group_list.store_groups()
        if key_store    is not None: key_store.update_profiles(tuple(profiles.profile_pub_keys()))


def profile_rename(ser_cmd  : 'SerializedCommand',
                   profiles : 'ProfileDirectory',
                   ) -> None:
    """Rename the profile specified by an authenticated Transmitter command."""
    try:
        profile = parse_profile_rename(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid profile rename command.') from exc

    profiles.rename_profile(profile.profile_pub_key, profile.name, profile.generation)


def profile_delete(ser_cmd      : 'SerializedCommand',
                   profiles     : 'ProfileDirectory',
                   contact_list : O['ContactList'] = None,
                   group_list   : O['GroupList']   = None,
                   key_store    : O['KeyStore']    = None,
                   ) -> None:
    """Remove the profile specified by an authenticated Transmitter command."""
    try:
        profile_pub_key = parse_profile_id(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid profile deletion command.') from exc

    with profile_database_update(profiles, contact_list, group_list, key_store):
        profiles.remove_profile(profile_pub_key)
        if contact_list is not None: contact_list.store_contacts()
        if group_list   is not None: group_list.store_groups()
        if key_store    is not None: key_store.update_profiles(tuple(profiles.profile_pub_keys()))


def profile_select(ser_cmd  : 'SerializedCommand',
                   profiles : 'ProfileDirectory',
                   queues   : 'O[RxQueue]' = None,
                   ) -> None:
    """Select the profile specified by an authenticated Transmitter command."""
    try:
        profile_pub_key = parse_profile_id(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid profile selection command.') from exc

    profiles.select_profile(profile_pub_key)
    if queues is not None:
        queues.receiver_profile_selection.put(profile_pub_key.public_bytes_raw)
