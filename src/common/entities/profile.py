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
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KeyLength
from src.common.types_custom import IntOrderNo, IntOrderNoPinned
from src.common.utils.encoding import bool_to_bytes, bytes_to_bool, bytes_to_int, int_to_bytes, padded_bytes_to_str, str_to_padded_bytes
from src.common.utils.strings import separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes

WEEKDAY_COUNT           = 7
MINUTES_PER_DAY         = 24 * 60
SCHEDULE_MINUTE_BYTES   = 2
SCHEDULE_ROW_LENGTH     = 1 + 2 * SCHEDULE_MINUTE_BYTES
WEEKLY_SCHEDULE_LENGTH  = WEEKDAY_COUNT * SCHEDULE_ROW_LENGTH
MAX_PROFILE_NAME_CHARS  = 64
MAX_TIMEZONE_NAME_CHARS = 128

PROFILE_RECORD_LENGTH = (KeyLength.ONION_SERVICE_PRIVATE_KEY
                         + 2 * FieldLength.PADDED_UTF32_STR
                         + 2 * FieldLength.ENCODED_BOOLEAN
                         + WEEKLY_SCHEDULE_LENGTH
                         + 4 * FieldLength.ENCODED_INTEGER)

PROFILE_REPLICA_RECORD_LENGTH = (CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
                                 + FieldLength.PADDED_UTF32_STR
                                 + 3 * FieldLength.ENCODED_INTEGER)


@dataclass(frozen=True, slots=True)
class ProfileScheduleRow:
    """One local weekday's desired Onion Service interval."""

    enabled      : bool = False
    start_minute : int  = 0
    stop_minute  : int  = 0

    def __post_init__(self) -> None:
        """Validate the schedule interval after dataclass initialization."""
        if not isinstance(self.enabled, bool):
            raise ValidationError('Profile schedule enabled value must be boolean.')
        for field_name, minute in (('start', self.start_minute), ('stop', self.stop_minute)):
            if not isinstance(minute, int) or isinstance(minute, bool):
                raise ValidationError(f'Profile schedule {field_name} minute must be an integer.')
            if not 0 <= minute < MINUTES_PER_DAY:
                raise ValidationError(f'Profile schedule {field_name} minute is outside one day.')

    @property
    def is_overnight(self) -> bool:
        """Return True when the interval ends on the following weekday."""
        return self.enabled and self.start_minute > self.stop_minute

    def serialize(self) -> bytes:
        """Serialize one row into a fixed five-byte record."""
        return (bool_to_bytes(self.enabled)
                + self.start_minute.to_bytes(SCHEDULE_MINUTE_BYTES)
                + self.stop_minute.to_bytes(SCHEDULE_MINUTE_BYTES))

    @classmethod
    def deserialize(cls, serialized: bytes) -> 'ProfileScheduleRow':
        """Parse one fixed-length weekday row."""
        validate_bytes(serialized, is_length=SCHEDULE_ROW_LENGTH)
        return cls(bytes_to_bool(serialized[:1]),
                   int.from_bytes(serialized[1:3]),
                   int.from_bytes(serialized[3:5]))


def disabled_weekly_schedule() -> tuple[ProfileScheduleRow, ...]:
    """Return seven disabled schedule rows in Monday-first order."""
    return tuple(ProfileScheduleRow() for _ in range(WEEKDAY_COUNT))


def validate_profile_timezone(timezone_name: str) -> str:
    """Validate and return one IANA timezone identifier."""
    if (not isinstance(timezone_name, str)
            or not timezone_name
            or len(timezone_name) > MAX_TIMEZONE_NAME_CHARS):
        raise ValidationError('Profile timezone name is invalid.')
    try:
        ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError as exc:
        raise ValidationError(f'Unknown profile timezone {timezone_name}.') from exc
    return timezone_name


def weekly_schedule_online_at(schedule      : tuple[ProfileScheduleRow, ...],
                              timezone_name : str,
                              timestamp     : datetime,
                              ) -> bool:
    """Evaluate a validated Monday-first schedule in its configured timezone."""
    if timestamp.tzinfo is None:
        raise ValidationError('Profile schedule evaluation requires an aware datetime.')
    if len(schedule) != WEEKDAY_COUNT or not all(isinstance(row, ProfileScheduleRow) for row in schedule):
        raise ValidationError('Profile schedule must contain seven weekday rows.')
    local   = timestamp.astimezone(ZoneInfo(validate_profile_timezone(timezone_name)))
    weekday = local.weekday()
    minute  = local.hour * 60 + local.minute
    row     = schedule[weekday]

    if row.enabled and row.start_minute != row.stop_minute:
        if row.start_minute < row.stop_minute:
            if row.start_minute <= minute < row.stop_minute:
                return True
        elif minute >= row.start_minute:
            return True

    previous = schedule[(weekday - 1) % WEEKDAY_COUNT]
    return previous.is_overnight and minute < previous.stop_minute


@dataclass(slots=True)
class Profile:
    """Trusted profile settings and Source-owned Onion Service key material."""

    name                  : str
    onion_private_key     : OnionServicePrivateKey
    desired_online        : bool = False
    bring_online_on_login : bool = True
    timezone_name         : str = 'UTC'
    schedule              : tuple[ProfileScheduleRow, ...] = disabled_weekly_schedule()
    created_at            : int = 0
    order_no              : IntOrderNo = IntOrderNo(0)
    generation            : int = 0
    order_no_pinned       : IntOrderNoPinned = IntOrderNoPinned(0)

    def __post_init__(self) -> None:
        """Validate the profile fields and trim the profile name."""
        self.name = self.validate_name(self.name)
        if not isinstance(self.onion_private_key, OnionServicePrivateKey):
            raise ValidationError('Profile Onion Service private key had an invalid type.')
        if not isinstance(self.desired_online, bool) or not isinstance(self.bring_online_on_login, bool):
            raise ValidationError('Profile online settings must be boolean.')
        self.timezone_name = self.validate_timezone(self.timezone_name)
        if not isinstance(self.schedule, tuple) or len(self.schedule) != WEEKDAY_COUNT:
            raise ValidationError('Profile schedule must contain seven weekday rows.')
        if not all(isinstance(row, ProfileScheduleRow) for row in self.schedule):
            raise ValidationError('Profile schedule contained an invalid row.')
        for field_name, value in (('creation time', self.created_at),
                                  ('order', self.order_no),
                                  ('generation', self.generation),
                                  ('pinned order', self.order_no_pinned)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValidationError(f'Profile {field_name} must be a non-negative integer.')

    @staticmethod
    def validate_name(name: str) -> str:
        """Validate the profile name."""
        if not isinstance(name, str):
            raise ValidationError('Profile name must be text.')
        trimmed_name = name.strip()
        if not trimmed_name or len(trimmed_name) > MAX_PROFILE_NAME_CHARS or not trimmed_name.isprintable():
            raise ValidationError('Profile name is empty, too long, or contains control characters.')
        return trimmed_name

    @staticmethod
    def validate_timezone(timezone_name: str) -> str:
        """Validate the profile's timezone."""
        return validate_profile_timezone(timezone_name)

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the stable ID derived from this profile's Onion key."""
        return OnionPublicKeyProfile.from_private_key(self.onion_private_key)

    @property
    def onion_address(self) -> str:
        """Return the profile's public TFC address."""
        return self.profile_pub_key.onion_address

    def scheduled_online_at(self, timestamp: datetime) -> bool:
        """Evaluate the weekly schedule in the profile's IANA timezone."""
        return weekly_schedule_online_at(self.schedule, self.timezone_name, timestamp)

    def serialize(self) -> bytes:
        """Serialize a profile as one fixed-length record."""
        schedule_bytes = b''.join(row.serialize() for row in self.schedule)
        serialized     = (self.onion_private_key.raw_private_bytes
                          + str_to_padded_bytes(self.name)
                          + str_to_padded_bytes(self.timezone_name)
                          + bool_to_bytes(self.desired_online)
                          + bool_to_bytes(self.bring_online_on_login)
                          + schedule_bytes
                          + int_to_bytes(self.created_at)
                          + int_to_bytes(self.order_no)
                          + int_to_bytes(self.generation)
                          + int_to_bytes(self.order_no_pinned))
        validate_bytes(serialized, is_length=PROFILE_RECORD_LENGTH)
        return serialized

    @classmethod
    def deserialize(cls, serialized: bytes) -> 'Profile':
        """Parse and validate one fixed-length profile record."""
        validate_bytes(serialized, is_length=PROFILE_RECORD_LENGTH)
        fields = separate_headers(serialized,
                                  [KeyLength.ONION_SERVICE_PRIVATE_KEY,
                                   FieldLength.PADDED_UTF32_STR,
                                   FieldLength.PADDED_UTF32_STR,
                                   FieldLength.ENCODED_BOOLEAN,
                                   FieldLength.ENCODED_BOOLEAN,
                                   WEEKLY_SCHEDULE_LENGTH,
                                   FieldLength.ENCODED_INTEGER,
                                   FieldLength.ENCODED_INTEGER,
                                   FieldLength.ENCODED_INTEGER])
        (onion_key_bytes, name_bytes, timezone_bytes,
         desired_bytes, login_bytes, schedule_bytes, created_bytes, order_bytes,
         generation_bytes, pinned_order_bytes) = fields

        rows = tuple(ProfileScheduleRow.deserialize(row)
                     for row in split_byte_string(schedule_bytes, SCHEDULE_ROW_LENGTH))
        return cls(name                  = padded_bytes_to_str(name_bytes),
                   onion_private_key     = OnionServicePrivateKey(onion_key_bytes),
                   desired_online        = bytes_to_bool(desired_bytes),
                   bring_online_on_login = bytes_to_bool(login_bytes),
                   timezone_name         = padded_bytes_to_str(timezone_bytes),
                   schedule              = rows,
                   created_at            = bytes_to_int(created_bytes),
                   order_no              = IntOrderNo(bytes_to_int(order_bytes)),
                   generation            = bytes_to_int(generation_bytes),
                   order_no_pinned       = IntOrderNoPinned(bytes_to_int(pinned_order_bytes)))


@dataclass(frozen=True, slots=True)
class ProfileReplica:
    """Receiver-safe trusted profile metadata without Source/Relay secrets."""

    profile_pub_key : OnionPublicKeyProfile
    name            : str
    order_no        : IntOrderNo
    generation      : int
    order_no_pinned : IntOrderNoPinned = IntOrderNoPinned(0)

    def __post_init__(self) -> None:
        """Validate the replica fields and trim the profile name."""
        if not isinstance(self.profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Profile replica had an invalid OnionPublicKeyProfile.')
        object.__setattr__(self, 'name', Profile.validate_name(self.name))
        for field_name, value in (('order', self.order_no),
                                  ('generation', self.generation),
                                  ('pinned order', self.order_no_pinned)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValidationError(f'Profile replica {field_name} must be a non-negative integer.')

    @property
    def onion_address(self) -> str:
        """Return the replicated public TFC address."""
        return self.profile_pub_key.onion_address

    def serialize(self) -> bytes:
        """Serialize public trusted metadata as one fixed-length record."""
        serialized = (self.profile_pub_key.public_bytes_raw
                      + str_to_padded_bytes(self.name)
                      + int_to_bytes(self.order_no)
                      + int_to_bytes(self.generation)
                      + int_to_bytes(self.order_no_pinned))
        validate_bytes(serialized, is_length=PROFILE_REPLICA_RECORD_LENGTH)
        return serialized

    @classmethod
    def deserialize(cls, serialized: bytes) -> 'ProfileReplica':
        """Parse one fixed-length Receiver profile record."""
        validate_bytes(serialized, is_length=PROFILE_REPLICA_RECORD_LENGTH)

        profile_pub_key, name, order, generation, pinned_order \
            = separate_headers(serialized, header_length_list=[CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                                                               FieldLength.PADDED_UTF32_STR,
                                                               FieldLength.ENCODED_INTEGER,
                                                               FieldLength.ENCODED_INTEGER])
        try:
            profile_name = padded_bytes_to_str(name)
        except UnicodeError as exc:
            raise ValidationError('Profile replica name was not valid UTF-32.') from exc

        profile = cls(OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_pub_key)),
                      profile_name,
                      IntOrderNo(bytes_to_int(order)),
                      bytes_to_int(generation),
                      IntOrderNoPinned(bytes_to_int(pinned_order)))
        if profile.serialize() != serialized:
            raise ValidationError('Profile replica did not match the stored binary format.')
        return profile

    @classmethod
    def from_profile(cls, profile: Profile) -> 'ProfileReplica':
        """Strip a Source profile down to fields safe for encrypted replication."""
        return cls(profile.profile_pub_key, profile.name, profile.order_no, profile.generation, profile.order_no_pinned)
