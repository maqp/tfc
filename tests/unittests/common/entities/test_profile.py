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

import unittest

from datetime import datetime, timezone

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.entities.profile import (
    disabled_weekly_schedule,
    Profile,
    PROFILE_RECORD_LENGTH,
    PROFILE_REPLICA_RECORD_LENGTH,
    ProfileReplica,
    ProfileScheduleRow,
    validate_profile_timezone,
    weekly_schedule_online_at,
)
from src.common.exceptions import ValidationError
from src.common.types_custom import IntOrderNo
from src.common.utils.encoding import bool_to_bytes, int_to_bytes, str_to_padded_bytes


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

def profile(**changes: object) -> Profile:
    """Build a valid profile with optional field overrides."""
    values: dict[str, object] = dict(name                  = 'Work',
                                     onion_private_key     = OnionServicePrivateKey(b'\x91' * 32),
                                     desired_online        = True,
                                     bring_online_on_login = False,
                                     timezone_name         = 'Europe/Helsinki',
                                     schedule              = disabled_weekly_schedule(),
                                     created_at            = 1_700_000_000,
                                     order_no              = IntOrderNo(2),
                                     generation            = 3)
    values.update(changes)
    return Profile(**values)  # type: ignore[arg-type]


class TestProfile(unittest.TestCase):
    """Test profile persistence, identity, and field validation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Serialization and Identity                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_record_round_trip_preserves_every_profile_field(self) -> None:
        """Serialize one fixed-size record without changing trusted profile data."""
        original = profile()
        serialized = original.serialize()
        restored   = Profile.deserialize(serialized)
        expected   = (original.onion_private_key.raw_private_bytes
                      + str_to_padded_bytes('Work')
                      + str_to_padded_bytes('Europe/Helsinki')
                      + bool_to_bytes(True)
                      + bool_to_bytes(False)
                      + b''.join(row.serialize() for row in disabled_weekly_schedule())
                      + int_to_bytes(1_700_000_000)
                      + int_to_bytes(2)
                      + int_to_bytes(3)
                      + bytes(8))

        self.assertEqual(serialized, expected)
        self.assertEqual(len(serialized), PROFILE_RECORD_LENGTH)
        self.assertEqual(restored.profile_pub_key, original.profile_pub_key)
        self.assertEqual(restored.onion_address, original.onion_address)
        self.assertEqual(restored.onion_private_key.raw_private_bytes, original.onion_private_key.raw_private_bytes)
        self.assertEqual(restored.name, original.name)
        self.assertEqual(restored.desired_online, original.desired_online)
        self.assertEqual(restored.bring_online_on_login, original.bring_online_on_login)
        self.assertEqual(restored.timezone_name, original.timezone_name)
        self.assertEqual(restored.schedule, original.schedule)
        self.assertEqual((restored.created_at, restored.order_no, restored.generation), (1_700_000_000, 2, 3))

    def test_independent_keys_produce_independent_profile_identity(self) -> None:
        """Derive distinct private and public identity for each profile key."""
        first  = profile()
        second = profile(name='Personal',
                         onion_private_key=OnionServicePrivateKey(b'\x93' * 32))

        self.assertNotEqual(first.profile_pub_key, second.profile_pub_key)
        self.assertNotEqual(first.onion_private_key.raw_private_bytes, second.onion_private_key.raw_private_bytes)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Schedule Evaluation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_daytime_schedule_has_inclusive_start_and_exclusive_stop(self) -> None:
        """Bring a profile online only inside its configured same-day interval."""
        rows = list(disabled_weekly_schedule())
        rows[0] = ProfileScheduleRow(True, 9 * 60, 17 * 60)
        scheduled_profile = profile(schedule=tuple(rows), timezone_name='UTC')

        for timestamp, expected in ((datetime(2026, 7, 6, 8, 59, tzinfo=timezone.utc), False),
                                    (datetime(2026, 7, 6, 9, tzinfo=timezone.utc), True),
                                    (datetime(2026, 7, 6, 16, 59, tzinfo=timezone.utc), True),
                                    (datetime(2026, 7, 6, 17, tzinfo=timezone.utc), False)):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(scheduled_profile.scheduled_online_at(timestamp), expected)

    def test_overnight_schedule_continues_on_the_following_day(self) -> None:
        """Use the preceding day's schedule row before its overnight stop time."""
        rows = list(disabled_weekly_schedule())
        rows[0] = ProfileScheduleRow(True, 22 * 60, 6 * 60)
        scheduled_profile = profile(schedule=tuple(rows), timezone_name='UTC')

        for timestamp, expected in ((datetime(2026, 7, 6, 23, tzinfo=timezone.utc), True),
                                    (datetime(2026, 7, 6, 20, tzinfo=timezone.utc), False),
                                    (datetime(2026, 7, 7, 5, 59, tzinfo=timezone.utc), True),
                                    (datetime(2026, 7, 7, 6, tzinfo=timezone.utc), False)):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(scheduled_profile.scheduled_online_at(timestamp), expected)

    def test_equal_schedule_times_leave_the_profile_offline(self) -> None:
        """Treat a zero-duration enabled interval as disabled."""
        rows = list(disabled_weekly_schedule())
        rows[0] = ProfileScheduleRow(True, 12 * 60, 12 * 60)

        self.assertFalse(profile(schedule=tuple(rows), timezone_name='UTC')
                         .scheduled_online_at(datetime(2026, 7, 6, 12, tzinfo=timezone.utc)))

    def test_schedule_row_serialization_preserves_minute_boundaries(self) -> None:
        """Encode and restore the first and last valid minutes without widening the record."""
        row        = ProfileScheduleRow(True, 0, 1439)
        serialized = row.serialize()

        self.assertEqual(serialized, b'\x01\x00\x00\x05\x9f')
        self.assertEqual(ProfileScheduleRow.deserialize(serialized), row)

    def test_schedule_uses_the_profile_timezone_across_dst(self) -> None:
        """Evaluate UTC instants using the profile's local civil time."""
        rows = list(disabled_weekly_schedule())
        rows[6] = ProfileScheduleRow(True, 9 * 60, 10 * 60)
        scheduled_profile = profile(schedule=tuple(rows), timezone_name='Europe/Helsinki')

        self.assertTrue(scheduled_profile.scheduled_online_at(datetime(2026, 3, 29, 6, 30, tzinfo=timezone.utc)))
        self.assertFalse(scheduled_profile.scheduled_online_at(datetime(2026, 3, 29, 7, 30, tzinfo=timezone.utc)))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Invalid Values                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_constructor_rejects_invalid_profile_fields(self) -> None:
        """Reject invalid external profile configuration at construction time."""
        cases = (({'name': ''}, 'Profile name is empty, too long, or contains control characters.'),
                 ({'name': 'x' * 65}, 'Profile name is empty, too long, or contains control characters.'),
                 ({'name': 'Wo\nrk'}, 'Profile name is empty, too long, or contains control characters.'),
                 ({'timezone_name': 'Not/A_Real_Zone'}, 'Unknown profile timezone Not/A_Real_Zone.'),
                 ({'schedule': disabled_weekly_schedule()[:6]},
                  'Profile schedule must contain seven weekday rows.'),
                 ({'created_at': -1}, 'Profile creation time must be a non-negative integer.'))

        for changes, message in cases:
            with self.subTest(changes=changes):
                with self.assertRaises(ValidationError) as context:
                    profile(**changes)
                self.assertEqual(str(context.exception), message)

    def test_schedule_row_rejects_invalid_boolean_and_minute_values(self) -> None:
        """Reject invalid fields before a schedule row reaches profile logic."""
        cases = (((True, -1, 0), 'Profile schedule start minute is outside one day.'),
                 ((True, 0, 1440), 'Profile schedule stop minute is outside one day.'),
                 ((1, 0, 1), 'Profile schedule enabled value must be boolean.'),
                 ((True, '0', 1), 'Profile schedule start minute must be an integer.'),
                 ((True, 0, False), 'Profile schedule stop minute must be an integer.'))
        for row, message in cases:
            with self.subTest(row=row):
                with self.assertRaises(ValidationError) as context:
                    ProfileScheduleRow(*row)
                self.assertEqual(str(context.exception), message)

    def test_deserialization_rejects_an_old_prefixed_record(self) -> None:
        """Reject a prefixed record that exceeds the current fixed size."""
        serialized = b'\x01' + profile().serialize()

        with self.assertRaisesRegex(ValidationError, 'contain exactly'):
            Profile.deserialize(serialized)

    def test_deserialization_rejects_records_with_wrong_lengths(self) -> None:
        """Validate fixed record boundaries before parsing profile fields."""
        for deserialize, length in ((Profile.deserialize, PROFILE_RECORD_LENGTH),
                                    (ProfileReplica.deserialize, PROFILE_REPLICA_RECORD_LENGTH)):
            for delta in (-1, 1):
                with self.subTest(deserialize=deserialize.__qualname__, delta=delta):
                    with self.assertRaises(ValidationError):
                        deserialize(b'\x00' * (length + delta))

    def test_schedule_and_timezone_validation_reject_invalid_external_values(self) -> None:
        """Require aware timestamps, seven typed rows, and valid timezone identifiers."""
        with self.assertRaisesRegex(ValidationError, 'requires an aware datetime'):
            weekly_schedule_online_at(disabled_weekly_schedule(), 'UTC', datetime(2026, 1, 1))
        with self.assertRaisesRegex(ValidationError, 'must contain seven weekday rows'):
            weekly_schedule_online_at(disabled_weekly_schedule()[:-1], 'UTC', datetime(2026, 1, 1, tzinfo=timezone.utc))
        with self.assertRaisesRegex(ValidationError, 'must contain seven weekday rows'):
            weekly_schedule_online_at((None,) * 7, 'UTC', datetime(2026, 1, 1, tzinfo=timezone.utc))  # type: ignore[arg-type]

        for timezone_name in (None, '', 'x' * 129, 'Not/A_Real_Zone'):
            with unittest.TestCase.subTest(self, timezone_name=timezone_name):
                with self.assertRaises(ValidationError):
                    validate_profile_timezone(timezone_name)  # type: ignore[arg-type]

    def test_constructor_rejects_wrong_field_types_and_trims_name(self) -> None:
        """Require the expected types and trim surrounding whitespace from printable names."""
        self.assertEqual(profile(name='  Work  ').name, 'Work')
        cases = ({'name': 1},
                 {'onion_private_key': b'key'},
                 {'desired_online': 1},
                 {'schedule': [ProfileScheduleRow()] * 7},
                 {'schedule': (None,) * 7},
                 {'order_no': True},
                 {'generation': -1})

        for changes in cases:
            with self.subTest(changes=changes):
                with self.assertRaises(ValidationError):
                    profile(**changes)


class TestProfileReplica(unittest.TestCase):
    """Test public profile metadata replicated to receiver components."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Serialization and Validation                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_replica_round_trip_and_profile_conversion_preserve_public_fields(self) -> None:
        """Discard secrets while preserving the profile identity and ordering metadata."""
        source_profile = profile()
        replica        = ProfileReplica.from_profile(source_profile)
        restored       = ProfileReplica.deserialize(replica.serialize())
        expected       = (source_profile.profile_pub_key.public_bytes_raw
                          + str_to_padded_bytes('Work')
                          + int_to_bytes(2)
                          + int_to_bytes(3)
                          + bytes(8))

        self.assertEqual(replica.serialize(), expected)
        self.assertEqual(len(replica.serialize()), PROFILE_REPLICA_RECORD_LENGTH)
        self.assertEqual(restored, replica)
        self.assertEqual(replica.onion_address, source_profile.onion_address)
        self.assertEqual((replica.profile_pub_key, replica.name, replica.order_no, replica.generation),
                         (source_profile.profile_pub_key, 'Work', 2, 3))

    def test_replica_rejects_invalid_fields_and_old_prefixed_record(self) -> None:
        """Reject invalid owner metadata and incorrectly framed replica records."""
        profile_pub_key = profile().profile_pub_key
        for args in ((None, 'Work', 0, 0),
                     (profile_pub_key, '', 0, 0),
                     (profile_pub_key, 'Work', True, 0),
                     (profile_pub_key, 'Work', 0, -1)):
            with self.subTest(args=args):
                with self.assertRaises(ValidationError):
                    ProfileReplica(*args)

        serialized = b'\x01' + ProfileReplica(profile_pub_key, 'Work', IntOrderNo(0), 0).serialize()
        with self.assertRaisesRegex(ValidationError, 'contain exactly'):
            ProfileReplica.deserialize(serialized)

    def test_replica_rejects_invalid_unicode_and_alternate_name_encoding(self) -> None:
        """Reject malformed UTF-32 and padding that does not reserialize identically."""
        serialized = bytearray(ProfileReplica.from_profile(profile()).serialize())
        name_offset = 32

        malformed_unicode = serialized[:]
        malformed_unicode[name_offset + 4:name_offset + 8] = b'\x00\x00\x11\x00'
        with self.assertRaisesRegex(ValidationError, 'name was not valid UTF-32'):
            ProfileReplica.deserialize(bytes(malformed_unicode))

        alternate_encoding = serialized[:]
        alternate_encoding[name_offset + 4 + len('Work') * 4:name_offset + 8 + len('Work') * 4] = b'\xfa\x00\x00\x00'
        with self.assertRaisesRegex(ValidationError, 'did not match the stored binary format'):
            ProfileReplica.deserialize(bytes(alternate_encoding))
