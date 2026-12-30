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

from datetime import datetime, timedelta, timezone, tzinfo
from typing import Optional as O
from unittest import mock

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.entities.profile import disabled_weekly_schedule, Profile, ProfileScheduleRow
from src.common.entities.profile_policy import ProfileOnlinePolicy, ProfilePolicyDecision, ProfilePolicyRecord
from src.common.exceptions import ValidationError


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

MONDAY_MORNING = datetime(2026, 7, 6, 10, tzinfo=timezone.utc)


def profile(seed: int = 1,
            *,
            schedule: tuple[ProfileScheduleRow, ...] = disabled_weekly_schedule(),
            login: bool = True,
            ) -> Profile:
    """Build a deterministic policy record with a UTC weekly schedule."""
    return Profile('Work',
                   OnionServicePrivateKey(bytes([0x70 + seed]) * 32),
                   bring_online_on_login = login,
                   timezone_name         = 'UTC',
                   schedule              = schedule)


def daytime_schedule(start: int = 9 * 60, stop: int = 17 * 60) -> tuple[ProfileScheduleRow, ...]:
    """Return a Monday-only enabled daytime schedule."""
    rows = list(disabled_weekly_schedule())
    rows[0] = ProfileScheduleRow(True, start, stop)
    return tuple(rows)


class EmptyProfilePolicyRecord(ProfilePolicyRecord):
    """Exercise protocol defaults that force concrete record implementations."""
    pass


class IndeterminateTimezone(tzinfo):
    """Timezone whose offset cannot identify an absolute instant."""

    def utcoffset(self, dt: O[datetime]) -> O[timedelta]:
        """Return an indeterminate UTC offset."""
        return None

    def dst(self, dt: O[datetime]) -> O[timedelta]:
        """Return an indeterminate daylight-saving offset."""
        return None

    def tzname(self, dt: O[datetime]) -> O[str]:
        """Return no timezone name."""
        return None


class TestProfileOnlinePolicy(unittest.TestCase):
    """Test precedence, expiration, and state-transition suppression."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Login and Schedule State                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_protocol_defaults_require_concrete_profile_record_implementations(self) -> None:
        """Keep incomplete policy records from silently supplying policy state."""
        record = EmptyProfilePolicyRecord()

        for accessor in (lambda: record.profile_pub_key,
                         lambda: record.bring_online_on_login,
                         lambda: record.timezone_name,
                         lambda: record.schedule,
                         lambda: record.scheduled_online_at(MONDAY_MORNING)):
            with self.subTest(accessor=accessor):
                with self.assertRaises(NotImplementedError):
                    accessor()

    def test_login_default_emits_once_when_no_schedule_exists(self) -> None:
        """Emit a login default once and suppress unchanged later evaluations."""
        policy = ProfileOnlinePolicy()
        item   = profile()

        decisions = policy.begin_session((item,), MONDAY_MORNING)

        self.assertEqual(decisions, (ProfilePolicyDecision(item.profile_pub_key, True),))
        self.assertEqual(policy.evaluate((item,), MONDAY_MORNING), ())

    def test_retry_transition_reemits_only_the_failed_profile_once(self) -> None:
        """Retry one failed transition without repeating other profiles' decisions."""
        policy  = ProfileOnlinePolicy()
        failed  = profile()
        applied = profile(2)
        policy.begin_session((failed, applied), MONDAY_MORNING)

        policy.retry_transition(failed.profile_pub_key)
        policy.retry_transition(failed.profile_pub_key)

        self.assertEqual(policy.evaluate((failed, applied), MONDAY_MORNING),
                         (ProfilePolicyDecision(failed.profile_pub_key, True),))
        self.assertEqual(policy.evaluate((failed, applied), MONDAY_MORNING), ())

    def test_enabled_schedule_overrides_login_default_at_its_boundary(self) -> None:
        """Use schedule state instead of the login default whenever it is enabled."""
        policy = ProfileOnlinePolicy()
        item   = profile(schedule=daytime_schedule())
        before = datetime(2026, 7, 6, 8, 59, tzinfo=timezone.utc)
        start  = datetime(2026, 7, 6, 9,     tzinfo=timezone.utc)

        self.assertEqual(policy.begin_session((item,), before),
                         (ProfilePolicyDecision(item.profile_pub_key, False),))
        self.assertEqual(policy.evaluate((item,), before), ())
        self.assertEqual(policy.evaluate((item,), start),
                         (ProfilePolicyDecision(item.profile_pub_key, True),))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Manual Overrides                             │
    # └───────────────────────────────────────────────────────────────────────────┐

    def test_manual_override_expires_at_the_next_schedule_boundary(self) -> None:
        """Hold manual state through a schedule interval and remove it at its end."""
        policy = ProfileOnlinePolicy()
        item   = profile(schedule=daytime_schedule())
        end    = datetime(2026, 7, 6, 17, tzinfo=timezone.utc)
        policy.begin_session((item,), MONDAY_MORNING)

        policy.set_manual_override(item, False, MONDAY_MORNING)

        self.assertFalse(policy.desired_state(item, datetime(2026, 7, 6, 16, 59, tzinfo=timezone.utc)))
        self.assertEqual(policy.next_schedule_boundary(item, MONDAY_MORNING), end)
        self.assertFalse(policy.desired_state(item, end))
        self.assertEqual(tuple(decision.online for decision in policy.evaluate((item,), datetime(2026, 7, 13, 9, tzinfo=timezone.utc))),
                         (True,))

    def test_manual_override_without_schedule_lasts_until_the_next_session(self) -> None:
        """Keep unbounded manual state until session initialization clears it."""
        policy = ProfileOnlinePolicy()
        item   = profile()
        policy.begin_session((item,), MONDAY_MORNING)
        policy.set_manual_override(item, False, MONDAY_MORNING)

        self.assertIsNone(policy.next_schedule_boundary(item, MONDAY_MORNING))
        self.assertFalse(policy.desired_state(item, datetime(2026, 8, 1, tzinfo=timezone.utc)))
        self.assertEqual(policy.begin_session((item,), datetime(2026, 8, 2, tzinfo=timezone.utc)),
                         (ProfilePolicyDecision(item.profile_pub_key, True),))

    def test_schedule_change_rebases_existing_manual_override(self) -> None:
        """Recalculate override expiry when a profile edits its enabled schedule."""
        policy = ProfileOnlinePolicy()
        item   = profile()
        policy.begin_session((item,), MONDAY_MORNING)
        policy.set_manual_override(item, True, MONDAY_MORNING)
        item.schedule = daytime_schedule(stop=11 * 60)

        policy.schedule_changed(item, MONDAY_MORNING)

        self.assertTrue(policy.desired_state(item, datetime(2026, 7, 6, 10, 59, tzinfo=timezone.utc)))
        self.assertEqual(tuple(decision.online for decision in policy.evaluate((item,), datetime(2026, 7, 6, 11, tzinfo=timezone.utc))),
                         (False,))

    def test_evaluate_detects_schedule_edits_and_discards_removed_profile_state(self) -> None:
        """Apply ordinary schedule edits and remove stale state from authoritative snapshots."""
        policy    = ProfileOnlinePolicy()
        retained  = profile()
        discarded = profile(2)
        policy.begin_session((retained, discarded), MONDAY_MORNING)
        policy.set_manual_override(discarded, False, MONDAY_MORNING)
        retained.schedule = daytime_schedule()

        self.assertEqual(policy.evaluate((retained,), MONDAY_MORNING), ())
        self.assertEqual(policy.evaluate((discarded,), MONDAY_MORNING),
                         (ProfilePolicyDecision(discarded.profile_pub_key, True),))

    def test_evaluate_automatically_rebases_an_override_after_schedule_edit(self) -> None:
        """Expire an unbounded override after an edited schedule gains a boundary."""
        policy = ProfileOnlinePolicy()
        item   = profile()
        policy.begin_session((item,), MONDAY_MORNING)
        policy.set_manual_override(item, False, MONDAY_MORNING)
        item.schedule = daytime_schedule(stop=11 * 60)

        self.assertEqual(policy.evaluate((item,), MONDAY_MORNING), ())
        next_week = datetime(2026, 7, 13, 9, tzinfo=timezone.utc)
        self.assertEqual(policy.evaluate((item,), next_week),
                         (ProfilePolicyDecision(item.profile_pub_key, True),))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Invalid Inputs                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_policy_rejects_naive_times_and_non_boolean_manual_state(self) -> None:
        """Require absolute timestamps and an explicit boolean override value."""
        policy = ProfileOnlinePolicy()
        item   = profile()

        for invalid_time in (None,
                             datetime(2026, 7, 6),
                             datetime(2026, 7, 6, tzinfo=IndeterminateTimezone())):
            with self.subTest(invalid_time=invalid_time):
                with self.assertRaisesRegex(ValidationError, '^Profile policy evaluation requires an aware datetime\\.$'):
                    policy.begin_session((item,), invalid_time)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValidationError, 'manual online state must be boolean'):
            policy.set_manual_override(item, 1, MONDAY_MORNING)  # type: ignore[arg-type]

    @mock.patch('src.common.entities.profile_policy._SCHEDULE_BOUNDARY_SEARCH_MINUTES', 1)
    def test_next_schedule_boundary_rejects_enabled_schedule_without_transition(self) -> None:
        """Reject enabled zero-duration schedules that cannot expire an override."""
        item = profile(schedule=daytime_schedule(start=0, stop=0))

        with self.assertRaisesRegex(ValidationError, 'no boundary within one week'):
            ProfileOnlinePolicy.next_schedule_boundary(item, MONDAY_MORNING)
