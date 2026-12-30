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

---

Resolve profile login, schedule, and manual online-state precedence.

The policy is shared by Source and Relay.  It deliberately depends on a small
structural interface so neither side needs to import the other's profile record.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional as O, Protocol

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.profile import MINUTES_PER_DAY, ProfileScheduleRow, WEEKDAY_COUNT
from src.common.exceptions import ValidationError


_SCHEDULE_RESOLUTION              = timedelta(minutes=1)
_SCHEDULE_BOUNDARY_SEARCH_MINUTES = WEEKDAY_COUNT * MINUTES_PER_DAY

_ManualOverride    = tuple[bool, O[datetime]]
_ScheduleSignature = tuple[str, tuple[ProfileScheduleRow, ...]]


class ProfilePolicyRecord(Protocol):
    """Define the profile fields and methods required by static type checkers."""

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the stable identifier used to key policy state."""
        raise NotImplementedError

    @property
    def bring_online_on_login(self) -> bool:
        """Return the profile's default state at the start of a session."""
        raise NotImplementedError

    @property
    def timezone_name(self) -> str:
        """Return the IANA timezone in which the schedule is interpreted."""
        raise NotImplementedError

    @property
    def schedule(self) -> tuple[ProfileScheduleRow, ...]:
        """Return the profile's Monday-first weekly schedule."""
        raise NotImplementedError

    def scheduled_online_at(self, timestamp: datetime) -> bool:
        """Return whether the weekly schedule is online at ``timestamp``."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class ProfilePolicyDecision:
    """One desired-state transition for a specific Relay-visible profile."""

    profile_pub_key : OnionPublicKeyProfile
    online          : bool


class ProfileOnlinePolicy:
    """Apply login defaults, schedules, and bounded manual overrides."""

    def __init__(self) -> None:
        """Initialize empty session and duplicate-suppression state."""
        self._login_defaults      : dict[OnionPublicKeyProfile, bool]               = {}
        self._manual              : dict[OnionPublicKeyProfile, _ManualOverride]    = {}
        self._last_emitted        : dict[OnionPublicKeyProfile, bool]               = {}
        self._schedule_signatures : dict[OnionPublicKeyProfile, _ScheduleSignature] = {}

    def begin_session(self,
                      profiles : tuple[ProfilePolicyRecord, ...],
                      now      : datetime,
                      ) -> tuple[ProfilePolicyDecision, ...]:
        """Reset logout-scoped overrides and evaluate every profile at login."""
        self._require_aware(now)
        self._login_defaults.clear()
        self._manual.clear()
        self._last_emitted.clear()
        self._schedule_signatures.clear()
        for profile in profiles:
            profile_pub_key                            = profile.profile_pub_key
            self._login_defaults[profile_pub_key]      = profile.bring_online_on_login
            self._schedule_signatures[profile_pub_key] = self._schedule_signature(profile)
        return self.evaluate(profiles, now)

    def set_manual_override(self, profile: ProfilePolicyRecord, online: bool, now: datetime) -> None:
        """Hold manual state until the next configured schedule transition."""
        self._require_aware(now)
        if not isinstance(online, bool):
            raise ValidationError('Profile manual online state must be boolean.')
        profile_pub_key                            = profile.profile_pub_key
        self._manual[profile_pub_key]              = (online, self.next_schedule_boundary(profile, now))
        self._last_emitted[profile_pub_key]        = online
        self._schedule_signatures[profile_pub_key] = self._schedule_signature(profile)

    def schedule_changed(self, profile: ProfilePolicyRecord, now: datetime) -> None:
        """Rebase an existing manual override onto an edited schedule."""
        self._require_aware(now)
        profile_pub_key = profile.profile_pub_key
        override        = self._manual.get(profile_pub_key)
        if override is not None:
            online = override[0]
            self._manual[profile_pub_key] = (online, self.next_schedule_boundary(profile, now))
        self._schedule_signatures[profile_pub_key] = self._schedule_signature(profile)

    def evaluate(self,
                 profiles : tuple[ProfilePolicyRecord, ...],
                 now      : datetime,
                 ) -> tuple[ProfilePolicyDecision, ...]:
        """Return only desired states that differ from the last emitted state."""
        self._require_aware(now)
        decisions: list[ProfilePolicyDecision] = []
        current_ids = {profile.profile_pub_key for profile in profiles}
        self._discard_removed_profiles(current_ids)

        for profile in profiles:
            profile_pub_key = profile.profile_pub_key
            signature = self._schedule_signature(profile)
            previous_signature = self._schedule_signatures.get(profile_pub_key)
            if previous_signature is not None and previous_signature != signature:
                self.schedule_changed(profile, now)
            else:
                self._schedule_signatures[profile_pub_key] = signature
            online = self.desired_state(profile, now)
            if self._last_emitted.get(profile_pub_key) == online:
                continue
            self._last_emitted[profile_pub_key] = online
            decisions.append(ProfilePolicyDecision(profile_pub_key, online))
        return tuple(decisions)

    def retry_transition(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Allow the next evaluation to retry a transition that failed to apply."""
        self._last_emitted.pop(profile_pub_key, None)

    def desired_state(self, profile: ProfilePolicyRecord, now: datetime) -> bool:
        """Evaluate one profile without changing duplicate-suppression state."""
        self._require_aware(now)
        profile_pub_key = profile.profile_pub_key
        override        = self._manual.get(profile_pub_key)
        if override is not None:
            online, expires_at = override
            if expires_at is None or now < expires_at:
                return online
            self._manual.pop(profile_pub_key, None)

        # An enabled schedule takes precedence over the session's login default.
        if any(row.enabled for row in profile.schedule):
            return profile.scheduled_online_at(now)
        return self._login_defaults.get(profile_pub_key, profile.bring_online_on_login)

    @staticmethod
    def next_schedule_boundary(profile: ProfilePolicyRecord, after: datetime) -> O[datetime]:
        """Find the next real-time minute where configured schedule state changes."""
        ProfileOnlinePolicy._require_aware(after)
        if not any(row.enabled for row in profile.schedule):
            return None
        initial   = profile.scheduled_online_at(after)
        candidate = after.replace(second=0, microsecond=0) + _SCHEDULE_RESOLUTION

        # A weekly schedule repeats after this bound.  If its state has not
        # changed by then, no future transition can expire the override.
        for _ in range(_SCHEDULE_BOUNDARY_SEARCH_MINUTES):
            if profile.scheduled_online_at(candidate) != initial:
                return candidate
            candidate += _SCHEDULE_RESOLUTION
        raise ValidationError('Profile schedule had no boundary within one week.')

    @staticmethod
    def _schedule_signature(profile: ProfilePolicyRecord) -> _ScheduleSignature:
        """Return the policy fields whose edits can rebase an override."""
        return profile.timezone_name, profile.schedule

    def _discard_removed_profiles(self, current_ids: set[OnionPublicKeyProfile]) -> None:
        """Discard cached state absent from the authoritative profile snapshot."""
        cached_ids = (self._login_defaults.keys()
                      | self._manual.keys()
                      | self._last_emitted.keys()
                      | self._schedule_signatures.keys())

        for removed_id in cached_ids - current_ids:
            self._login_defaults     .pop(removed_id, None)
            self._manual             .pop(removed_id, None)
            self._last_emitted       .pop(removed_id, None)
            self._schedule_signatures.pop(removed_id, None)

    @staticmethod
    def _require_aware(timestamp: datetime) -> None:
        """Reject values that cannot identify an absolute evaluation time."""
        if (not isinstance(timestamp, datetime)
                or timestamp.tzinfo is None
                or timestamp.utcoffset() is None):
            raise ValidationError('Profile policy evaluation requires an aware datetime.')
