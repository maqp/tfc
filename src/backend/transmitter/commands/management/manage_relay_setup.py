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
from datetime import datetime, timezone
from random import SystemRandom
from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.commands.management.manage_profiles import relay_profile_snapshot
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.profile_policy import ProfileOnlinePolicy
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.change_setting import DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_onion import OnionService
    from src.database.db_settings import Settings


@dataclass(frozen=True, slots=True)
class PendingRelaySetup:
    """Bind an in-flight Relay snapshot to its expected confirmation code."""

    profile_snapshot  : DatagramRelaySetupProfiles
    confirmation_code : ConfirmationCode


class RelaySetupBackend:
    """Build Relay setup snapshots and handle their confirmations."""
    settings      : 'Settings'
    gateway       : 'Gateway'
    contact_list  : 'ContactList'
    group_list    : 'GroupList'
    onion_service : 'OnionService'

    _pending_relay_setup      : O[PendingRelaySetup]
    _relay_setup_accent_color : str

    def begin_relay_setup(self, *, confirmed_traffic_masking_recovery: bool = False) -> str:
        """Send the mandatory startup projection and return the active address."""
        if self.onion_service.profiles.has_delivered_profiles:
            self._require_traffic_masking_recovery_consent(confirmed_traffic_masking_recovery)

        self._pending_relay_setup = self._send_relay_setup_projection()

        return self.onion_service.onion_addr_user

    def resend_relay_setup(self) -> None:
        """Replace the pending startup projection with a fresh ordered batch."""
        if self._pending_relay_setup is None:
            raise RuntimeError('Relay setup has not been started.')

        self._pending_relay_setup = self._send_relay_setup_projection()

    def resend_initial_relay_setup(self, *, confirmed_traffic_masking_recovery: bool = False) -> str:
        """Send a fresh setup projection after a deliberate Relay restart."""
        self._require_traffic_masking_recovery_consent(confirmed_traffic_masking_recovery)
        self._pending_relay_setup = self._send_relay_setup_projection()

        return self.onion_service.onion_addr_user

    def complete_relay_setup(self, purp_code_hex: str) -> bool:
        """Authenticate Relay receipt before marking the projected profiles delivered."""
        pending_setup = self._pending_relay_setup

        # Masked traffic permits confirmation only for a deliberately transmitted setup batch.
        if self.settings.traffic_masking and pending_setup is None:
            raise RuntimeError('Relay setup completion was not authorized during Traffic Masking.')

        # Parse the untrusted GUI value before comparing it with the pending batch binding.
        purp_code = ConfirmationCode.from_hex(purp_code_hex)
        if pending_setup is None or purp_code != pending_setup.confirmation_code:
            return False

        # Notify Relay before committing delivery state and retiring the pending confirmation.
        self.gateway.write(DatagramRelaySetupConfirmation())
        self.onion_service.profiles.mark_snapshot_delivered()
        self._pending_relay_setup = None

        return True

    def _require_traffic_masking_recovery_consent(self, confirmed: bool) -> None:
        """Require deliberate consent before Relay-visible recovery during masking."""
        if not self.settings.traffic_masking:
            return
        if not confirmed:
            raise RuntimeError('Relay setup recovery during Traffic Masking reveals active endpoint use. '
                               'Only continue after restarting Relay Program.')

    def _send_relay_setup_projection(self) -> PendingRelaySetup:
        """Send settings, profiles, groups, and the marker as one ordered Relay batch."""
        self._synchronize_relay_login_states()

        confirmation_code = self.onion_service.confirmation_code
        profile_snapshot  = relay_profile_snapshot(self.onion_service.profiles,
                                                   self.contact_list,
                                                   self.settings.allow_contact_requests,
                                                   buffer_key=self.onion_service.buffer_key)
        # Establish in-memory keys before Relay can persist any setup records.
        self.gateway.write(DatagramRelayBufferKey(self.onion_service.buffer_key))

        # Send the runtime policy and staged GUI preference before identity-bearing state.
        runtime_settings = DatagramRelayRuntimeSettings(self.settings.allow_contact_requests,
                                                        self.settings.require_resends,
                                                        self.settings.autoreplay_times)
        self.gateway.write(runtime_settings)
        self.gateway.write(DatagramSetAccentColor(self._relay_setup_accent_color))

        # Establish access restrictions without exposing stored contact order.
        contacts = list(self.contact_list.get_list_of_contacts())
        SystemRandom().shuffle(contacts)
        for contact in contacts:
            self.gateway.write(DatagramBlockContact(contact.profile_pub_key, contact.onion_pub_key, contact.is_blocked))
        self.gateway.write(profile_snapshot)

        # Complete the profile projection with matching group state and an explicit marker.
        self._send_relay_group_structures()
        self.gateway.write(DatagramRelaySetupComplete())

        return PendingRelaySetup(profile_snapshot, confirmation_code)

    def _synchronize_relay_login_states(self, timestamp: O[datetime] = None) -> None:
        """Persist the online state Relay's shared login policy will initially apply."""
        profiles  = tuple(self.onion_service.profiles)
        decisions = ProfileOnlinePolicy().begin_session(profiles, timestamp or datetime.now(timezone.utc))
        changed   = False

        # Apply only policy decisions that differ from the persisted profile state.
        for decision in decisions:
            profile = self.onion_service.profiles.get_profile(decision.profile_pub_key)
            if profile.desired_online == decision.online:
                continue

            profile.desired_online = decision.online
            changed = True

        if changed:
            self.onion_service.profiles.store_profiles()

    def _send_relay_group_structures(self) -> None:
        """Send group snapshots without exposing stored group or member order."""
        groups = list(self.group_list)
        rng    = SystemRandom()
        rng.shuffle(groups)
        for group in groups:
            members = list(group.get_list_of_member_pub_keys())
            rng.shuffle(members)
            group_snapshot = DatagramRelayGroupStructure(group.group_id,
                                                         members,
                                                         profile_pub_key=group.profile_pub_key)
            self.gateway.write(group_snapshot)
