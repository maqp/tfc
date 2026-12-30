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

import contextlib

from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.commands.management.group_models import group_display_from_group, GroupDisplay
from src.backend.transmitter.commands.management.manage_groups import group_create
from src.backend.transmitter.commands.profile_group import (
    serialize_group_add_payload,
    serialize_group_identity_payload,
    serialize_group_remove_payload,
    serialize_group_rename_payload,
)
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, SoftError, ValidationError
from src.common.statics import ContactSettingValueHeader, RxCommand
from src.common.types_custom import BoolLogMessages, BoolShowMessagePreview, BoolShowNotifications
from src.common.utils.validators import validate_group_name
from src.database.db_logs import MessageLog
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import OnionService
    from src.database.db_settings import Settings


class GroupManagementWindow(Protocol):
    """Selected-window state required by group-management operations."""
    group                : O[Group]
    traffic_masking_uid  : O[bytes]
    traffic_masking_name : str

    def deselect(self) -> None:
        """Clear the current recipient selection."""
        ...


class GroupManagementBackend:
    """Own Transmitter group creation, joining, editing, and removal."""

    settings      : 'Settings'
    queues        : 'TxQueue'
    contact_list  : 'ContactList'
    group_list    : 'GroupList'
    window        : GroupManagementWindow
    master_key    : 'MasterKey'
    onion_service : 'OnionService'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Group Summaries and Validation                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def list_groups(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> list[GroupDisplay]:
        """Return group summaries for the specified profile or the active one."""
        owner  = profile_pub_key if profile_pub_key is not None else self.onion_service.profiles.active_profile_pub_key
        groups = self.group_list.get_groups_for_profile(owner)

        return [group_display_from_group(group) for group in groups]

    def validate_new_group_name(self, name: str) -> None:
        """Validate a new group name using the shared Transmitter rules."""
        validate_group_name(name.strip(), self.contact_list, self.group_list)

    def validate_new_group_id(self, group_id: str) -> None:
        """Validate an entered group ID for joining an existing group."""
        try:
            parsed_group_id = GroupID.from_string(group_id.strip())
        except (ValidationError, ValueError) as error:
            raise ValidationError('Error: Invalid group ID.') from error

        if self.group_list.has_group_id(parsed_group_id):
            raise ValidationError('Error: Group with matching ID already exists.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Group Creation and Joining                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def create_group(self, name: str, member_addresses: list[str]) -> GroupDisplay:
        """Create a group locally, notify Receiver, and announce its membership through Relay."""
        # Group announcements expose relationship metadata to Relay and are unavailable while masking traffic.
        raise_if_traffic_masking(self.settings)

        # Validate the local name and resolve only contacts eligible for group traffic.
        group_name = GroupName(name.strip())
        validate_group_name(group_name.value, self.contact_list, self.group_list)
        member_pub_keys = self._eligible_group_member_keys(member_addresses)
        if not member_pub_keys:
            raise ValidationError('Error: Select at least one contact for the group.')

        # Create matching local and Receiver state before announcing the membership through Relay.
        group_create(group_name,
                     member_pub_keys,
                     self.contact_list,
                     self.group_list,
                     self.settings,
                     self.queues,
                     self.master_key)

        group = self.group_list.get_group(group_name)

        queue_relay_datagram(self.queues, DatagramGroupInvite(group.group_id,
                                                              group.get_list_of_member_pub_keys(),
                                                              profile_pub_key=group.profile_pub_key))

        return group_display_from_group(group)

    def join_group(self, name: str, group_id: str, member_addresses: list[str]) -> GroupDisplay:
        """Join an existing group ID locally and announce selected members through Relay."""
        # Joining announces the selected relationship set and is unavailable while masking traffic.
        raise_if_traffic_masking(self.settings)

        # Validate both local display identity and the externally supplied group identifier.
        group_name = GroupName(name.strip())
        validate_group_name(group_name.value, self.contact_list, self.group_list)
        self.validate_new_group_id(group_id)
        parsed_group_id = GroupID.from_string(group_id.strip())
        member_pub_keys = self._eligible_group_member_keys(member_addresses)

        # Create matching local and Receiver state before announcing the joined group through Relay.
        group_create(group_name,
                     member_pub_keys,
                     self.contact_list,
                     self.group_list,
                     self.settings,
                     self.queues,
                     self.master_key,
                     group_id=parsed_group_id)

        group = self.group_list.get_group(group_name)

        queue_relay_datagram(self.queues, DatagramGroupJoin(group.group_id,
                                                            group.get_list_of_member_pub_keys(),
                                                            profile_pub_key=group.profile_pub_key))

        return group_display_from_group(group)

    def _eligible_group_member_keys(self, member_addresses: list[str]) -> list[OnionPublicKeyContact]:
        """Return selected public keys whose contacts can receive group traffic."""
        member_pub_keys: list[OnionPublicKeyContact] = []

        for address in member_addresses:
            contact = self.contact_list.get_contact_by_address_or_nick(address)
            if contact.can_be_group_member:
                member_pub_keys.append(contact.onion_pub_key)

        return member_pub_keys

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Group Detail Changes                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def change_group_name(self, group_id: str, name: str) -> GroupDisplay:
        """Rename a group locally and queue the Receiver-side update."""
        group = self.group_list.get_group_by_id(GroupID.from_string(group_id))
        self._apply_group_name_change(group, name.strip())
        return group_display_from_group(group)

    def change_group_details(self,
                             group_id             : str,
                             name                 : str,
                             member_addresses     : list[str],
                             log_messages         : bool,
                             notifications        : bool,
                             *,
                             show_message_preview : bool = False,
                             ) -> GroupDisplay:
        """Apply group name, settings, and membership changes after validating the complete edit."""
        # Look up the group and validate all requested changes before applying them.
        group = self.group_list.get_group_by_id(GroupID.from_string(group_id))

        new_name = name.strip()
        requested_members = self._requested_group_members(member_addresses)

        self._validate_group_name_change(group, new_name)
        self._validate_group_member_count(requested_members)

        # Reject only the changes that would expose metadata while traffic masking is active.
        if requested_members != set(group.get_list_of_member_pub_keys()):
            raise_if_traffic_masking(self.settings)
        settings_changed = (bool(group.log_messages) != log_messages
                            or bool(group.notifications) != notifications
                            or bool(group.show_message_preview) != show_message_preview)
        raise_if_traffic_masking(self.settings, only_if=settings_changed)

        # Queue rename and settings before the membership changes.
        self._apply_group_name_change(group, new_name)
        self._apply_group_setting_changes(group, log_messages, notifications,
                                         show_message_preview=show_message_preview)
        self._apply_group_member_changes(group, requested_members)

        return group_display_from_group(group)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Group Removal                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_group(self, group_id: str) -> str:
        """Remove a group locally, on Receiver, and through a Relay exit announcement."""
        # Removal changes Relay-visible membership state and is unavailable while masking traffic.
        raise_if_traffic_masking(self.settings)

        # Use the same profile and group IDs for every part of the removal.
        group    = self.group_list.get_group_by_id(GroupID.from_string(group_id))
        members  = group.get_list_of_member_pub_keys()
        selector = group.profile_pub_key.public_bytes_raw + group.group_id.raw_bytes

        # Remove Receiver history before deleting its group state.
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.LOG_REMOVE, selector))
        queue_command(self.settings, self.queues,
                      SerializedCommand(RxCommand.GROUP_DELETE,
                                        serialize_group_identity_payload(group.profile_pub_key, group.group_id)))

        # Mirror Receiver history removal locally without exposing terminal-only feedback.
        with contextlib.suppress(SoftError):
            MessageLog(self.master_key, self.settings).remove_logs(self.contact_list,
                                                                   self.group_list,
                                                                  selector)

        # Delete the stored group, announce the exit through Relay, and clear a stale selection.
        self.group_list.remove_group_by_id(group.group_id)
        queue_relay_datagram(self.queues, DatagramGroupExit(group.group_id, members, profile_pub_key=group.profile_pub_key))
        if self.window.group is not None and self.window.group.group_id == group.group_id:
            self.window.deselect()

        return f"Removed group '{group.group_name.value}'."

    def _requested_group_members(self, member_addresses: list[str]) -> set[OnionPublicKeyContact]:
        """Return eligible group members selected by address."""
        return set(self._eligible_group_member_keys(member_addresses))

    def _validate_group_name_change(self, group: Group, new_name: str) -> None:
        """Validate a changed group name while permitting an unchanged value."""
        if group.group_name.value != new_name:
            validate_group_name(new_name, self.contact_list, self.group_list)

    def _validate_group_member_count(self, requested_members: set[OnionPublicKeyContact]) -> None:
        """Reject group edits that exceed the configured member limit."""
        if len(requested_members) > self.settings.max_number_of_group_members:
            raise RuntimeError(
                f'Error: TFC settings only allow {self.settings.max_number_of_group_members} members per group.')

    def _apply_group_name_change(self, group: Group, new_name: str) -> None:
        """Queue and store a validated group-name change."""
        self._validate_group_name_change(group, new_name)
        if group.group_name.value == new_name:
            return

        # Bind the new name to the group's profile-scoped Receiver identity.
        group_name = GroupName(new_name)
        serialized_fields = serialize_group_rename_payload(group.profile_pub_key, group.group_id, group_name)
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.GROUP_RENAME, serialized_fields))

        # Save the new name and update the masking lock's display label.
        group.group_name = group_name
        self.group_list.store_groups()
        if self.window.traffic_masking_uid == WindowUID.for_group(group).raw_bytes:
            self.window.traffic_masking_name = new_name

    def _apply_group_member_changes(self,
                                    group             : Group,
                                    requested_members : set[OnionPublicKeyContact],
                                    ) -> None:
        """Queue and store validated additions and removals for a group."""
        members_before = group.get_list_of_member_pub_keys()
        additions      = list(requested_members - set(members_before))
        removals       = list(set(members_before) - requested_members)

        # Free slots before adding when the intermediate membership would exceed either endpoint's capacity.
        if len(members_before) + len(additions) > self.settings.max_number_of_group_members:
            self._remove_group_members(group, removals)
            members_before = group.get_list_of_member_pub_keys()
            removals       = []

        # Announce additions against the membership snapshot Relay already knows.
        if additions:
            group.add_members([self.contact_list.get_contact_by_pub_key(member) for member in additions])
            serialized_fields = serialize_group_add_payload(group.profile_pub_key, group.group_id, additions)
            queue_command(self.settings, self.queues, SerializedCommand(RxCommand.GROUP_ADD, serialized_fields))
            queue_relay_datagram(self.queues, DatagramGroupAddMember(group.group_id, members_before, additions,
                                                                     profile_pub_key=group.profile_pub_key))

        if removals:
            self._remove_group_members(group, removals)

    def _remove_group_members(self,
                              group    : Group,
                              removals : list[OnionPublicKeyContact],
                              ) -> None:
        """Store removals and queue matching Receiver and Relay membership changes."""
        members_before = group.get_list_of_member_pub_keys()
        group.remove_members(removals)
        serialized_fields = serialize_group_remove_payload(group.profile_pub_key, group.group_id, removals)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.GROUP_REMOVE, serialized_fields))
        queue_relay_datagram(self.queues, DatagramGroupRemMember(group.group_id, members_before, removals,
                                                                 profile_pub_key=group.profile_pub_key))

    def _apply_group_setting_changes(self,
                                     group                : Group,
                                     log_messages         : bool,
                                     notifications        : bool,
                                     *,
                                     show_message_preview : bool = False,
                                     ) -> None:
        """Queue and store validated group setting changes."""
        # Protect changes that alter the masking sender or encrypted Receiver state.
        settings_changed = (   bool(group.log_messages)         != log_messages
                            or bool(group.notifications)        != notifications
                            or bool(group.show_message_preview) != show_message_preview)
        raise_if_traffic_masking(self.settings, only_if=settings_changed)
        store_required = False

        # Queue logging first so Receiver and the masking sender observe the same value.
        if bool(group.log_messages) != log_messages:
            log_setting        = BoolLogMessages(log_messages)
            group.log_messages = log_setting
            self._queue_group_setting(RxCommand.CH_LOGGING, log_messages, group)
            if self.settings.traffic_masking:
                self.queues.log_setting.put(log_setting)
            store_required = True

        # Queue notification changes after logging to preserve command order.
        if bool(group.notifications) != notifications:
            group.notifications = BoolShowNotifications(notifications)
            self._queue_group_setting(RxCommand.CH_NOTIFY, notifications, group)
            store_required = True

        if bool(group.show_message_preview) != show_message_preview:
            group.show_message_preview = BoolShowMessagePreview(show_message_preview)
            self._queue_group_setting(RxCommand.CH_MSG_PREVIEW, show_message_preview, group)
            store_required = True

        if store_required:
            self.group_list.store_groups()

    def _queue_group_setting(self,
                             command : RxCommand,
                             enabled : bool,
                             group   : Group
                             ) -> None:
        """Queue a group setting update for the selected group window."""
        # Pair the setting value with the group's profile-scoped Receiver window identifier.
        value_header = (bytes(ContactSettingValueHeader.ENABLE) if enabled
                        else bytes(ContactSettingValueHeader.DISABLE))
        serialized_fields = b''.join((value_header, WindowUID.for_group(group).raw_bytes))
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(command, serialized_fields))
