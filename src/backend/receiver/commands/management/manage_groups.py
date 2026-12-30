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

from datetime import datetime
from typing import TYPE_CHECKING

from src.backend.receiver.commands.profile_group import (
    parse_group_add_payload,
    parse_group_create_payload,
    parse_group_identity_payload,
    parse_group_remove_payload,
    parse_group_rename_payload,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.utils.encoding import b58encode
from src.common.utils.validators import validate_group_name

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def get_contact_pub_keys(contact_list: 'ContactList', profile_pub_key: OnionPublicKeyProfile) -> set[OnionPublicKeyContact]:
    """Return stored contact public keys as contact-key objects.

    Receiver trusts Transmitter to enforce key-exchange policy, so any
    known contact is eligible for Receiver-side group updates.
    """
    return {OnionPublicKeyContact(contact.onion_pub_key.ed_25519_pub_key)
            for contact in contact_list.get_contacts_for_profile(profile_pub_key)}


def group_create(ser_cmd      : 'SerializedCommand',
                 ts           : datetime,
                 window_list  : 'WindowList',
                 contact_list : 'ContactList',
                 group_list   : 'GroupList',
                 settings     : 'Settings'
                 ) -> None:
    """Create a new group."""
    try:
        payload = parse_group_create_payload(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid group creation payload.') from exc

    profile_pub_key = payload.profile_pub_key
    group_id        = payload.group_id
    group_name      = payload.group_name
    o_purp_pub_keys = set(payload.members)
    o_pub_keys      = get_contact_pub_keys(contact_list, profile_pub_key)
    o_accepted      = list(o_purp_pub_keys & o_pub_keys)

    if len(o_accepted) > settings.max_number_of_group_members:
        raise SoftError(f'Error: TFC settings only allow {settings.max_number_of_group_members} members per group.')

    if group_list.size_for_profile(profile_pub_key) >= settings.max_number_of_groups:
        raise SoftError(f'Error: TFC settings only allow {settings.max_number_of_groups} groups.')

    accepted_contacts = [contact_list.get_contact_by_pub_key(o_pub_key, profile_pub_key)
                         for o_pub_key in o_accepted]
    group_list.add_group(group_name,
                         group_id,
                         settings.log_messages_by_default,
                         settings.show_notifications_by_default,
                         accepted_contacts,
                         profile_pub_key)

    group = group_list.get_group(group_name, profile_pub_key)

    window_list.get_or_create_window(WindowUID.for_group(group))

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, f'Created new group {group_name}.')


def group_add(ser_cmd      : 'SerializedCommand',
              ts           : datetime,
              window_list  : 'WindowList',
              contact_list : 'ContactList',
              group_list   : 'GroupList',
              settings     : 'Settings'
              ) -> None:
    """Add member(s) to group."""
    try:
        payload = parse_group_add_payload(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid group member addition payload.') from exc
    profile_pub_key = payload.profile_pub_key
    group_id        = payload.group_id

    o_purp_pub_keys = set(payload.members)

    try:
        group_name = group_list.get_group_by_id(group_id, profile_pub_key).group_name
    except KeyError:
        raise SoftError(f"Error: No group with ID '{b58encode(group_id.raw_bytes)}' found.")

    o_pub_keys         = get_contact_pub_keys(contact_list, profile_pub_key)
    o_before_adding    = set(group_list.get_group(group_name, profile_pub_key).get_list_of_member_pub_keys())
    o_ok_pub_keys_set  = o_pub_keys & o_purp_pub_keys
    o_new_in_group_set = o_ok_pub_keys_set - o_before_adding

    end_assembly = list(o_before_adding | o_new_in_group_set)
    o_new_in_group_contacts = list(o_new_in_group_set)

    if len(end_assembly) > settings.max_number_of_group_members:
        raise SoftError(f'Error: TFC settings only allow {settings.max_number_of_group_members} members per group.')

    group = group_list.get_group(group_name, profile_pub_key)
    group.add_members([contact_list.get_contact_by_pub_key(o_pub_key, profile_pub_key)
                       for o_pub_key in o_new_in_group_contacts])

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, f'Added members to group {group_name}.')


def group_remove(ser_cmd      : 'SerializedCommand',
                 ts           : datetime,
                 window_list  : 'WindowList',
                 contact_list : 'ContactList',
                 group_list   : 'GroupList'
                 ) -> None:
    """Remove member(s) from the group."""
    try:
        payload = parse_group_remove_payload(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid group member removal payload.') from exc
    profile_pub_key = payload.profile_pub_key
    group_id        = payload.group_id

    o_purp_pub_keys = set(payload.members)

    try:
        group_name = group_list.get_group_by_id(group_id, profile_pub_key).group_name
    except KeyError:
        raise SoftError(f"Error: No group with ID '{b58encode(group_id.raw_bytes)}' found.")

    o_pub_keys        = get_contact_pub_keys(contact_list, profile_pub_key)
    o_before_removal  = set(group_list.get_group(group_name, profile_pub_key).get_list_of_member_pub_keys())
    o_ok_pub_keys_set = o_purp_pub_keys & o_pub_keys
    o_removable_set   = o_before_removal & o_ok_pub_keys_set

    o_removable = list(o_removable_set)

    group = group_list.get_group(group_name, profile_pub_key)
    group.remove_members(o_removable)

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, f'Removed members from group {group_name}.')


def group_delete(ser_cmd     : 'SerializedCommand',
                 ts          : datetime,
                 window_list : 'WindowList',
                 group_list  : 'GroupList'
                 ) -> None:
    """Remove the group."""
    try:
        profile_pub_key, group_id = parse_group_identity_payload(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid group profile scope.') from exc

    if not group_list.has_group_id(group_id, profile_pub_key):
        raise SoftError(f"Error: No group with ID '{group_id.hr_value}' found.")

    group = group_list.get_group_by_id(group_id, profile_pub_key)
    name  = group.group_name
    window_list.remove_window(WindowUID.for_group(group))
    group_list.remove_group_by_id(group_id, profile_pub_key)

    message = f"Removed group '{name}'."

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, message)


def group_rename(ser_cmd      : 'SerializedCommand',
                 ts           : datetime,
                 window_list  : 'WindowList',
                 contact_list : 'ContactList',
                 group_list   : 'GroupList'
                 ) -> None:
    """Rename the group."""
    try:
        payload = parse_group_rename_payload(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid group rename payload.') from exc
    profile_pub_key = payload.profile_pub_key
    group_id        = payload.group_id

    try:
        group = group_list.get_group_by_id(group_id, profile_pub_key)
    except KeyError:
        raise SoftError(f"Error: No group with ID '{group_id.hr_value}' found.")

    new_name = payload.group_name

    try:
        validate_group_name(new_name.value, contact_list, group_list)
    except ValidationError as e:
        raise SoftError(e.args[0])

    old_name         = group.group_name
    group.group_name = new_name
    group_list.store_groups()

    message     = f"Renamed group '{old_name}' to '{new_name.value}'."
    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, message)
