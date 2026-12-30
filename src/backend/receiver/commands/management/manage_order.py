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

from typing import TYPE_CHECKING

from src.backend.receiver.commands.management.manage_profiles import parse_profile_id, PROFILE_ID_LENGTH
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_profiles import ProfileDirectory


def parse_order(payload       : bytes,
                available_ids : list[bytes],
                *,
                complete      : bool = True,
                ) -> list[bytes]:
    """Resolve a complete order or pinned subset without ambiguous ID prefixes."""
    if not payload:
        raise ValidationError('Order is missing its prefix length.')
    if not available_ids and payload != b'\x01':
        raise ValidationError('Empty order must use a one-byte prefix length.')

    prefix_length = payload[0]

    if not 1 <= prefix_length <= 255:
        raise ValidationError('Order prefix length is invalid.')
    if available_ids and any(prefix_length > len(uid) for uid in available_ids):
        raise ValidationError('Order prefix length exceeds the ID length.')
    if (len(payload) - 1) % prefix_length:
        raise ValidationError('Order contains an incomplete ID prefix.')
    if complete and len(payload) != 1 + len(available_ids) * prefix_length:
        raise ValidationError('Order must contain every known ID exactly once.')

    # Match against the entire scope, including IDs omitted by malformed input.
    prefixes = {uid[:prefix_length]: uid for uid in available_ids}
    if len(prefixes) != len(available_ids):
        raise ValidationError('Order prefixes are ambiguous.')

    ordered_ids: list[bytes] = []
    for offset in range(1, len(payload), prefix_length):
        prefix = payload[offset:offset + prefix_length]
        if prefix not in prefixes:
            raise ValidationError('Order referenced an unknown ID.')
        ordered_ids.append(prefixes[prefix])
    if len(set(ordered_ids)) != len(ordered_ids):
        raise ValidationError('Order contained duplicate IDs.')
    return ordered_ids


def sort_conversations(ser_cmd      : 'SerializedCommand',
                       profiles     : 'ProfileDirectory',
                       contact_list : 'ContactList',
                       group_list   : 'GroupList',
                       *,
                       pinned       : bool = False,
                       ) -> None:
    """Validate the profile's normal order or pinned subset before saving it."""
    try:
        payload = ser_cmd.command_bytes
        owner   = parse_profile_id(payload[:PROFILE_ID_LENGTH])
        profiles.get_profile(owner)

        order     = contact_list.conversation_order
        known_ids = [uid.raw_bytes for uid in order.ordered_window_uids(owner)]
        ids       = parse_order(payload[PROFILE_ID_LENGTH:], known_ids, complete=not pinned)
        order.reassign_order_numbers(owner, [WindowUID(uid) for uid in ids], pinned=pinned)
    except (KeyError, ValidationError) as error:
        raise SoftError('Error: Received invalid conversation order.') from error

    contact_list.store_contacts()
    group_list.store_groups()


def sort_profiles(ser_cmd  : 'SerializedCommand',
                  profiles : 'ProfileDirectory',
                  *,
                  pinned   : bool = False,
                  ) -> None:
    """Resolve unique profile prefixes and persist a normal order or pinned subset."""
    try:
        known = {profile_id.public_bytes_raw: profile_id for profile_id in profiles.profile_pub_keys()}
        ids   = parse_order(ser_cmd.command_bytes, list(known), complete=not pinned)
        profiles.reassign_order_numbers([known[uid] for uid in ids], pinned=pinned)
    except ValidationError as error:
        raise SoftError('Error: Received invalid profile order.') from error
