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

from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, ValidationError
from src.common.statics import RxCommand

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_onion import OnionService
    from src.database.db_settings import Settings


def serialize_order(ordered_ids: list[bytes]) -> bytes:
    """Encode a complete order as a byte count followed by unique ID prefixes.

    List position supplies the order number. Use raw ID bytes instead of hex
    characters, and increase the shared width until every prefix is unique.
    """
    if len(set(ordered_ids)) != len(ordered_ids):
        raise ValidationError('Order contained duplicate IDs.')
    if not ordered_ids:
        return b'\x01'

    id_length = len(ordered_ids[0])
    if not 1 <= id_length <= 255 or any(len(uid) != id_length for uid in ordered_ids):
        raise ValidationError('Order IDs must have the same non-zero byte length.')

    prefix_length = 1
    while len({uid[:prefix_length] for uid in ordered_ids}) != len(ordered_ids):
        prefix_length += 1
    return bytes([prefix_length]) + b''.join(uid[:prefix_length] for uid in ordered_ids)


class OrderManagementBackend:
    """Expose persisted conversation and profile moves to the Transmitter GUI."""

    contact_list  : 'ContactList'
    group_list    : 'GroupList'
    onion_service : 'OnionService'
    settings      : 'Settings'
    queues        : 'TxQueue'

    def move_conversation_to_index(self,
                                    window_uid : WindowUID,
                                    index      : int,
                                    *,
                                    pinned     : bool = False,
                                    ) -> None:
        """Persist a conversation move and send the resulting order to Receiver."""
        raise_if_traffic_masking(self.settings)
        order = self.contact_list.conversation_order
        order.move_conversation_to_index(window_uid, index, pinned=pinned)

        self.contact_list.store_contacts()
        self.group_list.store_groups()
        # Use the conversation's stored owner even if another profile is selected.
        try:
            owner = self.contact_list.get_contact_by_window_uid(window_uid).profile_pub_key
        except KeyError:
            owner = self.group_list.get_group_by_window_uid(window_uid).profile_pub_key
        self.sync_conversation_order(owner, pinned=pinned)

    def set_conversation_pinned(self,
                                window_uid : WindowUID,
                                *,
                                pinned     : bool,
                                ) -> None:
        """Persist pinning and synchronize the profile's pinned order to Receiver."""
        raise_if_traffic_masking(self.settings)
        self.contact_list.conversation_order.set_conversation_pinned(window_uid, pinned=pinned)
        self.contact_list.store_contacts()
        self.group_list.store_groups()

        try:
            owner = self.contact_list.get_contact_by_window_uid(window_uid).profile_pub_key
        except KeyError:
            owner = self.group_list.get_group_by_window_uid(window_uid).profile_pub_key
        self.sync_conversation_order(owner, pinned=True)

    def sync_conversation_order(self,
                                profile_pub_key : OnionPublicKeyProfile,
                                *,
                                pinned          : bool = False,
                                ) -> None:
        """Queue a profile's normal order or its pinned subset as unique ID prefixes."""
        order   = self.contact_list.conversation_order
        uids    = order.ordered_window_uids(profile_pub_key)
        encoded = serialize_order([uid.raw_bytes for uid in uids])

        if pinned:
            # Pinned prefixes must remain unique among unpinned conversations too.
            prefix_length = encoded[0]
            pinned_uids   = order.ordered_window_uids(profile_pub_key, pinned=True)
            encoded       = bytes([prefix_length]) + b''.join(uid.raw_bytes[:prefix_length] for uid in pinned_uids)

        payload = profile_pub_key.public_bytes_raw + encoded
        header  = RxCommand.SORT_CONVERSATIONS_PINNED if pinned else RxCommand.SORT_CONVERSATIONS
        queue_command(self.settings, self.queues, SerializedCommand(header, payload))

    def move_profile_to_index(self,
                               profile_pub_key : OnionPublicKeyProfile,
                               index           : int,
                               *,
                               pinned          : bool = False,
                               ) -> None:
        """Persist a profile move and send the resulting order to Receiver."""
        raise_if_traffic_masking(self.settings)
        profiles = self.onion_service.profiles
        ordered  = sorted((profile for profile in profiles if (profile.order_no_pinned > 0) == pinned),
                          key=lambda profile: profile.order_no_pinned if pinned else profile.order_no)
        ids = [profile.profile_pub_key for profile in ordered]

        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(ids):
            raise ValidationError('Profile index is outside its pinned or unpinned section.')
        if profile_pub_key not in ids:
            raise ValidationError('Profile does not belong to the requested order section.')

        ids.remove(profile_pub_key)
        ids.insert(index, profile_pub_key)
        if not pinned:
            # Keep pinned profiles' normal slots while rearranging the unpinned rows.
            unpinned = iter(ids)

            ids = [profile.profile_pub_key if profile.order_no_pinned else next(unpinned)
                   for profile in profiles]
        profiles.reassign_order_numbers(ids, pinned=pinned)
        self.sync_profile_order(pinned=pinned)

    def set_profile_pinned(self,
                           profile_pub_key : OnionPublicKeyProfile,
                           *,
                           pinned          : bool,
                           ) -> None:
        """Append or remove a profile from the persisted pinned section and sync it."""
        raise_if_traffic_masking(self.settings)
        profiles = self.onion_service.profiles
        profiles.get_profile(profile_pub_key)

        ordered = sorted((profile for profile in profiles if profile.order_no_pinned > 0),
                         key=lambda profile: profile.order_no_pinned)

        ids = [profile.profile_pub_key for profile in ordered]
        if       pinned and profile_pub_key not in ids: ids.append(profile_pub_key)
        elif not pinned and profile_pub_key in     ids: ids.remove(profile_pub_key)

        profiles.reassign_order_numbers(ids, pinned=True)
        self.sync_profile_order(pinned=True)

    def sync_profile_order(self, *, pinned: bool = False) -> None:
        """Queue the complete profile order or its pinned subset as unique prefixes."""
        profiles = self.onion_service.profiles
        encoded  = serialize_order([profile.profile_pub_key.public_bytes_raw for profile in profiles])
        if pinned:
            # Resolve prefixes against all profiles, including those left unpinned.
            prefix_length = encoded[0]
            ordered       = sorted((profile for profile in profiles if profile.order_no_pinned > 0),
                                   key=lambda profile: profile.order_no_pinned)
            encoded = bytes([prefix_length]) + b''.join(profile.profile_pub_key.public_bytes_raw[:prefix_length]
                                                       for profile in ordered)

        header = RxCommand.SORT_PROFILES_PINNED if pinned else RxCommand.SORT_PROFILES
        queue_command(self.settings, self.queues, SerializedCommand(header, encoded))
