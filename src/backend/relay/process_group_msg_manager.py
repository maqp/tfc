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

import time

from datetime import datetime
from queue import Full
from typing import cast, Optional as O, TYPE_CHECKING, TypeAlias

from src.backend.relay.entities import RelayGroupDeletion, RelayGroupSnapshotBegin, RelayGroupSnapshotComplete
from src.backend.relay.gui_events import queue_relay_gui_group_event, queue_relay_gui_log
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, ignored, ValidationError
from src.common.statics import DatagramHeader, FieldLength, ProgramID, SettingLimitsInt
from src.common.types_compound import GroupMgmtMessageTuple
from src.common.types_custom import BoolUnitTesting, BytesGroupMsgData
from src.common.utils.strings import separate_header, split_byte_string
from src.database.db_relay_groups import RelayGroupStructures
from src.datagrams.rp_rx.group_notification import (
    DatagramReceiverGroupNotification,
    DatagramReceiverNotifyGroupAddMember,
    DatagramReceiverNotifyGroupExit,
    DatagramReceiverNotifyGroupJoin,
    DatagramReceiverNotifyGroupRemMember,
)

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue


GroupStructureTuple: TypeAlias = (
    tuple[datetime, OnionPublicKeyProfile, str, str, tuple[str, ...], DatagramHeader]
)
GroupStructureEvent: TypeAlias = (
    GroupStructureTuple | RelayGroupDeletion | RelayGroupSnapshotBegin | RelayGroupSnapshotComplete
)


def process_group_msg_manager(queues       : 'RelayQueue',
                              unit_testing : BoolUnitTesting = BoolUnitTesting(False),
                              program_id   : ProgramID       = ProgramID.RP,
                              ) -> None:
    """Show group management messages according to contact list state.

    This process publishes group-management events from contacts and
    local group structure changes to the Relay GUI.
    """
    group_mgmt_queue      = queues.from_cli_to_gmm_group_mgmt_messages
    group_structure_queue = queues.from_any_to_gmm_group_structures

    group_caches                : dict[OnionPublicKeyProfile, RelayGroupStructures] = {}
    cached_structures_replayed  : set[OnionPublicKeyProfile]                        = set()
    pending_profile_structures  : list[GroupStructureEvent]                         = []
    pending_profile_messages    : list[GroupMgmtMessageTuple]                       = []
    profile_projection_seen     : bool                                              = False
    setup_snapshot_groups       : O[dict[OnionPublicKeyProfile, set[str]]]          = None
    setup_snapshot_completed_at : O[datetime]                                       = None

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            profile_key_queue       = queues.from_txp_to_gmm_profile_buffer_keys
            profile_projection_seen = profile_projection_seen or profile_key_queue.qsize() > 0

            group_caches, cached_structures_replayed = update_relay_group_caches(
                queues, program_id, group_caches, cached_structures_replayed)

            processed_event = False

            structure_events = pending_profile_structures
            pending_profile_structures = []
            while group_structure_queue.qsize() > 0:
                structure_events.append(cast(GroupStructureEvent, group_structure_queue.get()))
            for structure_event in structure_events:
                if isinstance(structure_event, RelayGroupDeletion):
                    delete_cached_group(queues, group_caches.get(structure_event.profile_pub_key), structure_event)
                    processed_event = True
                    continue
                if isinstance(structure_event, RelayGroupSnapshotBegin):
                    setup_snapshot_groups = {profile_pub_key: set() for profile_pub_key in structure_event.profile_pub_keys}
                    setup_snapshot_completed_at = None
                    processed_event = True
                    continue
                if isinstance(structure_event, RelayGroupSnapshotComplete):
                    if setup_snapshot_groups is not None:
                        setup_snapshot_completed_at = structure_event.timestamp
                    processed_event = True
                    continue

                ts, profile_pub_key, group_id, actor, members, structure_header = structure_event
                if (setup_snapshot_groups is not None
                        and profile_pub_key in setup_snapshot_groups
                        and not actor
                        and structure_header == DatagramHeader.GROUP_STRUCTURE):
                    setup_snapshot_groups[profile_pub_key].add(group_id)
                if profile_pub_key not in group_caches:
                    if (not profile_projection_seen
                            or (setup_snapshot_groups is not None
                                and profile_pub_key in setup_snapshot_groups)):
                        pending_profile_structures.append(structure_event)
                    else:
                        queue_relay_gui_log(queues,
                                            f'Dropped group structure for unknown profile U:{profile_pub_key.onion_address[:5]}.')
                    continue
                handle_group_structure_claim(group_id,
                                             actor,
                                             members,
                                             queues,
                                             group_caches.get(profile_pub_key),
                                             ts,
                                             profile_pub_key,
                                             structure_header)
                processed_event = True

            if (setup_snapshot_groups is not None
                    and setup_snapshot_completed_at is not None
                    and not pending_profile_structures
                    and all(profile_pub_key in group_caches for profile_pub_key in setup_snapshot_groups)):
                reconcile_group_setup_snapshot(queues,
                                               group_caches,
                                               setup_snapshot_groups,
                                               setup_snapshot_completed_at)
                setup_snapshot_groups = None
                setup_snapshot_completed_at = None
                processed_event = True

            message_events = pending_profile_messages
            pending_profile_messages = []
            while group_mgmt_queue.qsize() > 0:
                message_events.append(group_mgmt_queue.get())
            for message_event in message_events:
                header, payload, pub_key_contact, message_profile_id, timestamp = message_event
                if message_profile_id not in group_caches:
                    if not profile_projection_seen:
                        pending_profile_messages.append(message_event)
                    else:
                        queue_relay_gui_log(queues,
                                            f'Dropped group event for unknown profile U:{message_profile_id.onion_address[:5]}.')
                    continue
                group_id_bytes, data = separate_header(payload, FieldLength.GROUP_ID)

                try:
                    message_group_id = GroupID(group_id_bytes)
                except ValidationError:
                    continue

                drain_existing_contact_updates(queues)

                handle_group_management_message(BytesGroupMsgData(data),
                                                message_group_id,
                                                header,
                                                pub_key_contact,
                                                queues,
                                                group_caches.get(message_profile_id),
                                                profile_pub_key = message_profile_id,
                                                timestamp       = timestamp)
                processed_event = True

            if not processed_event:
                time.sleep(0.01)

            if unit_testing and queues.unit_test.qsize() != 0:
                break


def delete_cached_group(queues      : 'RelayQueue',
                        group_cache : O[RelayGroupStructures],
                        deletion    : RelayGroupDeletion,
                        ) -> None:
    """Delete the cached group before acknowledging the deletion to the GUI."""
    group_id = deletion.group_id.hr_value
    if group_cache is None:
        queue_relay_gui_log(queues, f'Could not delete group {group_id}: Relay group cache unavailable.')
        return

    try:
        group_cache.remove_group(group_id)
    except OSError as error:
        queue_relay_gui_log(queues, f'Could not delete group {group_id}: {error}')
        return

    queues.relay_gui_group_events.put(deletion)


def handle_group_management_message(data            : BytesGroupMsgData,
                                    group_id        : GroupID,
                                    header          : DatagramHeader,
                                    pub_key_contact : OnionPublicKeyContact,
                                    queues          : 'O[RelayQueue]'         = None,
                                    group_cache     : O[RelayGroupStructures] = None,
                                    *,
                                    profile_pub_key : OnionPublicKeyProfile,
                                    timestamp       : O[datetime]             = None,
                                    ) -> None:
    """Validate and publish a contact's group management message."""
    trunc_addr = pub_key_contact.short_address
    members: list[OnionPublicKeyContact] = []

    if header in [DatagramHeader.GROUP_INVITE,     DatagramHeader.GROUP_JOIN,
                  DatagramHeader.GROUP_ADD_MEMBER, DatagramHeader.GROUP_REM_MEMBER]:

        if (len(data) % FieldLength.ONION_ADDRESS
                or len(data) // FieldLength.ONION_ADDRESS > SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX):
            return

        serialized_addresses = split_byte_string(data, FieldLength.ONION_ADDRESS)
        try:
            members = [OnionPublicKeyContact.from_onion_address_bytes(address)
                       for address in serialized_addresses]
        except (CheckInputError, ValidationError, UnicodeError, ValueError):
            return
        if header in [DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN]:
            if queues is not None:
                queue_relay_gui_log(queues, f'Group management message from {trunc_addr}')

        else:  # The outer header guard leaves only add-member or remove-member.
            if members:
                if queues is not None:
                    queue_relay_gui_log(queues, f'Group management message from {trunc_addr}')

    elif header == DatagramHeader.GROUP_EXIT_GROUP:
        if queues is not None:
            queue_relay_gui_log(queues, f'Group management message from {trunc_addr}')

    if queues is not None:
        if group_cache is not None:
            if not cache_group_event(group_cache,
                                     queues,
                                     group_id.hr_value,
                                     pub_key_contact.onion_address,
                                     header,
                                     tuple(member.onion_address for member in members)):
                return
        queue_relay_gui_group_event(queues,
                                    profile_pub_key.onion_address,
                                    header,
                                    group_id,
                                    pub_key_contact.onion_address,
                                    members)
        queue_receiver_group_notification(queues, header, group_id, pub_key_contact, profile_pub_key,
                                          members, timestamp or datetime.now())


def queue_receiver_group_notification(queues          : 'RelayQueue',
                                      header          : DatagramHeader,
                                      group_id        : GroupID,
                                      actor           : OnionPublicKeyContact,
                                      profile_pub_key : OnionPublicKeyProfile,
                                      members         : list[OnionPublicKeyContact],
                                      timestamp       : datetime,
                                      ) -> None:
    """Forward a contact's accepted membership announcement to Receiver."""
    notification: DatagramReceiverGroupNotification
    if header == DatagramHeader.GROUP_JOIN:
        notification = DatagramReceiverNotifyGroupJoin(group_id, profile_pub_key, actor, timestamp)
    elif header == DatagramHeader.GROUP_EXIT_GROUP:
        notification = DatagramReceiverNotifyGroupExit(group_id, profile_pub_key, actor, timestamp)
    elif header == DatagramHeader.GROUP_ADD_MEMBER and members:
        notification = DatagramReceiverNotifyGroupAddMember(group_id, profile_pub_key, actor, timestamp, tuple(members))
    elif header == DatagramHeader.GROUP_REM_MEMBER and members:
        notification = DatagramReceiverNotifyGroupRemMember(group_id, profile_pub_key, actor, timestamp, tuple(members))
    else:
        return

    try:
        queues.from_gmm_to_rxp_group_notifications.put_nowait(notification)
    except Full:
        queue_relay_gui_log(queues, 'Warning: Receiver group notification queue is full.')


def update_relay_group_caches(queues                     : 'RelayQueue',
                              program_id                 : ProgramID,
                              group_caches               : dict[OnionPublicKeyProfile, RelayGroupStructures],
                              cached_structures_replayed : set[OnionPublicKeyProfile],
                              ) -> tuple[dict[OnionPublicKeyProfile, RelayGroupStructures], set[OnionPublicKeyProfile]]:
    """Load isolated BufferKey-encrypted group caches for all Relay profiles."""
    profile_queue = queues.from_txp_to_gmm_profile_buffer_keys
    while profile_queue.qsize() > 0:
        profile_buffer_keys = profile_queue.get()
        replacement: dict[OnionPublicKeyProfile, RelayGroupStructures] = {}
        for profile_pub_key, buffer_key in profile_buffer_keys.items():
            cache = create_relay_group_cache(queues, buffer_key, program_id, profile_pub_key)
            if cache is not None:
                replacement[profile_pub_key] = cache
        group_caches = replacement
        cached_structures_replayed.intersection_update(group_caches)

    for cached_profile_id, group_cache in group_caches.items():
        if cached_profile_id in cached_structures_replayed:
            continue
        replay_cached_group_structures(queues, group_cache, cached_profile_id)
        cached_structures_replayed.add(cached_profile_id)

    return group_caches, cached_structures_replayed


def reconcile_group_setup_snapshot(queues          : 'RelayQueue',
                                   group_caches    : dict[OnionPublicKeyProfile, RelayGroupStructures],
                                   snapshot_groups : dict[OnionPublicKeyProfile, set[str]],
                                   timestamp       : datetime,
                                   ) -> None:
    """Delete cached groups omitted from a complete Transmitter setup batch."""
    for profile_pub_key, authoritative_group_ids in snapshot_groups.items():
        group_cache = group_caches.get(profile_pub_key)
        if group_cache is None:
            continue
        try:
            removed_group_ids = group_cache.reconcile_groups(authoritative_group_ids)
        except Exception as e:
            queue_relay_gui_log(
                queues,
                f'Failed to reconcile Relay group cache for profile U:{profile_pub_key.onion_address[:5]}: {e}')
            continue
        for group_id in removed_group_ids:
            handle_group_structure_claim(group_id,
                                         '',
                                         (),
                                         queues,
                                         group_cache     = None,
                                         ts              = timestamp,
                                         profile_pub_key = profile_pub_key,
                                         header          = DatagramHeader.GROUP_EXIT_GROUP)


def create_relay_group_cache(queues          : 'RelayQueue',
                             buffer_key      : 'BufferKey',
                             program_id      : ProgramID,
                             profile_pub_key : OnionPublicKeyProfile,
                             ) -> O[RelayGroupStructures]:
    """Create the encrypted group cache and log initialization failures."""
    try:
        return RelayGroupStructures(buffer_key, program_id, profile_pub_key=profile_pub_key)
    except Exception as e:
        queue_relay_gui_log(queues, f'Failed to load Relay group cache: {e}')
        return None


def replay_cached_group_structures(queues          : 'RelayQueue',
                                   group_cache     : RelayGroupStructures,
                                   profile_pub_key : OnionPublicKeyProfile,
                                   ) -> None:
    """Replay cached group claims into the Relay GUI after BufferKey setup."""
    for group_id, actor, members in group_cache.iter_claims():
        handle_group_structure_claim(group_id,
                                     actor,
                                     members,
                                     queues,
                                     group_cache     = None,
                                     ts              = datetime.now(),
                                     profile_pub_key = profile_pub_key)


def handle_group_structure_claim(group_id        : str,
                                 actor           : str,
                                 members         : tuple[str, ...],
                                 queues          : 'RelayQueue',
                                 group_cache     : O[RelayGroupStructures],
                                 ts              : datetime,
                                 profile_pub_key : OnionPublicKeyProfile,
                                 header          : DatagramHeader           = DatagramHeader.GROUP_STRUCTURE,
                                 ) -> None:
    """Validate, cache, and publish one complete membership claim."""
    try:
        group_id_obj = GroupID.from_string(group_id)
        if actor:
            OnionPublicKeyContact.from_onion_address(actor)
        member_pub_keys = [OnionPublicKeyContact.from_onion_address(member) for member in members]
    except (CheckInputError, ValidationError, UnicodeError, ValueError):
        return

    if group_cache is not None:
        if not cache_group_event(group_cache,
                                 queues,
                                 group_id_obj.hr_value,
                                 actor,
                                 header,
                                 members):
            return

    queue_relay_gui_group_event(queues,
                                profile_pub_key.onion_address,
                                header,
                                group_id_obj,
                                actor,
                                member_pub_keys,
                                ts)


def cache_group_event(group_cache : RelayGroupStructures,
                      queues      : 'RelayQueue',
                      group_id    : str,
                      actor       : str,
                      header      : DatagramHeader,
                      members     : tuple[str, ...],
                      ) -> bool:
    """Apply one group event and report whether it may be published to the GUI."""
    try:
        group_cache.apply_event(group_id, actor, header, members)
    except Exception as e:
        queue_relay_gui_log(queues, f'Failed to update Relay group cache for group {group_id}: {e}')
        return False
    return True


def drain_existing_contact_updates(queues: 'RelayQueue') -> None:
    """Drain contact-management updates consumed by this process."""
    queue = queues.from_rec_to_gmm_group_mgmt

    while queue.qsize() > 0:
        queue.get()
