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

from dataclasses import replace
from datetime import datetime
from multiprocessing.queues import Queue
from queue import Empty
from typing import Optional as O, TYPE_CHECKING, TypeVar

from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupProgress, RatchetCatchupRequest
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.packet_tracking import PacketDirection, PacketTrackingEvent
from src.common.statics import FileReceptionMode, MonitorQueueSignal
from src.common.utils.io_replay import clear_packet_history
from src.datagrams.rp_rx.group_notification import (
    DatagramReceiverNotifyGroupAddMember,
    DatagramReceiverNotifyGroupExit,
    DatagramReceiverNotifyGroupJoin,
)
from src.gui.common.packet_tracking.persistence import persist_packet_tracking_event
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay, FileTransferDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.event_models import (
    ReceiverContactStatusEvent,
    ReceiverConversationEvent,
    ReceiverEmptyLogEvent,
    ReceiverHistoryLoadEvent,
    ReceiverMessageSearchEvent,
    ReceiverProfileStatusEvent,
    ReceiverWhoisGroupIDEvent,
    ReceiverWhoisGroupMemberEvent,
)

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings


_QueueValue = TypeVar('_QueueValue')


def _drain_queue(queue: Queue[_QueueValue]) -> list[_QueueValue]:
    """Drain the values currently available from one multiprocessing queue."""
    values: list[_QueueValue] = []

    while True:
        try:
            values.append(queue.get_nowait())
        except Empty:
            return values


class ReceiverEventDrain:
    """Queue-drain adapter methods for Receiver GUI polling."""
    queues       : 'RxQueue'
    settings     : 'Settings'
    contact_list : 'ContactList'
    group_list   : 'GroupList'
    profiles     : 'ProfileDirectory'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def drain_ratchet_catchup_events(self) -> list[RatchetCatchupRequest | RatchetCatchupProgress]:
        """Read pending Receiver catch-up prompts and progress changes."""
        return _drain_queue(self.queues.receiver_ratchet_events)

    def reply_to_ratchet_catchup(self, request_id: bytes, accepted: bool) -> None:
        """Send a confirmation or cancellation for a specific ratchet jump."""
        self.queues.receiver_ratchet_decisions.put((request_id, accepted))

    def drain_process_monitor_signal(self) -> O[MonitorQueueSignal]:
        """Return the next Receiver process monitor signal, when available."""
        try:
            return self.queues.to_process_monitor.get_nowait()
        except Empty:
            return None

    def drain_latest_profile_selection(self) -> O[bytes]:
        """Return the latest authenticated profile selection from Transmitter."""
        selections = _drain_queue(self.queues.receiver_profile_selection)
        return bytes(selections[-1]) if selections else None

    def drain_latest_window_selection(self) -> O[bytes]:
        """Return the latest authenticated Receiver window selection."""
        selections = _drain_queue(self.queues.receiver_window_selection)
        return bytes(selections[-1]) if selections else None

    def has_local_key_setup_completion(self, imported_lkpk_hash: O[LKPKHash]) -> bool:
        """Drain completions and accept only the key imported in the active setup."""
        completed_hashes = _drain_queue(self.queues.receiver_local_key_setup_done)
        return imported_lkpk_hash is not None and imported_lkpk_hash in completed_hashes

    def has_lock_screen_request(self) -> bool:
        """Return True when Transmitter sent an encrypted Receiver lock command."""
        return bool(_drain_queue(self.queues.receiver_lock_screen))

    def has_screen_clear_request(self) -> bool:
        """Return True when Transmitter sent an encrypted Receiver screen-clear command."""
        return bool(_drain_queue(self.queues.receiver_screen_clear))

    def drain_screen_reset_events(self) -> list[str]:
        """Return Receiver window UIDs whose ephemeral GUI message log should be reset."""
        return [bytes(window_uid).hex() for window_uid in _drain_queue(self.queues.receiver_screen_resets)]

    def drain_confirmation_code_clears(self) -> list[str]:
        """Return contact window UIDs whose confirmation code should be removed."""
        return [bytes(window_uid).hex() for window_uid in _drain_queue(self.queues.receiver_confirmation_code_clears)]

    def drain_conversation_moves(self) -> list[tuple[str, str]]:
        """Return authenticated changes to a contact conversation's identity."""
        return [(old_uid.hex(), new_uid.hex())
                for old_uid, new_uid in _drain_queue(self.queues.receiver_conversation_moves)]

    def drain_master_password_change_requests(self) -> bool:
        """Return whether an encrypted command requested the Receiver password popover."""
        return bool(_drain_queue(self.queues.receiver_master_password_change_requests))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Conversation and Display Events                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def drain_passthrough_directories(self) -> list[str]:
        """Return directories opened after successful Passthrough storage."""
        return _drain_queue(self.queues.receiver_passthrough_directories)

    def drain_system_events(self) -> list[MessageDisplay]:
        """Return system events emitted by the Receiver output process."""
        return [MessageDisplay(timestamp = timestamp,
                               sender    = 'System',
                               content   = message,
                               whisper   = False,
                               system    = True,
                               event     = False)
                for timestamp, message in _drain_queue(self.queues.receiver_system_messages)]

    def drain_conversation_events(self) -> list[ReceiverConversationEvent]:
        """Return live conversation events emitted by the Receiver output process."""
        events: list[ReceiverConversationEvent] = []

        for queue_data in _drain_queue(self.queues.receiver_gui_messages):
            (window_uid, timestamp, sender, content, whisper, system, event, is_from_user,
             file_name, file_size, file_path, delete_at, message_id, revisions) = queue_data
            events.append(ReceiverConversationEvent(uid     = bytes(window_uid).hex(),
                                                    message = MessageDisplay(timestamp    = timestamp,
                                                                             sender       = sender,
                                                                             content      = content,
                                                                             whisper      = whisper,
                                                                             system       = system,
                                                                             event        = event,
                                                                             is_from_user = is_from_user,
                                                                             file_name    = file_name,
                                                                             file_size    = file_size,
                                                                             file_path    = file_path,
                                                                             delete_at    = delete_at,
                                                                             message_id   = message_id,
                                                                             revisions    = revisions)))

        return events

    def drain_group_notifications(self) -> list[ReceiverConversationEvent]:
        """Show Relay membership announcements in existing profile-owned groups."""
        events: list[ReceiverConversationEvent] = []

        for datagram in _drain_queue(self.queues.datagram_group_notifications):
            profile = datagram.profile_pub_key
            if not self.group_list.has_group_id(datagram.group_id, profile):
                continue

            uid   = str(WindowUID.for_profile_group(profile, datagram.group_id))
            actor = self._group_member_name(datagram.actor, profile)
            if isinstance(datagram, DatagramReceiverNotifyGroupJoin):
                notices = [f'{actor} joined the group.']
            elif isinstance(datagram, DatagramReceiverNotifyGroupExit):
                notices = [f'{actor} has left the group. Warning: Until you remove {actor} from the group '
                           'your messages to this group will still be sent to them.']
            else:
                names = [self._group_member_name(member, profile) for member in datagram.members]
                if isinstance(datagram, DatagramReceiverNotifyGroupAddMember):
                    notices = [f'{actor} added {name} to the group.' for name in names]
                else:
                    notices = [f'{actor} removed {name} from their group.' for name in names]

            for notice in notices:
                message = MessageDisplay(timestamp        = datagram.ts,
                                         sender           = '',
                                         content          = notice,
                                         whisper          = False,
                                         system           = False,
                                         event            = True,
                                         group_membership = True)
                events.append(ReceiverConversationEvent(uid, message))

        return events

    def _group_member_name(self,
                           member  : OnionPublicKeyContact,
                           profile : 'OnionPublicKeyProfile',
                           ) -> str:
        """Resolve a group announcement identity within the owning profile."""
        try:
            contact = self.contact_list.get_contact_by_pub_key(member, profile)
        except KeyError:
            return member.short_address
        return contact.nick.value

    def drain_message_history_load_events(self) -> list[ReceiverHistoryLoadEvent]:
        """Return Receiver windows whose stored history should be rendered in the GUI."""
        return [ReceiverHistoryLoadEvent(uid         = bytes(window_uid).hex(),
                                         msg_to_load = msg_to_load,
                                         since       = since)
                for window_uid, msg_to_load, since in _drain_queue(self.queues.receiver_message_history_loads)]

    def drain_empty_log_events(self) -> list[ReceiverEmptyLogEvent]:
        """Return empty Receiver export results emitted after encrypted commands."""
        return [ReceiverEmptyLogEvent(uid    = bytes(window_uid).hex(),
                                      export = bool(export))
                for window_uid, export in _drain_queue(self.queues.receiver_empty_log_accesses)]

    def drain_message_search_events(self) -> list[ReceiverMessageSearchEvent]:
        """Return full search queries accepted by Receiver's command worker."""
        return [ReceiverMessageSearchEvent(bytes(uid).hex(), query, include_history)
                for uid, query, include_history in _drain_queue(self.queues.receiver_message_searches)]

    def drain_accent_colors(self) -> list[str]:
        """Return accent color updates sent by Transmitter."""
        return [str(color) for color in _drain_queue(self.queues.receiver_gui_accent_colors)]

    def drain_contact_address_scopes(self) -> list[str]:
        """Return contact-account display scopes sent by Transmitter."""
        return [str(scope) for scope in _drain_queue(self.queues.receiver_gui_contact_address_scopes)]

    def drain_group_id_scopes(self) -> list[str]:
        """Return group-ID display scopes sent by Transmitter."""
        return [str(scope) for scope in _drain_queue(self.queues.receiver_gui_group_id_scopes)]

    def drain_profile_address_scopes(self) -> list[str]:
        """Return profile-account display scopes sent by Transmitter."""
        return [str(scope) for scope in _drain_queue(self.queues.receiver_gui_profile_address_scopes)]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Packet Tracking and File Progress                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def drain_packet_tracking_events(self) -> list[PacketTrackingEvent]:
        """Return packet-tracking events emitted by Receiver workers."""
        events: list[PacketTrackingEvent] = []

        for queued_event in _drain_queue(self.queues.packet_tracking_events):
            event = self._with_receiver_packet_nick(queued_event)
            persist_packet_tracking_event(self.settings.program_id, event)
            events.append(event)

        return events

    def drain_packet_tracking_history_clear(self) -> bool:
        """Consume packet-history clear notifications and enforce persistence cleanup."""
        cleared = bool(_drain_queue(self.queues.packet_tracking_history_clear))
        if cleared:
            clear_packet_history(self.settings.program_id)
        return cleared

    def _with_receiver_packet_nick(self, event: PacketTrackingEvent) -> PacketTrackingEvent:
        """Add Receiver-local contact nick metadata when the packet event exposes an address."""
        metadata = event.metadata
        if event.direction is not PacketDirection.RECEIVER_FROM_RELAY or metadata is None:
            return event
        if metadata.nick or not metadata.src_dst_full:
            return event

        try:
            onion_pub_key = OnionPublicKeyContact.from_onion_address(metadata.src_dst_full)
            if not self.contact_list.has_pub_key(onion_pub_key):
                return event
            nick = self.contact_list.get_nick_by_pub_key(onion_pub_key).value
        except (KeyError, UnicodeDecodeError, SoftError, ValidationError, ValueError):
            return event

        return replace(event, metadata=replace(metadata, nick=nick))

    def drain_file_transfer_updates(self) -> O[list[FileTransferDisplay | PendingFileNotice]]:
        """Return the latest Receiver file progress and pending decisions."""
        snapshots = _drain_queue(self.queues.receiver_file_transfers)
        if not snapshots:
            return None

        updates: list[FileTransferDisplay | PendingFileNotice] = []
        for row in snapshots[-1]:
            if isinstance(row, PendingFileNotice):
                updates.append(row)
            else:
                updates.append(FileTransferDisplay(*row))
        return updates

    def decide_contact_file(self, file_id: bytes, accept: bool) -> None:
        """Forward a Receiver-side file decision to the process holding its bytes."""
        self.queues.receiver_file_decisions.put((file_id, accept))

    def drain_file_reception_progress(self) -> list[FileReceptionDisplay]:
        """Resolve multicast fragment assembly progress to Receiver conversations."""
        updates: list[FileReceptionDisplay] = []

        for fragment, current in _drain_queue(self.queues.receiver_file_reception_progress):
            try:
                if not self.contact_list.has_onion_pub_key(fragment.pub_key_contact, fragment.profile_pub_key):
                    continue
                contact = self.contact_list.get_contact_by_pub_key(fragment.pub_key_contact, fragment.profile_pub_key)
            except (KeyError, TypeError, ValueError):
                continue
            if contact.is_blocked or contact.file_reception == FileReceptionMode.REJECT_AUTOMATICALLY:
                continue

            uid = str(WindowUID.for_contact(contact))
            total = fragment.packet_total
            current = max(0, min(total, int(current)))
            transfer_id = f'multicast:{uid}:{fragment.ts.isoformat()}:{total}'
            updates.append(FileReceptionDisplay(transfer_id = transfer_id,
                                                uid         = uid,
                                                sender      = contact.nick.value,
                                                file_name   = 'Receiving file',
                                                size        = '',
                                                percent     = current / total,
                                                current     = current,
                                                total       = total,
                                                timestamp   = fragment.ts))

        return updates

    def drain_contact_psk_import_requests(self) -> list[str]:
        """Return Receiver contact UIDs whose PSK import dialog should open."""
        return [bytes(window_uid).hex()
                for window_uid in _drain_queue(self.queues.receiver_contact_psk_imports)]

    def drain_psk_import_warnings(self) -> list[datetime]:
        """Return PSK import warnings emitted by the Receiver output process."""
        return _drain_queue(self.queues.receiver_psk_import_warnings)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Contact and Profile Presence                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def drain_contact_status_events(self) -> list[ReceiverContactStatusEvent]:
        """Return contact online/offline events emitted by Relay Program."""
        return [ReceiverContactStatusEvent(timestamp = datagram.ts,
                                           uid       = datagram.uid,
                                           is_online = datagram.is_online)
                for datagram in _drain_queue(self.queues.datagram_contact_online_statuses)]

    def drain_profile_status_events(self) -> list[ReceiverProfileStatusEvent]:
        """Apply online and offline profile reports from Relay."""
        events: list[ReceiverProfileStatusEvent] = []

        for datagram in _drain_queue(self.queues.datagram_profile_online_statuses):
            try:
                accepted = self.profiles.apply_observed_status(datagram.profile_pub_key,
                                                               datagram.is_online,
                                                               datagram.generation)
            except KeyError:
                continue
            if not accepted:
                continue
            events.append(ReceiverProfileStatusEvent(timestamp   = datagram.ts,
                                                     address     = datagram.profile_pub_key.onion_address,
                                                     is_online   = datagram.is_online,
                                                     generation  = datagram.generation,
                                                     reason_code = datagram.reason_code))

        return events

    def drain_whois_group_member_events(self) -> list[ReceiverWhoisGroupMemberEvent]:
        """Resolve requested group-member addresses against Receiver's contact list."""
        events: list[ReceiverWhoisGroupMemberEvent] = []

        for datagram in _drain_queue(self.queues.datagram_whois_group_members):
            try:
                contact = self.contact_list.get_contact_by_address_or_nick(datagram.onion_address,
                                                                           datagram.profile_pub_key)
            except KeyError:
                continue

            events.append(ReceiverWhoisGroupMemberEvent(timestamp = datagram.ts,
                                                        address   = datagram.onion_address,
                                                        nick      = contact.nick.value))

        return events

    def drain_whois_group_id_events(self) -> list[ReceiverWhoisGroupIDEvent]:
        """Resolve requested group IDs against Receiver's profile-owned group list."""
        events: list[ReceiverWhoisGroupIDEvent] = []

        for datagram in _drain_queue(self.queues.datagram_whois_group_ids):
            try:
                group = self.group_list.get_group_by_id(datagram.group_id, datagram.profile_pub_key)
            except KeyError:
                group_name = None
            else:
                group_name = group.group_name.value

            events.append(ReceiverWhoisGroupIDEvent(timestamp  = datagram.ts,
                                                    group_id   = str(datagram.group_id),
                                                    group_name = group_name))

        return events
