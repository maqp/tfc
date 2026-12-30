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

import os
import struct
import time

from collections import deque
from datetime import datetime
from queue import Full
from typing import Optional as O, TYPE_CHECKING, TypeAlias

from src.backend.receiver.packet_tracking import (
    emit_receiver_corrupt,
    emit_receiver_corrupt_packet_id,
    emit_receiver_missed,
    emit_receiver_received,
)
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CheckInputError, ignored, SoftError, ValidationError
from src.common.gateway.gateway import is_local_key_packet
from src.common.gateway.serial_receive import SerialPacketDelivery
from src.common.statics import DatagramHeader, FieldLength, ReceiverLimits, ReplayLimits
from src.common.types_compound import MulticastFileFragmentDict
from src.common.types_custom import BoolUnitTesting
from src.common.utils.encoding import bytes_to_int
from src.common.utils.io_replay import split_numbered_packet
from src.common.utils.strings import separate_headers
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.group_notification import DatagramReceiverGroupNotification, GROUP_NOTIFICATION_TYPES
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RxQueue


ReceiverDispatchDatagram: TypeAlias = (DatagramReceiverLocalKey
                                       | DatagramReceiverCommand
                                       | DatagramFilePassthrough
                                       | DatagramIncomingMessage
                                       | DatagramOutgoingMessage
                                       | DatagramContactOnlineStatus
                                       | DatagramProfileOnlineStatus
                                       | DatagramWhoisGroupMember
                                       | DatagramWhoisGroupID
                                       | DatagramReceiverGroupNotification
                                       | DatagramFileMulticastFragment
                                       | DatagramClassifyCommit
                                       | DatagramClassifyFileCancel
                                       | DatagramClassifyFileFragment)


def cache_file_fragment(fragment_cache : dict['OnionPublicKeyContact | WindowUID', list[DatagramFileMulticastFragment]],
                        fragment       : DatagramFileMulticastFragment,
                        ) -> O[DatagramFileMulticast]:
    """Cache a fragment within aggregate limits and return a complete file when ready."""
    cache_key        = file_fragment_cache_key(fragment)
    cached_fragments = fragment_cache.get(cache_key, [])

    # Retain earlier arrivals with the same transfer metadata when fragment 1 arrives late.
    if fragment.packet_number == 1:
        cached_fragments = [cached for cached in cached_fragments
                            if cached.ts == fragment.ts and cached.packet_total == fragment.packet_total]

    cached_fragments = [cached for cached in cached_fragments if cached.packet_number != fragment.packet_number]
    cached_fragments.append(fragment)

    # Include replacements in the budget without retaining rejected sender identities or payloads.
    fragment_count = len(cached_fragments)
    fragment_bytes = sum(len(cached.payload_fragment) for cached in cached_fragments)
    for sender_key, sender_fragments in fragment_cache.items():
        if sender_key == cache_key:
            continue
        fragment_count += len(sender_fragments)
        fragment_bytes += sum(len(cached.payload_fragment) for cached in sender_fragments)

    if (fragment_count > ReceiverLimits.FILE_FRAGMENT_CACHE_COUNT
            or fragment_bytes > ReceiverLimits.FILE_FRAGMENT_CACHE_BYTES):
        raise ValidationError('File fragment cache limit exceeded; fragment discarded. '
                              'Restart Receiver to clear abandoned transfers, then resend incomplete files.')

    fragment_cache[cache_key] = cached_fragments

    if len(cached_fragments) < fragment.packet_total:
        return None

    try:
        datagram = DatagramFileMulticast.from_fragments(cached_fragments)
    except ValidationError:
        fragment_cache.pop(cache_key, None)
        raise

    fragment_cache.pop(cache_key, None)
    return datagram


def file_fragment_cache_key(fragment: DatagramFileMulticastFragment,) -> WindowUID:
    """Return the sender-scoped key used to assemble multicast file fragments."""
    return WindowUID.for_profile_contact(fragment.profile_pub_key, fragment.pub_key_contact)


def process_dispatcher(queues    : 'RxQueue',
                       gateway   : 'Gateway',
                       unit_test : BoolUnitTesting = BoolUnitTesting(False)
                       ) -> None:
    """\
    Process that decodes packets from `process_gateway_reader`,
    and that forwards them to queues, that the `process_output`
    reads in prioritized order.
    """
    gateway_queue = queues.from_gwr_to_dispatcher_datagrams

    fragment_cache                  : MulticastFileFragmentDict = {}
    expected_packet_number          : O[int]                    = None
    missing_packet_numbers          : set[int]                  = set()
    tracking_missing_packet_numbers : set[int]                  = set()

    # Retain no more correlations than a later missing-packet gap can consume.
    pending_unknown_corrupt: deque[tuple[datetime, bytes]] = deque(maxlen=ReplayLimits.RECEIVER_MISSING_PACKET_MAX)

    unknown_corrupt_limit_reported = False

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            while queues.replay_cache_clear.qsize():
                queues.replay_cache_clear.get()
                fragment_cache                 .clear()
                missing_packet_numbers         .clear()
                tracking_missing_packet_numbers.clear()
                pending_unknown_corrupt        .clear()

                unknown_corrupt_limit_reported = False

            # Wait until a packet is available
            if gateway_queue.qsize() == 0:
                time.sleep(0.01)

            # We ignore the `process_gateway_reader` timestamp, and instead use
            # the received-from-contact-timestamp bundled by the Relay Program.
            _timestamp, packet = gateway_queue.get()

            # Serial deliveries are validated by the breadth collector.
            # Raw transport frames retain dispatcher decoding and corrupt reporting.
            if isinstance(packet, SerialPacketDelivery):
                packet = packet.packet
            else:
                try:
                    packet = gateway.detect_errors(packet, output=False)
                except SoftError as e:
                    if is_local_key_packet(packet, qubes=gateway.settings.qubes):
                        queue_system_message(queues, e.message)
                        continue

                    corrupt_packet_number, corrupt_correlation_id = emit_receiver_corrupt(queues.packet_tracking_events,
                                                                                          _timestamp,
                                                                                          packet,
                                                                                          gateway)
                    if corrupt_packet_number is not None:
                        expected_packet_number = track_corrupt_receiver_packet(queues,
                                                                               _timestamp,
                                                                               corrupt_packet_number,
                                                                               expected_packet_number,
                                                                               missing_packet_numbers,
                                                                               tracking_missing_packet_numbers,
                                                                               gateway.settings.program_id)
                    elif corrupt_correlation_id is not None:
                        if (len(pending_unknown_corrupt) == ReplayLimits.RECEIVER_MISSING_PACKET_MAX
                                and not unknown_corrupt_limit_reported):
                            queue_system_message(queues, 'Warning! Unknown corrupt-packet tracking limit exceeded. '
                                                         'Oldest corrupt observations will no longer be matched to '
                                                         'packet numbers as newer observations replace them.')
                            unknown_corrupt_limit_reported = True
                        pending_unknown_corrupt.append((_timestamp, corrupt_correlation_id))
                    queue_system_message(queues, e.message)
                    continue

            # Local Key delivery also works directly from Source, without a counter or Relay timestamp.
            if is_local_key_packet(packet):
                dispatch_receiver_packet(queues, fragment_cache, packet)
                if unit_test:
                    break
                continue

            # ┌──────────────────────┐
            # │ Track packet numbers │
            # └──────────────────────┘
            packet_number, packet = split_numbered_packet(packet)

            # Check before reconciliation or gap expansion can allocate missing IDs.
            if expected_packet_number is None:
                new_missing_count = min(len(pending_unknown_corrupt), max(0, packet_number - 1))
            else:
                new_missing_count = max(0, packet_number - expected_packet_number)
            if new_missing_count > ReplayLimits.RECEIVER_MISSING_PACKET_MAX - len(tracking_missing_packet_numbers):
                queue_system_message(queues, f'Warning! Discarded Relay packet {packet_number}: '
                                             'missing-packet tracking limit exceeded. '
                                             'Resend missing packets or restart Receiver to reset tracking.')
                continue

            expected_packet_number = reconcile_unknown_receiver_corrupt_packets(queues,
                                                                                pending_unknown_corrupt,
                                                                                packet_number,
                                                                                expected_packet_number,
                                                                                missing_packet_numbers,
                                                                                tracking_missing_packet_numbers,
                                                                                gateway.settings.program_id)
            if len(pending_unknown_corrupt) < ReplayLimits.RECEIVER_MISSING_PACKET_MAX:
                unknown_corrupt_limit_reported = False

            if expected_packet_number is None:
                expected_packet_number = packet_number + 1

            elif packet_number in tracking_missing_packet_numbers:
                tracking_missing_packet_numbers.discard(packet_number)
                missing_packet_numbers.discard(packet_number)

            elif packet_number < expected_packet_number:
                continue

            elif packet_number > expected_packet_number:
                skipped_packet_numbers = range(expected_packet_number, packet_number)
                for missing_packet_number in skipped_packet_numbers:
                    emit_receiver_missed(queues.packet_tracking_events,
                                         _timestamp,
                                         missing_packet_number,
                                         gateway.settings.program_id)
                    tracking_missing_packet_numbers.add(missing_packet_number)

                expected_packet_number = packet_number + 1

            else:
                expected_packet_number = packet_number + 1

            # Receiver cannot request manual resends without a feedback side channel.
            # Deliver later packets immediately, including late finite-repeat copies.
            received_metadata = dispatch_receiver_packet(queues, fragment_cache, packet)
            if received_metadata is None:
                continue

            ts, header, payload, datagram = received_metadata
            emit_receiver_received(queues.packet_tracking_events,
                                   ts,
                                   packet_number,
                                   header,
                                   payload,
                                   datagram,
                                   gateway.settings.program_id)

            if unit_test:
                break


def track_corrupt_receiver_packet(queues                          : 'RxQueue',
                                  timestamp                       : datetime,
                                  packet_number                   : int,
                                  expected_packet_number          : O[int],
                                  missing_packet_numbers          : set[int],
                                  tracking_missing_packet_numbers : set[int],
                                  namespace                       : str,
                                  ) -> int:
    """Track a corrupt packet, rejecting jumps that exceed the missing-ID budget."""
    if expected_packet_number is not None and packet_number >= expected_packet_number:
        new_missing_count = packet_number - expected_packet_number + 1
        if new_missing_count > ReplayLimits.RECEIVER_MISSING_PACKET_MAX - len(tracking_missing_packet_numbers):
            queue_system_message(queues, f'Warning! Ignored corrupt Relay packet number {packet_number}: '
                                         'missing-packet tracking limit exceeded. '
                                         'Resend missing packets or restart Receiver to reset tracking.')
            return expected_packet_number

    if expected_packet_number is None:
        expected_packet_number = packet_number + 1

    elif packet_number > expected_packet_number:
        skipped_packet_numbers = range(expected_packet_number, packet_number)
        for missing_packet_number in skipped_packet_numbers:
            emit_receiver_missed(queues.packet_tracking_events,
                                 timestamp,
                                 missing_packet_number,
                                 namespace)
            tracking_missing_packet_numbers.add(missing_packet_number)
        missing_packet_numbers.update(skipped_packet_numbers)
        expected_packet_number = packet_number + 1

    elif packet_number == expected_packet_number:
        expected_packet_number = packet_number + 1

    elif packet_number < expected_packet_number and packet_number not in missing_packet_numbers:
        return expected_packet_number

    missing_packet_numbers.add(packet_number)
    tracking_missing_packet_numbers.add(packet_number)
    return expected_packet_number


def reconcile_unknown_receiver_corrupt_packets(queues                          : 'RxQueue',
                                               pending_unknown_corrupt         : deque[tuple[datetime, bytes]],
                                               packet_number                   : int,
                                               expected_packet_number          : O[int],
                                               missing_packet_numbers          : set[int],
                                               tracking_missing_packet_numbers : set[int],
                                               namespace                       : str,
                                               ) -> O[int]:
    """Assign exact packet IDs to unknown Receiver corrupt rows once a later packet exposes the gap."""
    if not pending_unknown_corrupt:
        return expected_packet_number

    if expected_packet_number is None:
        corrupt_count = min(len(pending_unknown_corrupt), max(0, packet_number - 1))
        first_corrupt_packet_number = packet_number - corrupt_count
    elif packet_number > expected_packet_number:
        corrupt_count = min(len(pending_unknown_corrupt), packet_number - expected_packet_number)
        first_corrupt_packet_number = expected_packet_number
    else:
        return expected_packet_number

    if corrupt_count <= 0:
        return expected_packet_number

    for offset in range(corrupt_count):
        timestamp, correlation_id = pending_unknown_corrupt.popleft()
        corrupt_packet_number     = first_corrupt_packet_number + offset
        emit_receiver_corrupt_packet_id(queues.packet_tracking_events,
                                        timestamp,
                                        corrupt_packet_number,
                                        correlation_id,
                                        namespace)
        missing_packet_numbers.add(corrupt_packet_number)
        tracking_missing_packet_numbers.add(corrupt_packet_number)

    if expected_packet_number is None:
        return None
    return expected_packet_number + corrupt_count


def dispatch_receiver_packet(queues         : 'RxQueue',
                             fragment_cache : MulticastFileFragmentDict,
                             packet         : bytes,
                             ) -> O[tuple[datetime, bytes, bytes, ReceiverDispatchDatagram]]:
    """Validate and dispatch one Receiver packet payload."""
    # ┌──────────────────┐
    # │ Validate Headers │
    # └──────────────────┘
    try:
        is_local_key     = packet[:FieldLength.DATAGRAM_HEADER] == DatagramHeader.LOCAL_KEY
        timestamp_length = 0 if is_local_key else FieldLength.TIMESTAMP_LONG

        header, ts_bytes, payload = separate_headers(packet, [FieldLength.DATAGRAM_HEADER, timestamp_length])
    except ValueError:
        queue_system_message(queues, 'Error: Received packet incorrect number of headers.')
        return None

    if header not in [DatagramHeader.LOCAL_KEY,
                      DatagramHeader.MESSAGE,
                      DatagramHeader.FILE,
                      DatagramHeader.CLASSIFY_COMMIT,
                      DatagramHeader.CLASSIFY_FILE_CANCEL,
                      DatagramHeader.CLASSIFY_FILE_FRAGMENT,
                      DatagramHeader.COMMAND,
                      DatagramHeader.PASSTHROUGH_FILE,
                      DatagramHeader.CONTACT_STATUS,
                      DatagramHeader.PROFILE_STATUS,
                      DatagramHeader.WHOIS_GROUP_MEMBER,
                      DatagramHeader.WHOIS_GROUP_ID] and header not in GROUP_NOTIFICATION_TYPES:
        queue_system_message(queues, f'Error: Received packet had unknown header {header!r}.')
        return None

    if is_local_key:
        ts = datetime.now()
    else:
        try:
            ts = datetime.strptime(str(bytes_to_int(ts_bytes)), '%Y%m%d%H%M%S%f')
        except (ValueError, struct.error):
            queue_system_message(queues, 'Error: Failed to decode timestamp in the received packet.')
            return None

    # ┌─────────────────┐
    # │ Process Payload │
    # └─────────────────┘
    try:
        if header == DatagramHeader.LOCAL_KEY:
            local_key_datagram = DatagramReceiverLocalKey.from_rep_rxp_bytes(ts, payload)
            queues.datagram_local_keys.put_nowait(local_key_datagram)
            return ts, header, payload, local_key_datagram

        elif header == DatagramHeader.COMMAND:
            command_datagram = DatagramReceiverCommand.from_rep_rxp_bytes(ts, payload)
            queues.datagram_commands.put_nowait(command_datagram)
            return ts, header, payload, command_datagram

        elif header == DatagramHeader.PASSTHROUGH_FILE:
            passthrough_datagram = DatagramFilePassthrough.from_rep_rxp_bytes(ts, payload)
            queues.datagram_commands.put_nowait(passthrough_datagram)
            return ts, header, payload, passthrough_datagram

        elif header == DatagramHeader.MESSAGE:
            message_datagram = DatagramIncomingMessage.from_rep_rxp_bytes(ts, payload)
            queues.datagram_messages.put_nowait(message_datagram)
            return ts, header, payload, message_datagram

        elif header == DatagramHeader.CONTACT_STATUS:
            contact_status_datagram = DatagramContactOnlineStatus.from_rep_rxp_bytes(ts, payload)
            queues.datagram_contact_online_statuses.put_nowait(contact_status_datagram)
            return ts, header, payload, contact_status_datagram

        elif header == DatagramHeader.PROFILE_STATUS:
            profile_status_datagram = DatagramProfileOnlineStatus.from_rep_rxp_bytes(ts, payload)
            queues.datagram_profile_online_statuses.put_nowait(profile_status_datagram)
            return ts, header, payload, profile_status_datagram

        elif header == DatagramHeader.WHOIS_GROUP_MEMBER:
            whois_group_member_datagram = DatagramWhoisGroupMember.from_rep_rxp_bytes(ts, payload)
            queues.datagram_whois_group_members.put_nowait(whois_group_member_datagram)
            return ts, header, payload, whois_group_member_datagram

        elif header == DatagramHeader.WHOIS_GROUP_ID:
            whois_group_id_datagram = DatagramWhoisGroupID.from_rep_rxp_bytes(ts, payload)
            queues.datagram_whois_group_ids.put_nowait(whois_group_id_datagram)
            return ts, header, payload, whois_group_id_datagram

        elif header in GROUP_NOTIFICATION_TYPES:
            group_notification = GROUP_NOTIFICATION_TYPES[header].from_rep_rxp_bytes(ts, payload)
            queues.datagram_group_notifications.put_nowait(group_notification)
            return ts, header, payload, group_notification

        elif header in (DatagramHeader.CLASSIFY_COMMIT,
                        DatagramHeader.CLASSIFY_FILE_CANCEL,
                        DatagramHeader.CLASSIFY_FILE_FRAGMENT):
            classify_datagram: DatagramClassifyCommit | DatagramClassifyFileCancel | DatagramClassifyFileFragment

            if header == DatagramHeader.CLASSIFY_COMMIT:
                classify_datagram = DatagramClassifyCommit.from_rep_rxp_bytes(ts, payload)
            elif header == DatagramHeader.CLASSIFY_FILE_CANCEL:
                classify_datagram = DatagramClassifyFileCancel.from_rep_rxp_bytes(ts, payload)
            else:
                classify_datagram = DatagramClassifyFileFragment.from_rep_rxp_bytes(ts, payload)

            queues.datagram_classify_files.put_nowait(classify_datagram)
            return ts, header, payload, classify_datagram

        elif header == DatagramHeader.FILE:
            file_fragment_datagram = DatagramFileMulticastFragment.from_rep_rxp_bytes(ts, payload)
            if os.environ.get('TFC_E2E_FILE_TRACE') == '1':
                queue_system_message(queues, f'E2E Receiver parsed file fragment '
                                      f'{file_fragment_datagram.packet_number}/'
                                      f'{file_fragment_datagram.packet_total}')
            file_datagram    = cache_file_fragment(fragment_cache, file_fragment_datagram)
            progress_current = (file_fragment_datagram.packet_total if file_datagram is not None
                                else len(fragment_cache.get(file_fragment_cache_key(file_fragment_datagram), [])))

            # Progress is advisory; a paused GUI must not stop file reception.
            try:
                queues.receiver_file_reception_progress.put_nowait((file_fragment_datagram, progress_current))
            except Full:
                pass
            if file_datagram is not None:
                queues.datagram_mc_files.put_nowait(file_datagram)
                if os.environ.get('TFC_E2E_FILE_TRACE') == '1':
                    queue_system_message(queues, 'E2E Receiver queued complete file')
            return ts, header, payload, file_fragment_datagram

        else:
            raise ValueError(f'Unknown header {header!r}.')

    except Full:
        queue_system_message(queues, 'Warning: Receiver datagram queue is full; packet discarded. '
                                     'Resend missing packets from Source.')
        return None
    except (CheckInputError, SoftError, ValidationError, ValueError) as e:
        queue_system_message(queues, f'Error: Received packet payload failed validation. {e.args[0]}')
        return None

def queue_system_message(queues: 'RxQueue', message: str, timestamp: O[datetime] = None) -> None:
    """Queue a system message, or report queue overflow without packet contents."""
    try:
        queues.receiver_system_messages.put_nowait((timestamp or datetime.now(), message))
    except Full:
        pass  # Ignore if queue is full.
