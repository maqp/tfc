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

from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional as O, TYPE_CHECKING

from src.backend.relay.commands.relay_command_dispatcher import dispatch_relay_command
from src.backend.relay.entities import RelayMigrationRequest, RelaySetupState
from src.backend.relay.gui_events import queue_relay_gui_group_event, queue_relay_gui_log
from src.backend.relay.packet_tracking import (
    emit_relay_source_blocked,
    emit_relay_source_corrupt,
    emit_relay_source_corrupt_packet_id,
    emit_relay_source_missed,
    emit_relay_source_received,
)
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import ignored, SoftError, ValidationError
from src.common.gateway.gateway import is_local_key_packet, is_relay_buffer_key_packet
from src.common.gateway.serial_receive import SerialPacketDelivery
from src.common.statics import DatagramHeader, FieldLength, RelayCommand, ReplayLimits, TFCSettingKey
from src.common.types_custom import BoolRequireResends, BoolUnitTesting, BytesRelayCommand
from src.common.utils.io import store_unique
from src.common.utils.io_replay import (
    cache_incoming_packet,
    format_missing_packet_numbers,
    make_numbered_packet,
    split_numbered_packet,
)
from src.common.utils.strings import separate_header
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.classify_file_token import DatagramClassifyFileToken
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.entities.group_id import GroupID
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue


RELAY_SETUP_COMMANDS = (RelayCommand.SET_RUNTIME_SETTINGS,
                        RelayCommand.SET_ACCENT_COLOR,
                        RelayCommand.BLOCK_CONTACT,
                        RelayCommand.ONION_SERVICE_SETUP_PROFILES,
                        RelayCommand.GROUP_STRUCTURE,
                        RelayCommand.RELAY_SETUP_COMPLETE)


def process_gateway_dispatcher(queues       : 'RelayQueue',
                               gateway      : 'Gateway',
                               unit_testing : BoolUnitTesting = BoolUnitTesting(False)
                               ) -> None:
    """\
    Process reads packets from gateway.py's `process_gateway_reader`.

    Read packets are error-detected/corrected and delivered to the
    queues that can be processed in the order of priority.
    """
    gateway_queue = queues.from_gwr_to_dispatcher_datagrams

    recent_packet_hashes            : deque[bytes]                               = deque(maxlen=ReplayLimits.HASH_WINDOW_SIZE)
    expected_packet_number          : O[int]                                     = None
    missing_packet_numbers          : set[int]                                   = set()
    tracking_missing_packet_numbers : set[int]                                   = set()
    blocked_packets                 : dict[int, tuple[datetime, bytes]]          = {}
    pending_unknown_corrupt         : deque[tuple[datetime, bytes]]              = deque()
    require_resends                 : BoolRequireResends                         = gateway.settings.require_resends
    profile_buffer_keys             : dict['OnionPublicKeyProfile', 'BufferKey'] = {}

    setup = RelaySetupState()

    awaiting_setup_settings  : bool   = False
    next_setup_packet_number : O[int] = None

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            profile_key_queue = queues.from_onion_to_gwd_profile_buffer_keys
            while profile_key_queue.qsize() > 0:
                profile_buffer_keys.clear()
                profile_buffer_keys.update(profile_key_queue.get())

            while queues.replay_cache_clear.qsize():
                queues.replay_cache_clear.get()
                missing_packet_numbers         .clear()
                tracking_missing_packet_numbers.clear()
                blocked_packets                .clear()
                pending_unknown_corrupt        .clear()

            while queues.from_gwr_to_rpe_relay_runtime_settings.qsize():
                key, value = queues.from_gwr_to_rpe_relay_runtime_settings.get()
                if key == TFCSettingKey.REQUIRE_RESENDS:
                    require_resends = BoolRequireResends(bool(value))
                if not require_resends and blocked_packets:
                    drain_unblocked_relay_source_packets(queues, gateway, blocked_packets, set(), profile_buffer_keys,
                                                         force=True, setup=setup)
                if not require_resends:
                    missing_packet_numbers.clear()

            # Wait until a packet is available
            if gateway_queue.qsize() == 0:
                time.sleep(0.01)

            ts, packet = gateway_queue.get()

            # Serial deliveries are validated by the breadth collector.
            # Raw transport frames retain dispatcher decoding and corrupt reporting.
            if isinstance(packet, SerialPacketDelivery):
                packet = packet.packet
            else:
                try:
                    packet = gateway.detect_errors(packet, output=False)
                except SoftError as e:
                    if (is_local_key_packet(packet, qubes=gateway.settings.qubes)
                            or is_relay_buffer_key_packet(packet, qubes=gateway.settings.qubes)):
                        queue_relay_gui_log(queues, e.message, ts)
                        continue

                    if setup.buffer_key is None:
                        queue_relay_gui_log(queues, e.message, ts)
                        continue

                    corrupt_packet_number, corrupt_correlation_id = emit_relay_source_corrupt(queues.packet_tracking_events,
                                                                                              ts, packet, gateway)
                    if corrupt_packet_number is not None and require_resends:
                        expected_packet_number = track_corrupt_relay_source_packet(queues,
                                                                                   ts,
                                                                                   corrupt_packet_number,
                                                                                   expected_packet_number,
                                                                                   missing_packet_numbers,
                                                                                   tracking_missing_packet_numbers)
                    elif corrupt_correlation_id is not None:
                        pending_unknown_corrupt.append((ts, corrupt_correlation_id))
                    queue_relay_gui_log(queues, e.message, ts)
                    continue

            # Bootstrap keys have no counter and must bypass replay blockers and packet logging.
            relay_buffer_key_packet = is_relay_buffer_key_packet(packet)
            if is_local_key_packet(packet) or relay_buffer_key_packet:
                if relay_buffer_key_packet and (setup.buffer_key is None or gateway.buffer_key is None):
                    # Gaps from an incomplete setup must not block a manual resend.
                    expected_packet_number = None
                    missing_packet_numbers         .clear()
                    tracking_missing_packet_numbers.clear()
                    blocked_packets                .clear()
                    pending_unknown_corrupt        .clear()
                    recent_packet_hashes           .clear()
                bootstrap = dispatch_relay_source_packet(queues, gateway, ts, packet, profile_buffer_keys, setup)
                if relay_buffer_key_packet and bootstrap is not None:
                    awaiting_setup_settings  = True
                    next_setup_packet_number = None
                if unit_testing:
                    break
                continue

            # Without the unnumbered key, wait for Source to resend setup.
            if setup.buffer_key is None:
                if unit_testing:
                    break
                continue

            # ┌──────────────────────┐
            # │ Handle packet resend │
            # └──────────────────────┘
            packet_hash = blake2b(packet)
            if packet_hash in recent_packet_hashes:
                continue

            packet_number, packet = split_numbered_packet(packet)
            # Reject implausible jumps before reconciling corruption or expanding missing IDs.
            if (expected_packet_number is not None
                    and packet_number - expected_packet_number > ReplayLimits.SOURCE_PACKET_GAP_MAX):
                message = (f'Warning! Rejected Source packet {packet_number}: '
                           f'expected {expected_packet_number}; forward gap exceeds {ReplayLimits.SOURCE_PACKET_GAP_MAX}.')
                queue_relay_gui_log(queues, message, ts)
                continue

            expected_packet_number = reconcile_unknown_relay_source_corrupt_packets(queues,
                                                                                    pending_unknown_corrupt,
                                                                                    packet_number,
                                                                                    expected_packet_number,
                                                                                    missing_packet_numbers,
                                                                                    tracking_missing_packet_numbers,
                                                                                    require_resends)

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
                    emit_relay_source_missed(queues.packet_tracking_events,
                                             ts,
                                             missing_packet_number)
                    tracking_missing_packet_numbers.add(missing_packet_number)

                if require_resends:
                    missing_packet_numbers.update(range(expected_packet_number, packet_number))
                expected_packet_number = packet_number + 1

            else:
                expected_packet_number = packet_number + 1

            recent_packet_hashes.append(packet_hash)

            # The settings packet starts a new setup batch after its unnumbered key.
            # Keep any earlier gaps for ordinary traffic and require the batch itself in order.
            setup_command = relay_setup_command(packet)
            if (awaiting_setup_settings
                    and setup_command     == RelayCommand.SET_RUNTIME_SETTINGS
                    and packet_number + 1 == expected_packet_number):
                awaiting_setup_settings  = False
                next_setup_packet_number = packet_number

            if setup_command == RelayCommand.ONION_SERVICE_SETUP_PROFILES and next_setup_packet_number is None:
                # A profile refresh sends the key and snapshot without a full setup batch.
                awaiting_setup_settings = False

            in_setup_sequence    = packet_number == next_setup_packet_number
            setup_packet_missing = next_setup_packet_number is not None and packet_number > next_setup_packet_number
            if not in_setup_sequence and setup_command == RelayCommand.RELAY_SETUP_COMPLETE:
                # A delayed marker from an older batch cannot end the current setup.
                if awaiting_setup_settings or setup_packet_missing:
                    awaiting_setup_settings  = False
                    next_setup_packet_number = None
                    queue_relay_gui_log(queues, 'Relay setup is incomplete; resend initial Relay setup.', ts)
                continue

            # Setup packets use the full setup retry when the batch has a gap.
            if setup_command is not None and (awaiting_setup_settings or setup_packet_missing):
                continue

            prioritize_setup_packet = in_setup_sequence and setup_command is not None
            if in_setup_sequence and setup_command is None:
                next_setup_packet_number = packet_number + 1

            if require_resends and missing_packet_numbers and not prioritize_setup_packet:
                # Gaps can block packets in memory before the cache is available.
                if gateway.buffer_key is not None:
                    cache_incoming_packet(gateway.settings.program_id, packet_number,
                                          make_numbered_packet(packet_number, packet), gateway.buffer_key)
                message = f'Warning! Missing packets from Transmitter: {format_missing_packet_numbers(missing_packet_numbers)}.'
                queue_relay_gui_log(queues, message, ts)

                blocked_by_packet_id = first_blocking_packet_number(packet_number, missing_packet_numbers)
                if require_resends and blocked_by_packet_id is not None:
                    blocked_packets[packet_number] = (ts, packet)
                    emit_relay_source_blocked(queues.packet_tracking_events,
                                              ts,
                                              packet_number,
                                              blocked_by_packet_id)
                    if unit_testing:
                        break
                    continue

            received_metadata = dispatch_relay_source_packet(queues,
                                                             gateway,
                                                             ts,
                                                             packet,
                                                             profile_buffer_keys,
                                                             setup,
                                                             packet_number)
            if received_metadata is None:
                continue

            if prioritize_setup_packet:
                next_setup_packet_number = (None if setup_command == RelayCommand.RELAY_SETUP_COMPLETE
                                            else packet_number + 1)

            header, payload = received_metadata

            emit_relay_source_received(queues.packet_tracking_events,
                                       ts,
                                       packet_number,
                                       header,
                                       payload)

            drain_unblocked_relay_source_packets(queues,
                                                 gateway,
                                                 blocked_packets,
                                                 missing_packet_numbers,
                                                 profile_buffer_keys,
                                                 released_after = ts,
                                                 setup          = setup)

            if unit_testing:
                break


def relay_setup_command(packet: bytes) -> O[bytes]:
    """Identify the Relay commands sent between setup bootstrap and completion."""
    if not packet.startswith(DatagramHeader.RELAY_COMMAND):
        return None

    start   = FieldLength.DATAGRAM_HEADER
    command = packet[start:start + FieldLength.RELAY_COMMAND_HEADER]
    return command if command in RELAY_SETUP_COMMANDS else None


def track_corrupt_relay_source_packet(queues                          : 'RelayQueue',
                                      ts                              : datetime,
                                      packet_number                   : int,
                                      expected_packet_number          : O[int],
                                      missing_packet_numbers          : set[int],
                                      tracking_missing_packet_numbers : set[int],
                                      ) -> int:
    """Track a corrupt Source packet, rejecting excessive gaps without advancing the counter."""
    if (expected_packet_number is not None
            and packet_number - expected_packet_number > ReplayLimits.SOURCE_PACKET_GAP_MAX):
        message = (f'Warning! Rejected corrupt Source packet {packet_number}: '
                   f'expected {expected_packet_number}; forward gap exceeds {ReplayLimits.SOURCE_PACKET_GAP_MAX}.')
        queue_relay_gui_log(queues, message, ts)
        return expected_packet_number

    if expected_packet_number is None:
        expected_packet_number = packet_number + 1

    elif packet_number > expected_packet_number:
        skipped_packet_numbers = range(expected_packet_number, packet_number)
        for missing_packet_number in skipped_packet_numbers:
            emit_relay_source_missed(queues.packet_tracking_events,
                                     ts,
                                     missing_packet_number)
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


def reconcile_unknown_relay_source_corrupt_packets(queues                          : 'RelayQueue',
                                                   pending_unknown_corrupt         : deque[tuple[datetime, bytes]],
                                                   packet_number                   : int,
                                                   expected_packet_number          : O[int],
                                                   missing_packet_numbers          : set[int],
                                                   tracking_missing_packet_numbers : set[int],
                                                   track_missing_packets           : bool,
                                                   ) -> O[int]:
    """Assign exact packet IDs to unknown Relay corrupt rows once a later packet exposes the gap."""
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
        emit_relay_source_corrupt_packet_id(queues.packet_tracking_events,
                                            timestamp,
                                            corrupt_packet_number,
                                            correlation_id)
        if track_missing_packets:
            missing_packet_numbers.add(corrupt_packet_number)
            tracking_missing_packet_numbers.add(corrupt_packet_number)

    if expected_packet_number is None:
        return None
    return expected_packet_number + corrupt_count


def first_blocking_packet_number(packet_number          : int,
                                 missing_packet_numbers : set[int],
                                 ) -> O[int]:
    """Return the earliest missing packet that blocks `packet_number`."""
    if not missing_packet_numbers:
        return None

    blocking_packet_number = min(missing_packet_numbers)
    if packet_number > blocking_packet_number:
        return blocking_packet_number
    return None


def drain_unblocked_relay_source_packets(queues                 : 'RelayQueue',
                                         gateway                : 'Gateway',
                                         blocked_packets        : dict[int, tuple[datetime, bytes]],
                                         missing_packet_numbers : set[int],
                                         profile_buffer_keys    : O[dict['OnionPublicKeyProfile', 'BufferKey']] = None,
                                         *,
                                         force                  : bool                                          = False,
                                         released_after         : O[datetime]                                   = None,
                                         setup                  : O[RelaySetupState]                            = None,
                                         ) -> None:
    """Dispatch cached packets in sequence with monotonic delivery timestamps."""
    while blocked_packets:
        packet_number = next_unblocked_packet_number(blocked_packets, missing_packet_numbers, force=force)
        if packet_number is None:
            break

        ts, packet       = blocked_packets.pop(packet_number)
        release_boundary = released_after
        if release_boundary is not None and ts <= release_boundary:
            ts = release_boundary + timedelta(milliseconds=10)
        released_after = ts
        received_metadata = dispatch_relay_source_packet(queues,
                                                         gateway,
                                                         ts,
                                                         packet,
                                                         profile_buffer_keys,
                                                         setup,
                                                         packet_number)
        if received_metadata is None:
            continue

        header, payload = received_metadata
        emit_relay_source_received(queues.packet_tracking_events,
                                   ts,
                                   packet_number,
                                   header,
                                   payload)

def next_unblocked_packet_number(blocked_packets        : dict[int, tuple[datetime, bytes]],
                                 missing_packet_numbers : set[int],
                                 *,
                                 force                  : bool = False,
                                 ) -> O[int]:
    """Return the next cached packet that may be dispatched."""
    if force or not missing_packet_numbers:
        return min(blocked_packets)

    blocking_packet_number      = min(missing_packet_numbers)
    dispatchable_packet_numbers = [packet_number for packet_number in blocked_packets
                                   if packet_number < blocking_packet_number]
    if not dispatchable_packet_numbers:
        return None
    return min(dispatchable_packet_numbers)


def dispatch_relay_source_packet(queues              : 'RelayQueue',
                                 gateway             : 'Gateway',
                                 ts                  : datetime,
                                 packet              : bytes,
                                 profile_buffer_keys : O[dict['OnionPublicKeyProfile', 'BufferKey']] = None,
                                 setup               : O[RelaySetupState] = None,
                                 packet_number       : int = 0,
                                 ) -> O[tuple[bytes, bytes]]:
    """Validate and dispatch one Relay From Source packet payload."""
    # ┌─────────────────┐
    # │ Validate header │
    # └─────────────────┘
    header, payload = separate_header(packet, header_length=FieldLength.DATAGRAM_HEADER)

    valid_headers = [DatagramHeader.LOCAL_KEY,
                     DatagramHeader.RELAY_BUFFER_KEY,
                     DatagramHeader.MESSAGE,
                     DatagramHeader.FILE,
                     DatagramHeader.DECLASSIFY_FILE,
                     DatagramHeader.PASSTHROUGH_FILE,
                     DatagramHeader.CLASSIFY_FILE_TOKEN,
                     DatagramHeader.COMMAND,
                     DatagramHeader.HYBRID_PUBLIC_KEY,
                     DatagramHeader.RELAY_COMMAND,
                     DatagramHeader.GROUP_INVITE,
                     DatagramHeader.GROUP_JOIN,
                     DatagramHeader.GROUP_ADD_MEMBER,
                     DatagramHeader.GROUP_REM_MEMBER,
                     DatagramHeader.GROUP_EXIT_GROUP,
                     DatagramHeader.CONTACT_CARD,
                     DatagramHeader.MIGRATION_REQUEST,
                     DatagramHeader.MIGRATION_RESPONSE]

    if header not in valid_headers:
        message = f'Error: Received packet had unknown header {header!r}.'
        queue_relay_gui_log(queues, message, ts)
        return None

    # ┌──────────────────┐
    # │ Dispatch payload │
    # └──────────────────┘
    try:
        if   header == DatagramHeader.LOCAL_KEY:           queue_local_key          (queues, ts, payload)
        elif header == DatagramHeader.COMMAND:             queue_receiver_command   (queues, ts, payload)
        elif header == DatagramHeader.PASSTHROUGH_FILE:    queue_passthrough_file   (queues, ts, payload)
        elif header == DatagramHeader.HYBRID_PUBLIC_KEY:   queue_hybrid_public_key  (queues, ts, payload)
        elif header == DatagramHeader.MESSAGE:             queue_outgoing_message   (queues, ts, payload)
        elif header == DatagramHeader.FILE:                queue_multicast_file     (queues, ts, payload)
        elif header == DatagramHeader.CLASSIFY_FILE_TOKEN: queue_classify_file_token(queues, ts, payload)
        elif header == DatagramHeader.DECLASSIFY_FILE:     export_declassified_file (queues, ts, payload)
        elif header == DatagramHeader.RELAY_BUFFER_KEY:    receive_buffer_key       (setup,  ts, payload)
        elif header == DatagramHeader.RELAY_COMMAND:       dispatch_command         (queues, ts, payload, gateway, setup, profile_buffer_keys, packet_number)
        elif header == DatagramHeader.GROUP_INVITE:        invite_group             (queues, ts, payload)
        elif header == DatagramHeader.GROUP_JOIN:          join_group               (queues, ts, payload)
        elif header == DatagramHeader.GROUP_ADD_MEMBER:    add_group_members        (queues, ts, payload)
        elif header == DatagramHeader.GROUP_REM_MEMBER:    remove_group_members     (queues, ts, payload)
        elif header == DatagramHeader.GROUP_EXIT_GROUP:    exit_group               (queues, ts, payload)
        elif header == DatagramHeader.CONTACT_CARD:        queue_contact_cards      (queues, ts, payload)
        elif header == DatagramHeader.MIGRATION_REQUEST:   send_migration_requests  (queues, ts, payload)
        else: send_migration_responses (queues, ts, payload)  # The validated header is MIGRATION_RESPONSE.

    except (SoftError, ValidationError, ValueError, TypeError) as e:
        message = f'Error: Received packet payload failed validation. {e.args[0]}'
        queue_relay_gui_log(queues, message, ts)
        return None

    return header, payload


def queue_local_key(queues  : 'RelayQueue',
                    ts      : datetime,
                    payload : bytes,
                    ) -> None:
    """Forward a local key to the Receiver Program."""
    datagram = DatagramReceiverLocalKey.from_txp_rep_bytes(ts, payload)
    queues.from_txp_to_rxp_datagram_local_key.put(datagram)


def queue_receiver_command(queues  : 'RelayQueue',
                           ts      : datetime,
                           payload : bytes,
                           ) -> None:
    """Forward a command to the Receiver Program."""
    datagram = DatagramReceiverCommand.from_txp_rep_bytes(ts, payload)
    queues.from_txp_to_rxp_datagram_command.put(datagram)


def queue_passthrough_file(queues  : 'RelayQueue',
                           ts      : datetime,
                           payload : bytes,
                           ) -> None:
    """Forward a passthrough file to the Receiver Program."""
    datagram = DatagramFilePassthrough.from_txp_rep_bytes(ts, payload)
    queues.from_txp_to_rxp_datagram_command.put(datagram)


def queue_hybrid_public_key(queues  : 'RelayQueue',
                            ts      : datetime,
                            payload : bytes,
                            ) -> None:
    """Queue an outgoing hybrid public key."""
    datagram = DatagramHybridPublicKey.from_txp_rep_bytes(ts, payload)
    queues.from_txp_to_sxy_outgoing_x448_public_keys.put(datagram)


def queue_outgoing_message(queues  : 'RelayQueue',
                           ts      : datetime,
                           payload : bytes,
                           ) -> None:
    """Queue an outgoing message."""
    datagram = DatagramOutgoingMessage.from_txp_rep_bytes(ts, payload)
    queues.from_txp_to_sxy_datagram_messages.put(datagram)


def queue_multicast_file(queues  : 'RelayQueue',
                         ts      : datetime,
                         payload : bytes,
                         ) -> None:
    """Queue an outgoing multicast file."""
    datagram = DatagramFileMulticast.from_txp_rep_bytes(ts, payload)
    queues.from_txp_to_sxy_datagram_file_mcast.put(datagram)


def queue_classify_file_token(queues  : 'RelayQueue',
                              ts      : datetime,
                              payload : bytes,
                              ) -> None:
    """Queue a validated file token for a classification prompt."""
    datagram = DatagramClassifyFileToken.from_txp_rep_bytes(ts, payload)
    queues.relay_gui_classify_tokens.put(datagram.classify_file_token)


def export_declassified_file(queues  : 'RelayQueue',
                             ts      : datetime,
                             payload : bytes,
                             ) -> None:
    """Store a Source-approved plaintext export locally without forwarding it."""
    datagram = DatagramDeclassifyFile.from_txp_rep_bytes(ts, payload)

    directory = Path.home() / 'Downloads' / 'tfc' / 'declassified'
    try:
        stored_name = store_unique(str(directory), datagram.file_name, datagram.file_data)
    except OSError as error:
        raise SoftError(f'Unable to store declassified file: {error}') from error
    queue_relay_gui_log(queues, f'Declassified file saved to {directory / stored_name}', datagram.ts)


def receive_buffer_key(setup   : O[RelaySetupState],
                       ts      : datetime,
                       payload : bytes
                       ) -> None:
    """Store a bootstrap Buffer key in memory and require a new snapshot."""
    buffer_key_datagram = DatagramRelayBufferKey.from_txp_rep_bytes(ts, payload)
    if setup is None:
        raise ValidationError('Relay Buffer-key storage is unavailable.')
    setup.buffer_key        = buffer_key_datagram.buffer_key
    setup.snapshot_received = False


def dispatch_command(queues              : 'RelayQueue',
                     ts                  : datetime,
                     payload             : bytes,
                     gateway             : 'Gateway',
                     setup               : O[RelaySetupState],
                     profile_buffer_keys : O[dict['OnionPublicKeyProfile', 'BufferKey']],
                     packet_number       : int,
                     ) -> None:
    """Log and dispatch a command from the Transmitter Program."""
    queue_relay_gui_log(queues, 'Command from Transmitter Program', ts)
    dispatch_relay_command(queues,
                           gateway,
                           ts,
                           BytesRelayCommand(payload),
                           profile_buffer_keys,
                           setup,
                           packet_number)


def invite_group(queues  : 'RelayQueue',
                 ts      : datetime,
                 payload : bytes,
                 ) -> None:
    """Queue group invitations and publish the local group structure."""
    _profile_id, group_id, members = DatagramGroupInvite.bytes_to_group_and_members(payload)
    invite_datagrams               = DatagramGroupInvite.from_txp_rep_bytes(ts, payload)
    for di in invite_datagrams:
        queues.from_txp_to_srv_datagram_group_mgmt_invite.put(di)
    queue_local_group_structure(queues, ts, _profile_id, group_id, members)

    queue_relay_gui_group_event(queues, _profile_id.onion_address,
                                DatagramHeader.GROUP_INVITE, group_id, '', members, ts)


def join_group(queues  : 'RelayQueue',
               ts      : datetime,
               payload : bytes,
               ) -> None:
    """Queue group joins and publish the local group structure."""
    _profile_id, group_id, members = DatagramGroupJoin.bytes_to_group_and_members(payload)
    join_datagrams                 = DatagramGroupJoin.from_txp_rep_bytes(ts, payload)
    for dj in join_datagrams:
        queues.from_txp_to_srv_datagram_group_mgmt_join.put(dj)
    queue_local_group_structure(queues, ts, _profile_id, group_id, members)

    queue_relay_gui_group_event(queues, _profile_id.onion_address,
                                DatagramHeader.GROUP_JOIN, group_id, '', members, ts)


def add_group_members(queues  : 'RelayQueue',
                      ts      : datetime,
                      payload : bytes,
                      ) -> None:
    """Queue added group members and publish the resulting group structure."""
    _profile_id, group_id, _members_before, new_members = DatagramGroupAddMember.bytes_to_members_and_delta(payload)
    for da in DatagramGroupAddMember.from_txp_rep_bytes(ts, payload):
        queues.from_txp_to_srv_datagram_group_mgmt_add.put(da)
    queue_local_group_structure(queues, ts, _profile_id, group_id, _members_before + new_members)

    queue_relay_gui_group_event(queues, _profile_id.onion_address,
                                DatagramHeader.GROUP_ADD_MEMBER, group_id, '', new_members, ts)


def remove_group_members(queues  : 'RelayQueue',
                         ts      : datetime,
                         payload : bytes,
                         ) -> None:
    """Queue removed group members and publish the remaining group structure."""
    _profile_id, group_id, _members_before, removed_members = DatagramGroupRemMember.bytes_to_members_and_delta(payload)
    for dr in DatagramGroupRemMember.from_txp_rep_bytes(ts, payload):
        queues.from_txp_to_srv_datagram_group_mgmt_rem.put(dr)
    remaining_members = [member for member in _members_before if member not in removed_members]
    queue_local_group_structure(queues, ts, _profile_id, group_id, remaining_members)

    queue_relay_gui_group_event(queues, _profile_id.onion_address,
                                DatagramHeader.GROUP_REM_MEMBER, group_id, '', removed_members, ts)


def exit_group(queues  : 'RelayQueue',
               ts      : datetime,
               payload : bytes,
               ) -> None:
    """Queue group exits and clear the local group structure."""
    _profile_id, group_id, members = DatagramGroupExit.bytes_to_group_and_members(payload)
    exit_datagrams = DatagramGroupExit.from_txp_rep_bytes(ts, payload)
    for de in exit_datagrams:
        queues.from_txp_to_srv_datagram_group_mgmt_exit.put(de)

    queue_local_group_structure(queues, ts, _profile_id, group_id, [],
                                header=DatagramHeader.GROUP_EXIT_GROUP)


def queue_contact_cards(queues  : 'RelayQueue',
                        ts      : datetime,
                        payload : bytes,
                        ) -> None:
    """Queue each contact card for delivery to its contact."""
    for contact_card in DatagramRelayContactCard.from_txp_rep_bytes(ts, payload):
        queues.from_txp_to_srv_datagram_contact_cards.put(contact_card)


def send_migration_requests(queues  : 'RelayQueue',
                            ts      : datetime,
                            payload : bytes,
                            ) -> None:
    """Queue migration requests and their local confirmation codes."""
    for request in DatagramMigrationRequest.from_txp_rep_bytes(ts, payload):
        if request.confirmation_code is not None:
            queues.relay_gui_migration_confirmation_codes.put(request)
        queues.from_txp_to_srv_datagram_migration_requests.put(request)


def send_migration_responses(queues  : 'RelayQueue',
                             ts      : datetime,
                             payload : bytes,
                             ) -> None:
    """Queue remote replies for durable storage before Relay displays their code."""
    for response in DatagramMigrationResponse.from_txp_rep_bytes(ts, payload):
        # Same-account retries acknowledge local delivery without notifying a remote profile.
        if response.existing_address != response.new_address:
            queues.from_txp_to_srv_datagram_migration_responses.put(response)
        elif response.confirmation_code is not None:
            queues.relay_gui_migration_requests.put(RelayMigrationRequest(
                ts, response.existing_address.onion_address, response.new_address.onion_address,
                response.profile_pub_key.onion_address, response.confirmation_code))


def queue_local_group_structure(queues          : 'RelayQueue',
                                ts              : datetime,
                                profile_pub_key : 'OnionPublicKeyProfile',
                                group_id        : 'GroupID',
                                members         : 'list[OnionPublicKeyContact]',
                                *,
                                header          : DatagramHeader = DatagramHeader.GROUP_STRUCTURE,
                                ) -> None:
    """Queue a complete local group-structure update for the group manager."""
    queues.from_any_to_gmm_group_structures.put((ts,
                                                 profile_pub_key,
                                                 group_id.hr_value,
                                                 '',
                                                 tuple(member.onion_address for member in members),
                                                 header))
