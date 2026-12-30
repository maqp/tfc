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

from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Optional as O, overload, TYPE_CHECKING, TypeGuard

from src.backend.transmitter.sender.public_key_input import PublicKeyInputUpdate
from src.common.entities.assembly_packet import FileAssemblyPacket, MessageAssemblyPacket
from src.common.exceptions import SoftError
from src.common.packet_tracking import (
    PacketDirection,
    PacketStatus,
    PacketTrackingEvent,
    PacketTrackingMetadata,
    PacketTrafficDirection,
    PacketType,
)
from src.common.types_custom import IntAutoreplayTimes
from src.common.utils.io_replay import load_cached_outgoing_packet, packet_numbers_from_cache
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.gui.common.packet_tracking.persistence import persist_packet_tracking_event

if TYPE_CHECKING:
    from multiprocessing import Queue

    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.pt_ct import PassthroughFilePT
    from src.common.entities.assembly_packet import CommandAssemblyPacket
    from src.common.gateway.gateway import Gateway
    from src.common.packet_tracking import PacketTrackingSignal
    from src.common.queues import TxQueue
    from src.common.types_compound import (
        CommandPacketQueueData,
        RelayPacketQueueData,
        StandardPacketQueueData,
        TrafficMaskingMessageQueueData,
    )
    from src.common.types_custom import BoolLogAsPlaceHolder, BoolLogMessages, BytesMsgDeleteAt, BytesMsgTimestamp, BytesWindowUID
    from src.datagrams.datagram import Datagram


def command_to_receiver_metadata() -> PacketTrackingMetadata:
    """Return metadata for encrypted commands addressed to Receiver Program."""
    return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                  traffic_direction = PacketTrafficDirection.TO,
                                  src_dst           = 'Receiver')


PACKET_TRACKING_CORRELATION_ID_LENGTH = 16


def message_to_receiver_metadata(assembly_packet : MessageAssemblyPacket,
                                 onion_pub_key   : 'OnionPublicKeyContact',
                                 nick            : str = '',
                                 ) -> PacketTrackingMetadata:
    """Return metadata for encrypted message/file assembly packets."""
    packet_type = PacketType.TM_FILE if isinstance(assembly_packet, FileAssemblyPacket) else PacketType.MESSAGE
    return PacketTrackingMetadata(packet_type       = packet_type,
                                  traffic_direction = PacketTrafficDirection.TO,
                                  nick              = nick,
                                  src_dst           = onion_pub_key.short_address,
                                  src_dst_full      = onion_pub_key.onion_address)


def metadata_for_tx_datagram(datagram: 'Datagram') -> PacketTrackingMetadata:
    """Return best-effort metadata for a direct Transmitter gateway datagram."""
    if isinstance(datagram, DatagramFileMulticast):
        return PacketTrackingMetadata(packet_type       = PacketType.MC_FILE,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = 'Receiver')

    if isinstance(datagram, DatagramReceiverLocalKey):
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = 'Receiver')

    return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                  traffic_direction = PacketTrafficDirection.TO,
                                  src_dst           = 'Relay')


def record_initial_send(packet_tracking_queue : 'O[Queue[PacketTrackingEvent | PacketTrackingSignal]]',
                        gateway               : 'Gateway',
                        packet_number         : int,
                        autoreplay_times      : IntAutoreplayTimes,
                        *,
                        metadata              : O[PacketTrackingMetadata] = None,
                        correlation_id        : O[bytes] = None,
                        ) -> None:
    """Emit sender progress for an initial write and its configured duplicates."""
    total = max(1, int(autoreplay_times))
    _emit_tx_event(packet_tracking_queue,
                   PacketStatus.SENDING,
                   packet_number,
                   progress_current = 1,
                   progress_total   = total,
                   metadata         = metadata,
                   correlation_id   = correlation_id,
                   namespace        = gateway.settings.program_id)

    for current in range(2, total + 1):
        gateway.resend_cached_packet(packet_number)
        _emit_tx_event(packet_tracking_queue,
                       PacketStatus.SENDING,
                       packet_number,
                       progress_current = current,
                       progress_total   = total,
                       metadata         = metadata,
                       correlation_id   = correlation_id,
                       namespace        = gateway.settings.program_id)

    gateway.finish_serial_send()
    _emit_tx_event(packet_tracking_queue,
                   PacketStatus.SENT,
                   packet_number,
                   progress_current = total,
                   progress_total   = total,
                   metadata         = metadata,
                   correlation_id   = correlation_id,
                   namespace        = gateway.settings.program_id)


def make_queued_tracking_context(packet_tracking_queue : 'O[Queue[PacketTrackingEvent | PacketTrackingSignal]]',
                                 metadata              : PacketTrackingMetadata,
                                 ) -> tuple[PacketTrackingMetadata, bytes]:
    """Emit a queued event and return the metadata/correlation tuple for sender queues."""
    correlation_id = os.urandom(PACKET_TRACKING_CORRELATION_ID_LENGTH)
    _emit_tx_event(packet_tracking_queue,
                   PacketStatus.QUEUED,
                   None,
                   metadata       = metadata,
                   correlation_id = correlation_id)
    return metadata, correlation_id


def command_queue_data(packet         : 'CommandAssemblyPacket | PassthroughFilePT',
                       metadata       : O[PacketTrackingMetadata],
                       correlation_id : O[bytes],
                       timestamp      : 'BytesMsgTimestamp',
                       ) -> 'CommandPacketQueueData':
    """Return a command queue item carrying its encoded creation time."""
    return packet, metadata, correlation_id, timestamp


@overload
def unpack_command_queue_data(queue_data: 'CommandPacketQueueData | CommandAssemblyPacket',
                              ) -> tuple['CommandAssemblyPacket | PassthroughFilePT', O[PacketTrackingMetadata], O[bytes]]:
    """Unpack a typed command queue item."""


@overload
def unpack_command_queue_data(queue_data: object) -> tuple[object, O[PacketTrackingMetadata], O[bytes]]:
    """Preserve an unknown payload when its tracking context is invalid."""


def unpack_command_queue_data(queue_data: object) -> tuple[object, O[PacketTrackingMetadata], O[bytes]]:
    """Return command and tracking context; its creation timestamp is not logged."""
    if _is_sequence(queue_data) and len(queue_data) >= 3:
        metadata       = queue_data[1]
        correlation_id = queue_data[2]
        if ((metadata is None or isinstance(metadata, PacketTrackingMetadata))
                and (correlation_id is None or isinstance(correlation_id, bytes))):
            return queue_data[0], metadata, correlation_id

    return queue_data, None, None


def relay_datagram_queue_data(datagram       : 'Datagram',
                              metadata       : PacketTrackingMetadata,
                              correlation_id : bytes,
                              ) -> tuple['Datagram', PacketTrackingMetadata, bytes]:
    """Return a tracked relay-datagram queue item."""
    return datagram, metadata, correlation_id


@overload
def unpack_relay_datagram_queue_data(queue_data: 'RelayPacketQueueData',
                                     ) -> tuple['Datagram', O[PacketTrackingMetadata], O[bytes]]:
    """Unpack a typed relay-datagram queue item."""


@overload
def unpack_relay_datagram_queue_data(queue_data: object) -> tuple[object, O[PacketTrackingMetadata], O[bytes]]:
    """Preserve an unknown payload when its tracking context is invalid."""


def unpack_relay_datagram_queue_data(queue_data: object) -> tuple[object, O[PacketTrackingMetadata], O[bytes]]:
    """Return relay datagram, optional metadata, and optional tracking correlation ID."""
    if _is_sequence(queue_data) and len(queue_data) >= 3:
        metadata       = queue_data[1]
        correlation_id = queue_data[2]
        if isinstance(metadata, PacketTrackingMetadata) and isinstance(correlation_id, bytes):
            return queue_data[0], metadata, correlation_id

    if isinstance(queue_data, PublicKeyInputUpdate):
        return queue_data.snapshot, None, None

    return queue_data, None, None


def queue_relay_datagram(queues   : 'TxQueue',
                         datagram : 'Datagram',
                         metadata : O[PacketTrackingMetadata] = None,
                         ) -> None:
    """Queue a direct datagram, keeping bootstrap keys outside packet tracking."""
    if isinstance(datagram, (DatagramReceiverLocalKey, DatagramRelayBufferKey)):
        queues.relay_packet.put(datagram)
        return

    if isinstance(datagram, DatagramRelaySetupProfiles):
        queues.relay_packet.put(DatagramRelayBufferKey(datagram.profiles[0].buffer_key))

    metadata = metadata or metadata_for_tx_datagram(datagram)
    metadata, correlation_id = make_queued_tracking_context(queues.packet_tracking_events, metadata)
    queues.relay_packet.put(relay_datagram_queue_data(datagram, metadata, correlation_id))


def standard_message_queue_data(assembly_packet : MessageAssemblyPacket,
                                profile_pub_key : 'OnionPublicKeyProfile',
                                contact_pub_key : 'OnionPublicKeyContact',
                                log_messages    : 'BoolLogMessages',
                                log_as_ph       : 'BoolLogAsPlaceHolder',
                                window_uid      : 'BytesWindowUID',
                                metadata        : PacketTrackingMetadata,
                                correlation_id  : bytes,
                                timestamp       : 'BytesMsgTimestamp',
                                delete_at       : 'BytesMsgDeleteAt',
                                ) -> tuple[MessageAssemblyPacket,
                                           'OnionPublicKeyProfile',
                                           'OnionPublicKeyContact',
                                           'BoolLogMessages',
                                           'BoolLogAsPlaceHolder',
                                           'BytesWindowUID',
                                           PacketTrackingMetadata,
                                           bytes,
                                           'BytesMsgTimestamp',
                                           'BytesMsgDeleteAt']:
    """Return a tracked standard-mode message/file queue item."""
    return (assembly_packet, profile_pub_key, contact_pub_key, log_messages, log_as_ph,
            window_uid, metadata, correlation_id, timestamp, delete_at)


def unpack_standard_message_queue_data(queue_data: 'StandardPacketQueueData') -> tuple[MessageAssemblyPacket,
                                                                                       'OnionPublicKeyProfile',
                                                                                       'OnionPublicKeyContact',
                                                                                       'BoolLogMessages',
                                                                                       'BoolLogAsPlaceHolder',
                                                                                       'BytesWindowUID',
                                                                                       O[PacketTrackingMetadata],
                                                                                       O[bytes],
                                                                                       'BytesMsgTimestamp',
                                                                                       'BytesMsgDeleteAt']:
    """Return standard message fields, tracking context, and log timestamps."""
    assembly_packet, profile_pub_key, contact_pub_key, log_messages, log_as_ph, window_uid = queue_data[:6]

    metadata       = queue_data[6] if len(queue_data) >= 7 and isinstance(queue_data[6], PacketTrackingMetadata) else None
    correlation_id = queue_data[7] if len(queue_data) >= 8 and isinstance(queue_data[7], bytes)                  else None
    timestamp      = queue_data[8]
    delete_at      = queue_data[9]

    return (assembly_packet, profile_pub_key, contact_pub_key, log_messages, log_as_ph,
            window_uid, metadata, correlation_id, timestamp, delete_at)


def traffic_masking_tracking_context(queue_data    : 'TrafficMaskingMessageQueueData',
                                     onion_pub_key : 'OnionPublicKeyContact',
                                     ) -> tuple[O[PacketTrackingMetadata], O[bytes]]:
    """Return tracking metadata/correlation for a traffic-masked packet recipient."""
    if len(queue_data) < 7 or not isinstance(queue_data[6], list):
        return None, None

    for tracked_pub_key, metadata, correlation_id in queue_data[6]:
        if tracked_pub_key == onion_pub_key:
            return metadata, correlation_id

    return None, None


def resend_cached_packets_with_tracking(packet_tracking_queue : 'O[Queue[PacketTrackingEvent | PacketTrackingSignal]]',
                                        gateway               : 'Gateway',
                                        packet_numbers        : Iterable[int],
                                        ) -> int:
    """Resend cached Transmitter packets and emit manual resend tracking events."""
    resent_packets = 0

    if isinstance(packet_numbers, range):
        requested_range = packet_numbers

        packet_numbers = (number for number in packet_numbers_from_cache(gateway.settings.program_id)
                          if number in requested_range)

    for packet_number in packet_numbers:
        try:
            packet = load_cached_outgoing_packet(gateway.settings.program_id, packet_number)
        except SoftError:
            continue

        resent_packets += 1
        _emit_tx_event(packet_tracking_queue,
                       PacketStatus.RESENDING,
                       packet_number,
                       progress_current = 1,
                       progress_total   = 1,
                       namespace        = gateway.settings.program_id)
        gateway.send_numbered_packet(packet)
        _emit_tx_event(packet_tracking_queue,
                       PacketStatus.SENT,
                       packet_number,
                       progress_current = 1,
                       progress_total   = 1,
                       namespace        = gateway.settings.program_id)

    return resent_packets


def _emit_tx_event(packet_tracking_queue : 'O[Queue[PacketTrackingEvent | PacketTrackingSignal]]',
                   status                : PacketStatus,
                   packet_number         : O[int],
                   *,
                   progress_current      : O[int]                    = None,
                   progress_total        : O[int]                    = None,
                   metadata              : O[PacketTrackingMetadata] = None,
                   correlation_id        : O[bytes]                  = None,
                   namespace             : O[str]                    = None,
                   ) -> None:
    """Put one Transmitter packet-tracking event into the GUI drain queue."""
    event = PacketTrackingEvent(direction        = PacketDirection.TX_TO_RELAY,
                                status           = status,
                                timestamp        = datetime.now(),
                                packet_id        = packet_number,
                                metadata         = metadata,
                                progress_current = progress_current,
                                progress_total   = progress_total,
                                correlation_id   = correlation_id)
    if namespace is not None:
        persist_packet_tracking_event(namespace, event)

    if packet_tracking_queue is None:
        return

    packet_tracking_queue.put(event)


def _is_sequence(value: object) -> TypeGuard[Sequence[object]]:
    """Return True when value can be indexed like a queue tuple."""
    return isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray, str))
