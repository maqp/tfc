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

import base64
import os

from datetime import datetime
from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.exceptions import SoftError, ValidationError
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.common.statics import DatagramHeader, FieldLength
from src.common.types_custom import IntAutoreplayTimes
from src.common.utils.encoding import bytes_to_int
from src.common.utils.io_replay import split_numbered_packet
from src.common.utils.strings import separate_header, separate_trailer
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.group_notification import DatagramReceiverGroupNotification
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
    from multiprocessing import Queue

    from src.common.gateway.gateway import Gateway
    from src.datagrams.datagram import Datagram


def relay_destination_metadata(datagram: 'Datagram') -> PacketTrackingMetadata:
    """Return best-effort metadata for a Relay-to-Destination datagram."""
    if isinstance(datagram, (DatagramReceiverLocalKey, DatagramReceiverCommand, DatagramFilePassthrough)):
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.FROM,
                                      src_dst           = 'Source')

    if isinstance(datagram, (DatagramContactOnlineStatus, DatagramWhoisGroupMember, DatagramWhoisGroupID)):
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.FROM,
                                      src_dst           = 'Relay')

    if isinstance(datagram, DatagramOutgoingMessage):
        return PacketTrackingMetadata(packet_type       = PacketType.MESSAGE,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = datagram.pub_key_contact.short_address,
                                      src_dst_full      = datagram.pub_key_contact.onion_address)

    if isinstance(datagram, DatagramIncomingMessage):
        return PacketTrackingMetadata(packet_type       = PacketType.MESSAGE,
                                      traffic_direction = PacketTrafficDirection.FROM,
                                      src_dst           = datagram.pub_key_contact.short_address,
                                      src_dst_full      = datagram.pub_key_contact.onion_address)

    if isinstance(datagram, DatagramFileMulticastFragment):
        return PacketTrackingMetadata(packet_type       = PacketType.MC_FILE,
                                      traffic_direction = PacketTrafficDirection.FROM,
                                      src_dst           = datagram.pub_key_contact.short_address,
                                      src_dst_full      = datagram.pub_key_contact.onion_address)

    return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                  traffic_direction = PacketTrafficDirection.FROM,
                                  src_dst           = 'Relay')


def relay_source_metadata(header: bytes, payload: bytes) -> PacketTrackingMetadata:
    """Return best-effort metadata for a Source-to-Relay datagram."""
    if header in (DatagramHeader.LOCAL_KEY, DatagramHeader.COMMAND, DatagramHeader.PASSTHROUGH_FILE):
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = 'Receiver')

    if header == DatagramHeader.MESSAGE:
        short_address, full_address = _short_address_from_payload(payload)
        return PacketTrackingMetadata(packet_type       = PacketType.MESSAGE,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = short_address,
                                      src_dst_full      = full_address)

    if header == DatagramHeader.FILE:
        src_dst, src_dst_full = _source_file_recipients_from_payload(payload)
        return PacketTrackingMetadata(packet_type       = PacketType.MC_FILE,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = src_dst,
                                      src_dst_full      = src_dst_full)

    if header == DatagramHeader.HYBRID_PUBLIC_KEY:
        short_address, full_address = _short_address_from_payload(payload)
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.TO,
                                      src_dst           = short_address,
                                      src_dst_full      = full_address)

    return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                  traffic_direction = PacketTrafficDirection.TO,
                                  src_dst           = 'Relay')


def emit_relay_source_received(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                               timestamp             : datetime,
                               packet_number         : int,
                               header                : bytes,
                               payload               : bytes,
                               ) -> None:
    """Emit a Relay From Source accepted packet event."""
    _emit_relay_source_event(packet_tracking_queue,
                             PacketStatus.RECEIVED,
                             timestamp,
                             packet_number = packet_number,
                             metadata      = relay_source_metadata(header, payload))


def emit_relay_source_missed(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                             timestamp             : datetime,
                             packet_number         : int,
                             ) -> None:
    """Emit a Relay From Source missed-packet shadow row."""
    _emit_relay_source_event(packet_tracking_queue,
                             PacketStatus.MISSED,
                             timestamp,
                             packet_number=packet_number)


def emit_relay_source_corrupt(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                              timestamp             : datetime,
                              packet                : bytes,
                              gateway               : 'Gateway',
                              ) -> tuple[O[int], O[bytes]]:
    """Emit a Relay From Source corrupt packet row."""
    packet_number  = _best_effort_corrupt_packet_number(packet, gateway)
    correlation_id = None if packet_number is not None else os.urandom(16)

    _emit_relay_source_event(packet_tracking_queue,
                             PacketStatus.CORRUPT,
                             timestamp,
                             packet_number         = packet_number,
                             best_effort_packet_id = packet_number is not None,
                             correlation_id        = correlation_id)
    return packet_number, correlation_id


def emit_relay_source_corrupt_packet_id(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                                        timestamp             : datetime,
                                        packet_number         : int,
                                        correlation_id        : bytes,
                                        ) -> None:
    """Update an unknown Relay From Source corrupt row with an inferred packet ID."""
    _emit_relay_source_event(packet_tracking_queue,
                             PacketStatus.CORRUPT,
                             timestamp,
                             packet_number  = packet_number,
                             correlation_id = correlation_id)


def emit_relay_source_blocked(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                              timestamp             : datetime,
                              packet_number         : int,
                              blocked_by_packet_id  : int,
                              ) -> None:
    """Emit a Relay From Source row for a packet waiting behind a blocker."""
    _emit_relay_source_event(packet_tracking_queue,
                             PacketStatus.BLOCKED,
                             timestamp,
                             packet_number        = packet_number,
                             blocked_by_packet_id = blocked_by_packet_id)


def write_rxp_datagram_with_tracking(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                                     gateway               : 'Gateway',
                                     datagram              : (DatagramReceiverCommand
                                                               | DatagramFilePassthrough
                                                               | DatagramContactOnlineStatus
                                                               | DatagramProfileOnlineStatus
                                                               | DatagramWhoisGroupMember
                                                               | DatagramWhoisGroupID
                                                               | DatagramReceiverGroupNotification
                                                               | DatagramIncomingMessage
                                                               | DatagramOutgoingMessage
                                                               | DatagramFileMulticast
                                                               | DatagramFileMulticastFragment
                                                               | DatagramClassifyCommit
                                                               | DatagramClassifyFileCancel
                                                               | DatagramClassifyFileFragment),
                                     autoreplay_times      : IntAutoreplayTimes,
                                     *,
                                     metadata              : O[PacketTrackingMetadata] = None,
                                     ) -> int:
    """Write one Relay-to-Destination datagram and emit send progress events."""
    packet = gateway.write_rxp_datagram(datagram)
    packet_number, _ = split_numbered_packet(packet)
    record_relay_destination_send(packet_tracking_queue,
                                  gateway,
                                  packet,
                                  autoreplay_times,
                                  metadata=metadata or relay_destination_metadata(datagram))
    return packet_number


def record_relay_destination_send(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                                  gateway               : 'Gateway',
                                  packet                : bytes,
                                  autoreplay_times      : IntAutoreplayTimes,
                                  *,
                                  metadata              : O[PacketTrackingMetadata] = None,
                                  ) -> None:
    """Repeat the current in-memory packet and emit progress, retaining no history."""
    packet_number, _ = split_numbered_packet(packet)
    total = max(1, int(autoreplay_times))
    _emit_relay_destination_event(packet_tracking_queue,
                                  PacketStatus.SENDING,
                                  packet_number,
                                  progress_current = 1,
                                  progress_total   = total,
                                  metadata         = metadata)

    for current in range(2, total + 1):
        gateway.send_numbered_packet(packet, finish=False)
        _emit_relay_destination_event(packet_tracking_queue,
                                      PacketStatus.SENDING,
                                      packet_number,
                                      progress_current = current,
                                      progress_total   = total,
                                      metadata         = metadata)

    gateway.finish_serial_send()
    _emit_relay_destination_event(packet_tracking_queue,
                                  PacketStatus.SENT,
                                  packet_number,
                                  progress_current = total,
                                  progress_total   = total,
                                  metadata         = metadata)


def _emit_relay_destination_event(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                                  status                : PacketStatus,
                                  packet_number         : int,
                                  *,
                                  progress_current      : O[int]                    = None,
                                  progress_total        : O[int]                    = None,
                                  metadata              : O[PacketTrackingMetadata] = None,
                                  ) -> None:
    """Put one Relay To Destination packet-tracking event into the GUI drain queue."""
    event = PacketTrackingEvent(direction        = PacketDirection.RELAY_TO_DESTINATION,
                                status           = status,
                                timestamp        = datetime.now(),
                                packet_id        = packet_number,
                                metadata         = metadata,
                                progress_current = progress_current,
                                progress_total   = progress_total)
    if packet_tracking_queue is None:
        return

    packet_tracking_queue.put(event)


def _emit_relay_source_event(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                             status                : PacketStatus,
                             timestamp             : datetime,
                             *,
                             packet_number         : O[int]                    = None,
                             metadata              : O[PacketTrackingMetadata] = None,
                             best_effort_packet_id : bool                      = False,
                             blocked_by_packet_id  : O[int]                    = None,
                             correlation_id        : O[bytes]                  = None,
                             ) -> None:
    """Put one Relay From Source packet-tracking event into the GUI drain queue."""
    event = PacketTrackingEvent(direction             = PacketDirection.RELAY_FROM_SOURCE,
                                status                = status,
                                timestamp             = timestamp,
                                packet_id             = packet_number,
                                metadata              = metadata,
                                correlation_id        = correlation_id,
                                best_effort_packet_id = best_effort_packet_id,
                                blocked_by_packet_id  = blocked_by_packet_id)
    if packet_tracking_queue is None:
        return

    packet_tracking_queue.put(event)


def _best_effort_corrupt_packet_number(packet: bytes, gateway: 'Gateway') -> O[int]:
    """Return a best-effort packet number from a corrupt Qubes packet."""
    if not gateway.settings.qubes:
        return None

    try:
        packet = base64.b85decode(packet)

        numbered_packet, _ = separate_trailer(packet, FieldLength.PACKET_CHECKSUM)
        packet_number, _   = split_numbered_packet(numbered_packet)
        return packet_number
    except (TypeError, ValueError):
        return None


def _short_address_from_payload(payload: bytes) -> tuple[str, str]:
    """Return short and full address strings from a datagram payload prefix."""
    try:
        address_bytes, _ = separate_header(payload, FieldLength.ONION_ADDRESS)
        onion_pub_key    = OnionPublicKeyContact.from_onion_address_bytes(address_bytes)
        return onion_pub_key.short_address, onion_pub_key.onion_address
    except (UnicodeDecodeError, SoftError, ValidationError, ValueError):
        return '', ''


def _source_file_recipients_from_payload(payload: bytes) -> tuple[str, str]:
    """Return compact recipient display metadata for a Source-to-Relay file."""
    try:
        recipient_count_bytes, remaining = separate_header(payload, FieldLength.ENCODED_INTEGER)
        recipient_count                  = bytes_to_int(recipient_count_bytes)
        if recipient_count == 1:
            return _short_address_from_payload(remaining)
        if recipient_count > 1:
            return f'{recipient_count} Receivers', ''
    except (TypeError, ValueError):
        return 'Receiver', ''

    return 'Receiver', ''
