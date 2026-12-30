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
from queue import Full
from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.exceptions import SoftError, ValidationError
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.common.statics import DatagramHeader, FieldLength, Origin
from src.common.utils.io_replay import split_numbered_packet
from src.common.utils.strings import separate_header, separate_headers, separate_trailer
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.gui.common.packet_tracking.persistence import persist_packet_tracking_event

if TYPE_CHECKING:
    from multiprocessing import Queue

    from src.common.gateway.gateway import Gateway
    from src.datagrams.datagram import Datagram


def receiver_metadata(header   : bytes,
                      payload  : bytes,
                      datagram : 'O[Datagram]' = None,
                      ) -> PacketTrackingMetadata:
    """Return display-safe metadata for one Receiver-side datagram."""
    if header in (DatagramHeader.LOCAL_KEY,
                  DatagramHeader.COMMAND,
                  DatagramHeader.PASSTHROUGH_FILE):
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.FROM,
                                      src_dst           = 'Source')

    if header in (DatagramHeader.CONTACT_STATUS,
                  DatagramHeader.PROFILE_STATUS,
                  DatagramHeader.WHOIS_GROUP_MEMBER,
                  DatagramHeader.WHOIS_GROUP_ID):
        return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                      traffic_direction = PacketTrafficDirection.FROM,
                                      src_dst           = 'Relay')

    if header == DatagramHeader.MESSAGE:
        return _receiver_message_metadata(payload, datagram)

    if header == DatagramHeader.FILE:
        return _receiver_file_metadata(payload, datagram)

    return PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                  traffic_direction = PacketTrafficDirection.FROM,
                                  src_dst           = 'Relay')


def emit_receiver_received(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                           timestamp             : datetime,
                           packet_number         : int,
                           header                : bytes,
                           payload               : bytes,
                           datagram              : 'O[Datagram]' = None,
                           namespace             : O[str]        = None,
                           ) -> None:
    """Emit a Receiver accepted packet event."""
    _emit_receiver_event(packet_tracking_queue,
                         PacketStatus.RECEIVED,
                         timestamp,
                         packet_number = packet_number,
                         metadata      = receiver_metadata(header, payload, datagram),
                         namespace     = namespace)


def emit_receiver_missed(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                         timestamp             : datetime,
                         packet_number         : int,
                         namespace             : O[str] = None,
                         ) -> None:
    """Emit a Receiver missed-packet shadow row."""
    _emit_receiver_event(packet_tracking_queue,
                         PacketStatus.MISSED,
                         timestamp,
                         packet_number = packet_number,
                         namespace     = namespace)


def emit_receiver_corrupt(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                          timestamp             : datetime,
                          packet                : bytes,
                          gateway               : 'Gateway',
                          ) -> tuple[O[int], O[bytes]]:
    """Emit a Receiver corrupt packet row."""
    packet_number  = _best_effort_corrupt_packet_number(packet, gateway)
    correlation_id = None if packet_number is not None else os.urandom(16)
    _emit_receiver_event(packet_tracking_queue,
                         PacketStatus.CORRUPT,
                         timestamp,
                         packet_number         = packet_number,
                         best_effort_packet_id = packet_number is not None,
                         correlation_id        = correlation_id,
                         namespace             = gateway.settings.program_id)
    return packet_number, correlation_id


def emit_receiver_corrupt_packet_id(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                                    timestamp             : datetime,
                                    packet_number         : int,
                                    correlation_id        : bytes,
                                    namespace             : str,
                                    ) -> None:
    """Update an unknown Receiver corrupt row with an inferred packet ID."""
    _emit_receiver_event(packet_tracking_queue,
                         PacketStatus.CORRUPT,
                         timestamp,
                         packet_number  = packet_number,
                         correlation_id = correlation_id,
                         namespace      = namespace)


def _emit_receiver_event(packet_tracking_queue : 'O[Queue[PacketTrackingEvent]]',
                         status                : PacketStatus,
                         timestamp             : datetime,
                         *,
                         packet_number         : O[int]                    = None,
                         metadata              : O[PacketTrackingMetadata] = None,
                         best_effort_packet_id : bool                      = False,
                         blocked_by_packet_id  : O[int]                    = None,
                         correlation_id        : O[bytes]                  = None,
                         namespace             : O[str]                    = None,
                         ) -> None:
    """Put one Receiver packet-tracking event into the GUI drain queue."""
    event = PacketTrackingEvent(direction             = PacketDirection.RECEIVER_FROM_RELAY,
                                status                = status,
                                timestamp             = timestamp,
                                packet_id             = packet_number,
                                metadata              = metadata,
                                correlation_id        = correlation_id,
                                best_effort_packet_id = best_effort_packet_id,
                                blocked_by_packet_id  = blocked_by_packet_id)
    if namespace is not None:
        persist_packet_tracking_event(namespace, event)

    if packet_tracking_queue is None:
        return

    # The persisted history remains available when a paused GUI falls behind.
    try:
        packet_tracking_queue.put_nowait(event)
    except Full:
        pass


def _receiver_message_metadata(payload  : bytes,
                               datagram : 'O[Datagram]',
                               ) -> PacketTrackingMetadata:
    """Return Receiver metadata for a message datagram."""
    if isinstance(datagram, DatagramOutgoingMessage):
        return _contact_metadata(PacketType.MESSAGE, PacketTrafficDirection.TO, datagram.pub_key_contact)

    if isinstance(datagram, DatagramIncomingMessage):
        return _contact_metadata(PacketType.MESSAGE, PacketTrafficDirection.FROM, datagram.pub_key_contact)

    try:
        address_bytes, origin_bytes, _payload = separate_headers(payload, [FieldLength.ONION_ADDRESS,
                                                                           FieldLength.ORIGIN_HEADER])
        direction = PacketTrafficDirection.TO if Origin(origin_bytes) == Origin.USER else PacketTrafficDirection.FROM

        return _contact_metadata(PacketType.MESSAGE,
                                 direction,
                                 OnionPublicKeyContact.from_onion_address_bytes(address_bytes))

    except (UnicodeDecodeError, SoftError, ValidationError, ValueError):
        return PacketTrackingMetadata(packet_type       = PacketType.MESSAGE,
                                      traffic_direction = PacketTrafficDirection.FROM)


def _receiver_file_metadata(payload  : bytes,
                            datagram : 'O[Datagram]',
                            ) -> PacketTrackingMetadata:
    """Return Receiver metadata for a multicast file fragment."""
    if isinstance(datagram, DatagramFileMulticastFragment):
        return _contact_metadata(PacketType.MC_FILE, PacketTrafficDirection.FROM, datagram.pub_key_contact)

    try:
        address_bytes, _payload = separate_header(payload, FieldLength.ONION_ADDRESS)

        return _contact_metadata(PacketType.MC_FILE,
                                 PacketTrafficDirection.FROM,
                                 OnionPublicKeyContact.from_onion_address_bytes(address_bytes))

    except (UnicodeDecodeError, SoftError, ValidationError, ValueError):
        return PacketTrackingMetadata(packet_type       = PacketType.MC_FILE,
                                      traffic_direction = PacketTrafficDirection.FROM)


def _contact_metadata(packet_type : PacketType,
                      direction   : PacketTrafficDirection,
                      contact     : OnionPublicKeyContact,
                      ) -> PacketTrackingMetadata:
    """Return metadata that displays a contact address."""
    return PacketTrackingMetadata(packet_type       = packet_type,
                                  traffic_direction = direction,
                                  src_dst           = contact.short_address,
                                  src_dst_full      = contact.onion_address)


def _best_effort_corrupt_packet_number(packet: bytes, gateway: 'Gateway') -> O[int]:
    """Return a best-effort packet number from a corrupt Qubes packet."""
    if not gateway.settings.qubes:
        return None

    try:
        packet = base64.b85decode(packet)

        # Incomplete framing and reserved ID zero cannot identify a resendable packet.
        if len(packet) < FieldLength.PACKET_CHECKSUM + FieldLength.ENCODED_INTEGER:
            return None

        numbered_packet, _ = separate_trailer(packet, FieldLength.PACKET_CHECKSUM)
        packet_number, _   = split_numbered_packet(numbered_packet)
        return packet_number if packet_number > 0 else None
    except (TypeError, ValueError):
        return None
