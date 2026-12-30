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

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Optional as O


class PacketDirection(str, Enum):
    """Internal packet-tracking stream."""
    TX_TO_RELAY          = 'tx_to_relay'
    RELAY_FROM_SOURCE    = 'relay_from_source'
    RELAY_TO_DESTINATION = 'relay_to_destination'
    RECEIVER_FROM_RELAY  = 'receiver_from_relay'


class PacketTrackingSignal(str, Enum):
    """Control signals delivered in packet-tracking event queues."""
    CLEAR_HISTORY = 'clear_history'


class PacketStatus(str, Enum):
    """Packet status values shown in packet-tracking rows."""
    QUEUED    = 'Queued'
    SENDING   = 'Sending'
    RESENDING = 'Resending'
    SENT      = 'Sent'
    RECEIVED  = 'Received'
    MISSED    = 'MISSED'
    CORRUPT   = 'CORRUPT'
    BLOCKED   = 'Blocked by'


class PacketType(str, Enum):
    """User-facing packet type labels."""
    COMMAND = 'Command'
    MC_FILE = 'MC File'
    TM_FILE = 'TM File'
    MESSAGE = 'Message'


class PacketTrafficDirection(str, Enum):
    """User-facing traffic direction labels."""
    TO   = 'To'
    FROM = 'From'


@dataclass(frozen=True, slots=True)
class PacketTrackingMetadata:
    """Display-safe metadata for one packet-tracking row."""
    packet_type       : PacketType
    traffic_direction : PacketTrafficDirection
    nick              : str = ''
    src_dst           : str = ''
    src_dst_full      : str = ''


@dataclass(frozen=True, slots=True)
class PacketTrackingEvent:
    """Multiprocessing-safe packet-tracking event."""
    direction             : PacketDirection
    status                : PacketStatus
    timestamp             : datetime
    packet_id             : O[int]                    = None
    metadata              : O[PacketTrackingMetadata] = None
    progress_current      : O[int]                    = None
    progress_total        : O[int]                    = None
    correlation_id        : O[bytes]                  = None
    best_effort_packet_id : bool                      = False
    blocked_by_packet_id  : O[int]                    = None


def packet_status_text(event: PacketTrackingEvent) -> str:
    """Return display text for a packet-tracking event status."""
    if event.status is PacketStatus.BLOCKED:
        if event.blocked_by_packet_id is None:
            return PacketStatus.BLOCKED.value
        return f'{PacketStatus.BLOCKED.value} {event.blocked_by_packet_id}'
    return event.status
