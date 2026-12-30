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

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Optional as O

from src.common.packet_tracking import packet_status_text, PacketStatus, PacketTrackingEvent
from src.common.statics import ReplayLimits


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

ACTIVE_PACKET_STATUSES       = frozenset(('Sending', 'Resending'))
ERROR_PACKET_STATUSES        = frozenset(('MISSED', 'MISSING', 'CORRUPT', 'MIXED'))
BLOCKED_PACKET_STATUS_PREFIX = 'Blocked by '

DEFAULT_PACKET_HISTORY_LIMIT = int(ReplayLimits.PACKET_HISTORY_SIZE)


@dataclass(frozen=True, slots=True)
class PacketTrackingRow:
    """One packet row displayed in the packet-tracking table."""
    packet_id     : O[int]
    timestamp     : datetime
    packet_type   : str
    direction     : str         = ''
    nick          : str         = ''
    src_dst       : str         = ''
    status        : str         = 'Queued'
    progress      : str         = ''
    shadow_row    : bool        = False
    corrupt_row   : bool        = False
    packet_id_end : O[int]      = None
    timestamp_end : O[datetime] = None
    observations  : int         = 1

    @property
    def is_active(self) -> bool:
        """Return True when the row represents an active send operation."""
        return self.status in ACTIVE_PACKET_STATUSES

    @property
    def is_error(self) -> bool:
        """Return True when the row represents a missed or corrupt packet."""
        return self.status in ERROR_PACKET_STATUSES

    @property
    def is_blocked(self) -> bool:
        """Return True when this packet is blocked by an earlier corrupt packet."""
        return self.status.startswith(BLOCKED_PACKET_STATUS_PREFIX)

    @property
    def blocks_later_packets(self) -> bool:
        """Return True when later packets wait for this missing or corrupt packet."""
        return self.is_error

    @property
    def can_resend(self) -> bool:
        """Return True when the row can offer a resend action."""
        return self.packet_id is not None and not self.is_error


def group_packet_errors(rows: list[PacketTrackingRow]) -> list[PacketTrackingRow]:
    """Bundle runs of at least three consecutive errors without inventing packet IDs."""
    # A corrupt row can arrive before the missing-ID shadows that precede it.
    # Sort only uninterrupted numbered error runs; preserve surrounding observations.
    ordered: list[PacketTrackingRow] = []
    numbered_errors: list[PacketTrackingRow] = []
    for row in rows:
        if row.is_error and row.packet_id is not None:
            numbered_errors.append(row)
            continue
        ordered.extend(sorted(numbered_errors, key=lambda error: error.packet_id or 0))
        numbered_errors.clear()
        ordered.append(row)
    ordered.extend(sorted(numbered_errors, key=lambda error: error.packet_id or 0))
    rows = ordered

    grouped: list[PacketTrackingRow] = []

    start = 0
    while start < len(rows):
        first = rows[start]
        end   = start + 1
        if first.is_error:
            while end < len(rows) and rows[end].is_error:
                previous_id = rows[end - 1].packet_id
                next_id     = rows[end].packet_id
                if previous_id is None and next_id is None:
                    end += 1
                elif previous_id is not None and next_id == previous_id + 1:
                    end += 1
                else:
                    break

        count = end - start
        if count < 3:
            grouped.extend(rows[start:end])
        else:
            last     = rows[end - 1]
            statuses = {row.status for row in rows[start:end]}
            status   = next(iter(statuses)) if len(statuses) == 1 else 'MIXED'
            if status == 'MISSED':
                status = 'MISSING'
            grouped.append(replace(first,
                                   status        = status,
                                   shadow_row    = False,
                                   packet_id_end = last.packet_id,
                                   timestamp     = min(row.timestamp for row in rows[start:end]),
                                   timestamp_end = max(row.timestamp for row in rows[start:end]),
                                   observations  = count))
        start = end
    return grouped


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def packet_tracking_row_from_event(event    : PacketTrackingEvent,
                                   existing : O[PacketTrackingRow] = None,
                                   ) -> PacketTrackingRow:
    """Return the row state produced by applying one event."""
    metadata    = event.metadata
    status      = packet_status_text(event)
    shadow_row  = event.status is PacketStatus.MISSED
    corrupt_row = event.status is PacketStatus.CORRUPT
    blocked_row = event.status is PacketStatus.BLOCKED
    packet_id   = event.packet_id
    if packet_id is None and existing is not None:
        packet_id = existing.packet_id

    # Error and blocked rows show only their status so stale identity fields cannot
    # make the row appear to describe the wrong packet.
    if shadow_row or corrupt_row or blocked_row:
        packet_type = ''
        direction   = ''
        nick        = ''
        src_dst     = ''
    elif metadata is not None:
        packet_type = metadata.packet_type.value
        direction   = metadata.traffic_direction.value
        nick        = metadata.nick
        src_dst     = metadata.src_dst
    elif existing is not None:
        packet_type = existing.packet_type
        direction   = existing.direction
        nick        = existing.nick
        src_dst     = existing.src_dst
    else:
        packet_type = ''
        direction   = ''
        nick        = ''
        src_dst     = ''

    if shadow_row or corrupt_row or blocked_row:
        progress = ''
    elif event.progress_current is None or event.progress_total is None:
        progress = existing.progress if existing is not None else ''
    else:
        progress = f'{event.progress_current}/{event.progress_total}'

    return PacketTrackingRow(packet_id   = packet_id,
                             timestamp   = event.timestamp,
                             packet_type = packet_type,
                             direction   = direction,
                             nick        = nick,
                             src_dst     = src_dst,
                             status      = status,
                             progress    = progress,
                             shadow_row  = shadow_row,
                             corrupt_row = corrupt_row)
