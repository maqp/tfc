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

from datetime import datetime, timedelta
from typing import Optional as O

from src.gui.common.packet_tracking.models import ACTIVE_PACKET_STATUSES, BLOCKED_PACKET_STATUS_PREFIX, ERROR_PACKET_STATUSES, PacketTrackingRow


RELAY_SOURCE_BLOCKED_COUNT   = 12
RECEIVER_BLOCKED_START_INDEX = 64
RECEIVER_BLOCKED_COUNT       = 12

PACKET_TYPES           = ('Command', 'MC File', 'TM File', 'Message')
PACKET_STATUS_PROFILES = {'transmitter'      : ('Sent',) * 10 + ('Sending', 'Resending') + ('Queued',) * 4,
                          'relay_destination': ('Sent',) * 10 + ('Sending',) + ('Queued',) * 4,
                          'receive'          : (('Received',) * 8 + ('MISSED', 'CORRUPT') + ('Received', 'Sending', 'Queued'))}


def mock_packet_rows(start_packet_id   : int,
                     count             : int             = 150,
                     *,
                     force_direction   : O[str]          = None,
                     command_targets   : tuple[str, ...] = ('Receiver', 'Relay'),
                     command_direction : str             = 'To',
                     status_profile    : str             = 'receive',
                     ) -> list[PacketTrackingRow]:
    """Build sample packet rows for packet-tracking tests."""
    now      = datetime.now()
    nicks    = ('Alice', 'Bob', 'Carol', 'Dave', 'Eve', 'Mallory')
    src_dsts = ('abcde', 'bcdef', 'cdefg', 'defgh', 'efghi', 'fghij')

    command_targets = command_targets or ('Receiver',)

    rows: list[PacketTrackingRow] = []

    for index in range(count):
        # Create the packet's deterministic timestamp, type, status, and ID.
        packet_type = PACKET_TYPES[index % len(PACKET_TYPES)]
        status      = _mock_status(index, status_profile, start_packet_id)
        timestamp   = now - timedelta(seconds=(count - index) * 7)

        packet_id : O[int] = start_packet_id + index

        nick      = ''
        direction = force_direction or ('To' if index % 2 == 0 else 'From')

        # Add mock identity fields for commands and contact-bound payloads.
        if packet_type == 'Command':
            src_dst   = command_targets[(index // len(PACKET_TYPES)) % len(command_targets)]
            direction = command_direction
        else:
            nick    = nicks[index % len(nicks)]
            src_dst = src_dsts[index % len(src_dsts)]

        progress      = _mock_progress(index, status)
        shadow_row    = status == 'MISSED'
        corrupt_row   = status == 'CORRUPT'
        blocked_row   = status.startswith(BLOCKED_PACKET_STATUS_PREFIX)
        hide_metadata = shadow_row or corrupt_row or blocked_row

        # Some corrupt mock packets intentionally lack a recoverable packet ID.
        if corrupt_row and index % 4 == 0 and status_profile != 'relay_source_blocked':
            packet_id = None

        rows.append(PacketTrackingRow(
            packet_id   = packet_id,
            timestamp   = timestamp,
            packet_type = '' if hide_metadata else packet_type,
            direction   = '' if hide_metadata else direction,
            nick        = '' if hide_metadata else nick,
            src_dst     = '' if hide_metadata else src_dst,
            status      = status,
            progress    = progress,
            shadow_row  = shadow_row,
            corrupt_row = corrupt_row))

    return rows


def _mock_status(index: int, status_profile: str, start_packet_id: int) -> str:
    """Return the mock status for one row."""
    if status_profile == 'relay_source_blocked':
        if index == 0:
            return 'CORRUPT'
        if index <= RELAY_SOURCE_BLOCKED_COUNT:
            return f'{BLOCKED_PACKET_STATUS_PREFIX}{start_packet_id}'

        statuses = PACKET_STATUS_PROFILES['receive']
        return statuses[(index - RELAY_SOURCE_BLOCKED_COUNT - 1) % len(statuses)]

    if status_profile == 'receiver_blocked':
        if index < RECEIVER_BLOCKED_START_INDEX:
            return 'Received'
        if index == RECEIVER_BLOCKED_START_INDEX:
            return 'MISSED'
        if index <= RECEIVER_BLOCKED_START_INDEX + RECEIVER_BLOCKED_COUNT:
            blocking_packet_id = start_packet_id + RECEIVER_BLOCKED_START_INDEX
            return f'{BLOCKED_PACKET_STATUS_PREFIX}{blocking_packet_id}'

        statuses     = PACKET_STATUS_PROFILES['receive']
        status_index = index - RECEIVER_BLOCKED_START_INDEX - RECEIVER_BLOCKED_COUNT - 1
        return statuses[status_index % len(statuses)]

    statuses = PACKET_STATUS_PROFILES[status_profile]
    return statuses[index % len(statuses)]


def _mock_progress(index: int, status: str) -> str:
    """Return varied mock replay progress values."""
    if status in ERROR_PACKET_STATUSES or status.startswith(BLOCKED_PACKET_STATUS_PREFIX):
        return ''

    total = 1 + (index % 3)
    if status == 'Queued':
        current = 0
    elif status in ACTIVE_PACKET_STATUSES:
        current = 1 + (index % total)
    else:
        current = total

    return f'{current}/{total}'
