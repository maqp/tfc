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

import unittest

from dataclasses import FrozenInstanceError
from datetime import datetime

from src.common.packet_tracking import (
    packet_status_text,
    PacketDirection,
    PacketStatus,
    PacketTrackingEvent,
    PacketTrackingMetadata,
    PacketTrackingSignal,
    PacketTrafficDirection,
    PacketType,
)

NOW = datetime(2026, 9, 22, 15, 30)


class TestPacketTrackingEnums(unittest.TestCase):
    """Test stable values shared across tracking producers and consumers."""

    def test_internal_stream_and_control_values(self) -> None:
        """Keep queue routing and history-control wire values stable."""
        self.assertEqual(
            [(member.name, member.value) for member in PacketDirection],
            [('TX_TO_RELAY', 'tx_to_relay'),
             ('RELAY_FROM_SOURCE', 'relay_from_source'),
             ('RELAY_TO_DESTINATION', 'relay_to_destination'),
             ('RECEIVER_FROM_RELAY', 'receiver_from_relay')])
        self.assertEqual(
            PacketTrackingSignal.CLEAR_HISTORY.value, 'clear_history')

    def test_user_facing_values(self) -> None:
        """Keep status, packet-type, and traffic-direction labels exact."""
        self.assertEqual(
            [member.value for member in PacketStatus],
            ['Queued', 'Sending', 'Resending', 'Sent',
             'Received', 'MISSED', 'CORRUPT', 'Blocked by'])
        self.assertEqual(
            [member.value for member in PacketType],
            ['Command', 'MC File', 'TM File', 'Message'])
        self.assertEqual(
            [member.value for member in PacketTrafficDirection],
            ['To', 'From'])


class TestPacketTrackingRecords(unittest.TestCase):
    """Test immutable tracking records and their defaults."""

    def test_metadata_defaults_and_identity_fields(self) -> None:
        """Default optional display text without losing the required identity."""
        metadata = PacketTrackingMetadata(
            PacketType.MESSAGE, PacketTrafficDirection.TO)

        self.assertEqual(metadata.packet_type, PacketType.MESSAGE)
        self.assertEqual(
            metadata.traffic_direction, PacketTrafficDirection.TO)
        self.assertEqual(metadata.nick, '')
        self.assertEqual(metadata.src_dst, '')
        self.assertEqual(metadata.src_dst_full, '')

    def test_event_defaults(self) -> None:
        """Leave optional correlation and progress state unset by default."""
        event = PacketTrackingEvent(
            PacketDirection.TX_TO_RELAY, PacketStatus.QUEUED, NOW)

        self.assertEqual(event.direction, PacketDirection.TX_TO_RELAY)
        self.assertEqual(event.status, PacketStatus.QUEUED)
        self.assertEqual(event.timestamp, NOW)
        self.assertIsNone(event.packet_id)
        self.assertIsNone(event.metadata)
        self.assertIsNone(event.progress_current)
        self.assertIsNone(event.progress_total)
        self.assertIsNone(event.correlation_id)
        self.assertFalse(event.best_effort_packet_id)
        self.assertIsNone(event.blocked_by_packet_id)

    def test_event_preserves_complete_tracking_state(self) -> None:
        """Preserve every supplied field without changing typed metadata."""
        metadata = PacketTrackingMetadata(
            PacketType.MC_FILE, PacketTrafficDirection.FROM,
            nick='Alice', src_dst='Source', src_dst_full='alice.onion')
        event = PacketTrackingEvent(
            direction=PacketDirection.RECEIVER_FROM_RELAY,
            status=PacketStatus.BLOCKED,
            timestamp=NOW,
            packet_id=7,
            metadata=metadata,
            progress_current=2,
            progress_total=5,
            correlation_id=b'correlation',
            best_effort_packet_id=True,
            blocked_by_packet_id=3)

        self.assertEqual(event.packet_id, 7)
        self.assertIs(event.metadata, metadata)
        self.assertEqual((event.progress_current, event.progress_total), (2, 5))
        self.assertEqual(event.correlation_id, b'correlation')
        self.assertTrue(event.best_effort_packet_id)
        self.assertEqual(event.blocked_by_packet_id, 3)

    def test_records_are_frozen_and_slotted(self) -> None:
        """Prevent mutation and accidental attributes on queue-safe records."""
        metadata = PacketTrackingMetadata(
            PacketType.COMMAND, PacketTrafficDirection.FROM)
        event = PacketTrackingEvent(
            PacketDirection.RELAY_FROM_SOURCE, PacketStatus.RECEIVED, NOW)

        with self.assertRaises(FrozenInstanceError):
            setattr(metadata, 'nick', 'Bob')
        with self.assertRaises((AttributeError, TypeError)):
            setattr(event, 'extra', True)


class TestPacketStatusText(unittest.TestCase):
    """Test status labels rendered by packet-tracking views."""

    def test_nonblocked_statuses_return_their_enum_value(self) -> None:
        """Return every ordinary status directly without extra context."""
        for status in PacketStatus:
            if status is PacketStatus.BLOCKED:
                continue
            with self.subTest(status=status):
                event = PacketTrackingEvent(
                    PacketDirection.TX_TO_RELAY, status, NOW)
                self.assertIs(packet_status_text(event), status)

    def test_blocked_status_without_packet_id_has_base_label(self) -> None:
        """Render a blocked event safely when its blocker is unknown."""
        event = PacketTrackingEvent(
            PacketDirection.RELAY_TO_DESTINATION,
            PacketStatus.BLOCKED,
            NOW)

        self.assertEqual(packet_status_text(event), 'Blocked by')

    def test_blocked_status_includes_zero_and_positive_packet_ids(self) -> None:
        """Include every known blocker identifier, including packet zero."""
        for packet_id in (0, 42):
            with self.subTest(packet_id=packet_id):
                event = PacketTrackingEvent(
                    PacketDirection.RELAY_TO_DESTINATION,
                    PacketStatus.BLOCKED,
                    NOW,
                    blocked_by_packet_id=packet_id)
                self.assertEqual(
                    packet_status_text(event), f'Blocked by {packet_id}')


if __name__ == '__main__':
    unittest.main()
