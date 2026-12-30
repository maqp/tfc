"""Test packet display state and isolation of identity metadata.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from unittest.mock import patch

from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.gui.common.packet_tracking.models import group_packet_errors, packet_tracking_row_from_event, PacketTrackingRow
from tests.unittests.gui.common.packet_tracking.fixtures import mock_packet_rows

NOW = datetime(2026, 9, 22, 15, 30)
ALICE = PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.TO, 'Alice', 'alice', 'alice.onion')
BOB = PacketTrackingMetadata(PacketType.MC_FILE, PacketTrafficDirection.FROM, 'Bob', 'bob', 'bob.onion')


class TestPacketTrackingModels(unittest.TestCase):
    """Verify display rows without relying on the table's Qt implementation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_status_flags_and_resend_availability(self) -> None:
        """Only missed/corrupt rows block later packets; unknown IDs cannot be resent."""
        for status in ('Queued', 'Sending', 'Resending', 'Sent', 'Received',
                       'MISSED', 'CORRUPT', 'Blocked by 8'):
            with self.subTest(status=status):
                row = PacketTrackingRow(9, NOW, 'Message', status=status)
                error = status in ('MISSED', 'CORRUPT')
                self.assertEqual(row.is_active, status in ('Sending', 'Resending'))
                self.assertEqual(row.is_error, error)
                self.assertEqual(row.blocks_later_packets, error)
                self.assertEqual(row.is_blocked, status == 'Blocked by 8')
                self.assertEqual(row.can_resend, not error)
                self.assertFalse(replace(row, packet_id=None).can_resend)

    def test_error_grouping_preserves_empty_short_and_discontinuous_runs(self) -> None:
        """Keep individual observations when IDs are unknown, repeated, or separated."""
        self.assertEqual(group_packet_errors([]), [])
        for packet_ids in ((1,), (1, 2), (1, 3), (None, 1), (1, None), (None, None), (2, 2)):
            with self.subTest(packet_ids=packet_ids):
                rows = [PacketTrackingRow(packet_id, NOW, '', status='CORRUPT') for packet_id in packet_ids]
                self.assertEqual(group_packet_errors(rows), rows)

        received = PacketTrackingRow(2, NOW, 'Message', status='Received')
        rows     = [PacketTrackingRow(1, NOW, '', status='MISSED'), received,
                    PacketTrackingRow(3, NOW, '', status='MISSED')]
        self.assertEqual(group_packet_errors(rows), rows)

    def test_numbered_error_groups_sort_ids_and_retain_timestamp_bounds(self) -> None:
        """Group out-of-order errors while preserving the input and surrounding rows."""
        received = PacketTrackingRow(9, NOW, 'Message', status='Received')
        for statuses, expected_status in ((('MISSED',) * 3, 'MISSING'),
                                          (('CORRUPT',) * 3, 'CORRUPT'),
                                          (('MISSED', 'CORRUPT', 'MISSED'), 'MIXED')):
            with self.subTest(statuses=statuses):
                errors = [PacketTrackingRow(packet_id, NOW + timedelta(seconds=index), '',
                                             status=status, shadow_row=status == 'MISSED')
                          for index, (packet_id, status) in enumerate(zip((2, 0, 1), statuses))]
                rows     = [received, *errors, received]
                expected = replace(errors[1], status=expected_status, shadow_row=False,
                                   packet_id_end=2, timestamp=NOW, timestamp_end=NOW + timedelta(seconds=2),
                                   observations=3)

                self.assertEqual(group_packet_errors(rows), [received, expected, received])
                self.assertEqual(rows, [received, *errors, received])
                self.assertTrue(expected.is_error)
                self.assertTrue(expected.blocks_later_packets)
                self.assertFalse(expected.can_resend)

    def test_unknown_error_groups_preserve_unknown_ids_and_known_run_boundaries(self) -> None:
        """Count repeated unknown corruption without joining it to numbered errors."""
        unknown = PacketTrackingRow(None, NOW, '', status='CORRUPT', corrupt_row=True)
        before  = PacketTrackingRow(1, NOW, '', status='MISSED')
        after   = PacketTrackingRow(2, NOW, '', status='MISSED')
        grouped = group_packet_errors([before, unknown, unknown, unknown, after])

        self.assertEqual(grouped, [before, replace(unknown, timestamp_end=NOW, observations=3), after])
        self.assertIsNone(grouped[1].packet_id)
        self.assertIsNone(grouped[1].packet_id_end)
        self.assertFalse(grouped[1].can_resend)

    def test_mock_rows_keep_packet_identity_direction_and_relative_time(self) -> None:
        """Scaffold commands and contact rows retain separate target names and packet IDs."""
        with patch('tests.unittests.gui.common.packet_tracking.fixtures.datetime', wraps=datetime) as clock:
            clock.now.return_value = NOW
            rows = mock_packet_rows(41, count=8)
        self.assertEqual([row.packet_id for row in rows], list(range(41, 49)))
        self.assertEqual([row.timestamp for row in rows], [NOW - timedelta(seconds=(8 - i) * 7) for i in range(8)])
        self.assertEqual((rows[0].packet_type, rows[0].nick, rows[0].src_dst, rows[0].direction),
                         ('Command', '', 'Receiver', 'To'))
        self.assertEqual((rows[4].packet_type, rows[4].nick, rows[4].src_dst), ('Command', '', 'Relay'))
        self.assertEqual((rows[1].nick, rows[1].src_dst, rows[1].direction), ('Bob', 'bcdef', 'From'))
        self.assertEqual((rows[2].nick, rows[2].src_dst, rows[2].direction), ('Carol', 'cdefg', 'To'))

    def test_mock_forced_direction_does_not_override_command_direction(self) -> None:
        """Relay/Receiver command headings keep the explicitly selected command target."""
        rows = mock_packet_rows(1, count=5, force_direction='From', command_targets=())
        self.assertEqual(rows[0].src_dst, 'Receiver')
        self.assertEqual(rows[0].direction, 'To')
        self.assertEqual(rows[1].direction, 'From')
        self.assertEqual(rows[4].src_dst, 'Receiver')
        self.assertEqual(mock_packet_rows(1, count=0), [])

    def test_mock_profiles_cover_completed_active_and_queued_progress(self) -> None:
        """Scaffold progress has distinct queued, in-flight, and complete states."""
        for profile in ('transmitter', 'relay_destination', 'receive'):
            with self.subTest(profile=profile):
                rows = mock_packet_rows(1, count=40, status_profile=profile)
                for row in rows:
                    if row.is_error:
                        self.assertEqual(row.progress, '')
                        self.assertEqual((row.packet_type, row.direction, row.nick, row.src_dst), ('', '', '', ''))
                    else:
                        current, total = map(int, row.progress.split('/'))
                        self.assertGreaterEqual(current, 0)
                        self.assertLessEqual(current, total)
                        if row.status == 'Queued':
                            self.assertEqual(current, 0)
                        elif not row.is_active:
                            self.assertEqual(current, total)
                self.assertTrue(any(row.is_active for row in rows))
                self.assertTrue(any(row.status == 'Queued' for row in rows))

    def test_mock_relay_blockage_keeps_original_corrupt_packet_id(self) -> None:
        """Source blockage is tied to the first corrupt packet and clears all identity fields."""
        rows = mock_packet_rows(123, count=40, status_profile='relay_source_blocked')
        self.assertEqual((rows[0].status, rows[0].packet_id), ('CORRUPT', 123))
        self.assertTrue(all(row.status == 'Blocked by 123' for row in rows[1:13]))
        self.assertEqual(rows[13].status, 'Received')
        for row in rows[:13]:
            self.assertEqual((row.packet_type, row.direction, row.nick, row.src_dst, row.progress), ('', '', '', '', ''))

    def test_mock_receiver_blockage_and_unrecoverable_corrupt_id(self) -> None:
        """Receiver misses packet 3065 and may later receive corruption without an exact ID."""
        rows = mock_packet_rows(3001, count=120, status_profile='receiver_blocked')
        self.assertTrue(all(row.status == 'Received' for row in rows[:64]))
        self.assertEqual((rows[64].status, rows[64].packet_id, rows[64].shadow_row), ('MISSED', 3065, True))
        self.assertTrue(all(row.status == 'Blocked by 3065' for row in rows[65:77]))
        self.assertEqual(rows[77].status, 'Received')
        self.assertEqual(rows[112].status, 'CORRUPT')
        self.assertIsNone(rows[112].packet_id)
        self.assertTrue(rows[112].corrupt_row)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_new_event_displays_exact_metadata_and_progress(self) -> None:
        """Keep each fresh packet's contact, direction, type, time, and progress."""
        for packet_id, metadata in ((41, ALICE), (42, BOB)):
            with self.subTest(packet_id=packet_id):
                event = PacketTrackingEvent(PacketDirection.TX_TO_RELAY, PacketStatus.SENDING, NOW,
                                             packet_id, metadata, 2, 3)
                row = packet_tracking_row_from_event(event)
                self.assertEqual(row.packet_id, packet_id)
                self.assertEqual(row.timestamp, NOW)
                self.assertEqual((row.packet_type, row.direction, row.nick, row.src_dst),
                                 (metadata.packet_type.value, metadata.traffic_direction.value, metadata.nick, metadata.src_dst))
                self.assertEqual(row.status, 'Sending')
                self.assertEqual(row.progress, '2/3')
                self.assertFalse(row.shadow_row)
                self.assertFalse(row.corrupt_row)

    def test_new_metadata_replaces_existing_identity_without_mutating_previous_row(self) -> None:
        """A fresh Bob event must not inherit Alice's display fields."""
        old = PacketTrackingRow(41, NOW, 'Message', 'To', 'Alice', 'alice', progress='1/3')
        event = PacketTrackingEvent(PacketDirection.TX_TO_RELAY, PacketStatus.SENT, NOW + timedelta(seconds=1),
                                     42, BOB, 3, 3)
        row = packet_tracking_row_from_event(event, old)
        self.assertEqual((row.packet_id, row.packet_type, row.direction, row.nick, row.src_dst, row.progress),
                         (42, 'MC File', 'From', 'Bob', 'bob', '3/3'))
        self.assertEqual((old.packet_id, old.nick, old.progress), (41, 'Alice', '1/3'))

    def test_partial_event_preserves_known_id_metadata_and_progress(self) -> None:
        """Status-only updates for a correlated packet keep its established display state."""
        old = PacketTrackingRow(41, NOW, 'Message', 'To', 'Alice', 'alice', progress='1/3')
        event = PacketTrackingEvent(PacketDirection.TX_TO_RELAY, PacketStatus.SENT, NOW + timedelta(seconds=1))
        for current, total in ((None, None), (2, None), (None, 3)):
            with self.subTest(current=current, total=total):
                row = packet_tracking_row_from_event(replace(event, progress_current=current, progress_total=total), old)
                self.assertEqual((row.packet_id, row.packet_type, row.direction, row.nick, row.src_dst, row.progress),
                                 (41, 'Message', 'To', 'Alice', 'alice', '1/3'))
                self.assertEqual(row.timestamp, event.timestamp)
                self.assertEqual(row.status, 'Sent')

    def test_error_and_blocked_events_clear_stale_identity_and_progress(self) -> None:
        """Corrupt, missed, and blocked packets cannot appear to belong to an earlier contact."""
        old = PacketTrackingRow(41, NOW, 'Message', 'To', 'Alice', 'alice', progress='1/3')
        for status, shadow, corrupt in ((PacketStatus.MISSED, True, False), (PacketStatus.CORRUPT, False, True),
                                        (PacketStatus.BLOCKED, False, False)):
            with self.subTest(status=status):
                event = PacketTrackingEvent(PacketDirection.RECEIVER_FROM_RELAY, status, NOW,
                                             42, BOB, 2, 3, blocked_by_packet_id=40)
                row = packet_tracking_row_from_event(event, old)
                self.assertEqual(row.packet_id, 42)
                self.assertEqual((row.packet_type, row.direction, row.nick, row.src_dst, row.progress), ('', '', '', '', ''))
                self.assertEqual((row.shadow_row, row.corrupt_row), (shadow, corrupt))
                self.assertEqual(row.status, 'Blocked by 40' if status is PacketStatus.BLOCKED else status.value)

    def test_event_without_metadata_keeps_unknown_fields_empty(self) -> None:
        """A new status-only event must not invent packet identity or prior progress."""
        event = PacketTrackingEvent(PacketDirection.RELAY_FROM_SOURCE, PacketStatus.CORRUPT, NOW)
        error_row = packet_tracking_row_from_event(event)
        self.assertIsNone(error_row.packet_id)
        self.assertTrue(error_row.corrupt_row)
        row = packet_tracking_row_from_event(replace(event, status=PacketStatus.RECEIVED, packet_id=42))
        self.assertEqual((row.packet_type, row.direction, row.nick, row.src_dst, row.progress), ('', '', '', '', ''))
        self.assertEqual(row.packet_id, 42)


if __name__ == '__main__':
    unittest.main()
