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

from collections import deque
from queue import Empty
from unittest.mock import MagicMock, call, patch

from src.common.gateway import serial_receive as receive
from src.common.gateway.reed_solomon import RSCodec, ReedSolomonError
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.statics import DatagramHeader, Delay, FieldLength


LANES  = tuple(SerialInterfaceSettings(f'/dev/ttyUSB{i}', f'Lane {i}', True) for i in range(3))
PACKET = (1).to_bytes(FieldLength.ENCODED_INTEGER) + b'message'


def checked_packet(packet: bytes) -> bytes:
    """Encode a decoded packet with two-byte Reed-Solomon correction."""
    return bytes(RSCodec(4).encode(packet))


def serial_copy(packet    : bytes = checked_packet(PACKET),
                lane      : int   = 0,
                started   : int   = 100,
                completed : int   = 110,
                ) -> receive.SerialPacketCopy:
    """Build a timed wire copy from one selected lane."""
    return receive.SerialPacketCopy(LANES[lane], packet, started, completed)


class TestSerialVoting(unittest.TestCase):
    """Test bit and length voting independently of transport and decoding."""

    def test_bit_and_byte_majorities_preserve_each_bit(self) -> None:
        """Choose the majority at every position rather than the majority byte."""
        self.assertEqual(receive.set_bit(0x80, 0), 0x81)
        self.assertEqual(receive.read_bit(0x80, 7), 1)
        self.assertEqual(receive.read_bit(0x80, 0), 0)
        self.assertEqual(receive.majority_vote_bit([0, 0, 1]), 0)
        self.assertEqual(receive.majority_vote_bit([1, 0, 1]), 1)
        self.assertEqual(receive.majority_vote_byte([0xf0, 0xcc, 0xaa]), 0xe8)

    @patch('src.common.gateway.serial_receive.secrets.randbits')
    def test_bit_ties_use_random_choice(self, mock_random: MagicMock) -> None:
        """Use an unbiased random bit for either possible tied outcome."""
        for bit in (0, 1):
            mock_random.return_value = bit
            self.assertEqual(receive.majority_vote_bit([0, 1]), bit)
        self.assertEqual(mock_random.call_args_list, [call(1), call(1)])

    @patch('src.common.gateway.serial_receive.secrets.choice', return_value=2)
    def test_length_selection_rejects_empty_input_and_randomizes_ties(self, mock_choice: MagicMock) -> None:
        """Retain every copy at the winning length, including an empty frame."""
        with self.assertRaises(ValueError):
            receive.select_common_length_packets([])
        self.assertEqual(receive.select_common_length_packets([b'a', b'ab']), [b'ab'])
        mock_choice.assert_called_once_with([1, 2])
        self.assertEqual(receive.select_common_length_packets([b'', b'', b'a']), [b'', b''])
        self.assertEqual(receive.majority_vote_packet_bytes([b'\xf0', b'\xcc', b'\xaa', b'long']), b'\xe8')

    def test_voting_requires_three_copies_and_distinct_lanes_per_set(self) -> None:
        """Permit repeated lanes across replays while rejecting ambiguous sets."""
        copy = serial_copy(b'abc')
        self.assertIsNone(receive.majority_vote_serial_sets([[copy, copy, copy]]))
        self.assertIsNone(receive.majority_vote_serial_sets([[copy], [copy]]))
        self.assertEqual(receive.majority_vote_serial_sets([[copy], [copy], [copy]]), b'abc')


class TestSerialReception(unittest.TestCase):
    """Test integrity, frame timing, and bounded delivery history."""

    def setUp(self) -> None:
        """Create a local Reed-Solomon gateway with three selected receive lanes."""
        self.gateway = MagicMock()
        self.gateway.settings.session_serial_error_correction = 2
        self.gateway.settings.local_testing_mode = True
        self.gateway.settings.serial_interfaces = LANES
        self.gateway.local_test_input = None

    def test_rs_validation(self) -> None:
        """Accept valid framing and reject short, corrupt, or uncorrectable frames."""
        self.assertEqual(receive.decode_and_validate_serial_copy(self.gateway, checked_packet(PACKET)), PACKET)
        self.assertIsNone(receive.decode_and_validate_serial_copy(self.gateway, b''))
        self.assertIsNone(receive.decode_and_validate_serial_copy(self.gateway, b'short'))
        self.assertIsNone(receive.decode_and_validate_serial_copy(self.gateway, b'1234'))
        encoded = bytearray(RSCodec(4).encode(PACKET))
        encoded[0] ^= 1
        self.assertEqual(receive.decode_and_validate_serial_copy(self.gateway, bytes(encoded)), PACKET)
        with patch.object(RSCodec, 'decode', side_effect=ReedSolomonError('uncorrectable')):
            self.assertIsNone(receive.decode_and_validate_serial_copy(self.gateway, bytes(encoded)))

    @patch('src.common.gateway.serial_receive.time.sleep')
    @patch('src.common.gateway.serial_receive.time.monotonic_ns', side_effect=[100, 110, 120, 131])
    def test_frame_reader_records_first_bytes_and_waits_for_idle_timeout(self,
                                                                      mock_clock : MagicMock,
                                                                      mock_sleep : MagicMock,
                                                                      ) -> None:
        """Join chunks and require idle time strictly greater than the timeout."""
        port = MagicMock()
        port.read_all.side_effect = [b'', b'a', b'b', b'', b'']
        copy = receive.read_serial_copy(port, LANES[0], receive_timeout=0.000000020)
        self.assertEqual(copy, serial_copy(b'ab', completed=131))
        mock_sleep.assert_called_once_with(0.0001)
        self.assertEqual(mock_clock.call_count, 4)

    def test_frame_reader_raises_transport_error(self) -> None:
        """Leave reconnect decisions to the caller without returning partial data."""
        port = MagicMock()
        port.read_all.side_effect = OSError('disconnected')
        with self.assertRaisesRegex(OSError, 'disconnected'):
            receive.read_serial_copy(port, LANES[0], receive_timeout=0.1)

    def test_history_is_bounded_and_replay_boundaries_are_exclusive(self) -> None:
        """Retain original anchors and evict only the oldest accepted delivery."""
        delivery = receive.SerialPacketDelivery(PACKET, 100, 200)
        invalid_histories: tuple[deque[receive.SerialPacketDelivery], ...] = (deque(), deque(maxlen=0))
        for invalid_history in invalid_histories:
            with self.assertRaises(ValueError):
                receive.remember_serial_delivery(invalid_history, delivery)
        history: deque[receive.SerialPacketDelivery] = deque(maxlen=1)
        receive.remember_serial_delivery(history, delivery)
        for started, expected in ((89, False), (90, False), (91, True), (199, True), (200, False)):
            self.assertEqual(receive.serial_packet_was_delivered(history, PACKET,
                                                                 receive_started_at_ns=started,
                                                                 grouping_window_ns=10), expected)
        self.assertFalse(receive.serial_packet_was_delivered(history, b'other',
                                                            receive_started_at_ns=100, grouping_window_ns=10))
        with self.assertRaises(ValueError):
            receive.serial_packet_was_delivered(history, PACKET, receive_started_at_ns=100, grouping_window_ns=0)
        newer = receive.SerialPacketDelivery(b'new', 300, 310)
        receive.remember_serial_delivery(history, newer)
        self.assertEqual(list(history), [newer])

    def test_grouping_sorts_without_changing_input_and_keeps_fixed_anchor(self) -> None:
        """Start a new group at the exact window boundary despite intervening copies."""
        copies = [serial_copy(started=110), serial_copy(started=109), serial_copy()]
        self.assertEqual(receive.group_serial_copies(copies, grouping_window_ns=10),
                         [[copies[2], copies[1]], [copies[0]]])
        self.assertEqual(copies[0].receive_started_at_ns, 110)
        self.assertEqual(receive.group_serial_copies([], grouping_window_ns=10), [])
        with self.assertRaises(ValueError):
            receive.group_serial_copies(copies, grouping_window_ns=0)

    @patch('src.common.gateway.serial_receive.time.monotonic_ns', side_effect=[50, 100, 101, 102])
    def test_collection_expires_health_while_idle_and_retains_later_groups(self, mock_clock: MagicMock) -> None:
        """Handle an idle queue and leave the next timing group pending."""
        queue   = MagicMock()
        health  = MagicMock()
        pending: list[receive.SerialPacketCopy] = []
        first, later = serial_copy(), serial_copy(started=120)
        queue.get.side_effect = [Empty, first, later, Empty]
        self.assertEqual(receive.collect_serial_copies(queue, pending, health, grouping_window_ns=10), [first])
        self.assertEqual(pending, [later])
        health.finish_expired.assert_called_once_with(50)
        health.observe.assert_called_once_with([first])
        self.assertEqual(mock_clock.call_count, 4)

    @patch('src.common.gateway.serial_receive.time.monotonic_ns', side_effect=[100, 110])
    def test_collection_deadline_uses_pending_copy_without_queue_wait(self, mock_clock: MagicMock) -> None:
        """Stop collection at a fixed deadline even with continuous traffic."""
        queue   = MagicMock()
        health  = MagicMock()
        pending = [serial_copy()]
        self.assertEqual(receive.collect_serial_copies(queue, pending, health, grouping_window_ns=10), [serial_copy()])
        queue.get.assert_not_called()
        self.assertEqual(mock_clock.call_count, 2)
        with self.assertRaises(ValueError):
            receive.collect_serial_copies(queue, pending, health, grouping_window_ns=-1)

    def test_packet_numbers_exclude_short_zero_and_bootstrap_packets(self) -> None:
        """Preserve numbered prefixes and ignore both unnumbered key headers."""
        for packet in (b'', bytes(8), DatagramHeader.LOCAL_KEY + bytes(9), DatagramHeader.RELAY_BUFFER_KEY + bytes(9)):
            self.assertIsNone(receive.serial_packet_number(packet))
        self.assertEqual(receive.serial_packet_number(PACKET), 1)
        self.assertEqual(receive.serial_set_packet_numbers([serial_copy()], correction=2), {1})
        self.assertEqual(receive.serial_set_packet_numbers([serial_copy(b'')], correction=2), set())
        for correction in (2, 125):
            encoded = bytes(RSCodec(2 * correction).encode(PACKET))
            self.assertEqual(receive.serial_set_packet_numbers([serial_copy(encoded)], correction=correction), {1})
        self.assertEqual(receive.serial_set_packet_numbers([serial_copy(b'12345')], correction=2), set())

    def test_repeat_interval_includes_physical_write_timeout_only_for_hardware(self) -> None:
        """Budget frame duration, packet spacing, and physical writer timeouts."""
        self.assertEqual(receive.serial_repeat_interval_ns(self.gateway, [serial_copy()], grouping_window_ns=10), 30)
        self.gateway.settings.local_testing_mode = False
        self.assertEqual(receive.serial_repeat_interval_ns(self.gateway, [serial_copy()], grouping_window_ns=10),
                         30 + int(Delay.SERIAL_WRITE_TIMEOUT_MARGIN * 1_000_000_000))

    def test_health_merges_replays_and_records_lane_success_once_at_expiry(self) -> None:
        """Retain the first deadline and accumulate successful lanes across repeats."""
        health = receive.SerialReceiveHealth(self.gateway, MagicMock(value=3), 10)
        health.observe([serial_copy(), serial_copy(b'bad', lane=1)])
        attempt = health.attempts[0]
        self.assertEqual(attempt.successful, {LANES[0].serial_interface})
        self.assertEqual(attempt.replay_until_ns, 170)
        health.finish_expired(189)
        self.gateway.record_serial_attempt.assert_not_called()
        health.observe([serial_copy(lane=1, started=130, completed=140)])
        self.assertEqual(len(health.attempts), 1)
        self.assertEqual(attempt.successful, {LANES[0].serial_interface, LANES[1].serial_interface})
        self.assertEqual(attempt.replay_until_ns, 170)
        health.finish_expired(190)
        self.gateway.record_serial_attempt.assert_called_once_with(LANES, attempt.successful, direction='Input')
        self.assertEqual(health.attempts, [])
        health.finish_expired(200)
        self.assertEqual(self.gateway.record_serial_attempt.call_count, 1)

    def test_health_uses_local_lanes_and_breadth_window_for_bootstrap_packets(self) -> None:
        """Use simulator selections and avoid replay counts for unnumbered keys."""
        self.gateway.local_test_input = MagicMock(interfaces=list(LANES[:2]))
        health = receive.SerialReceiveHealth(self.gateway, MagicMock(value=3), 10)
        health.observe([serial_copy(checked_packet(DatagramHeader.LOCAL_KEY + bytes(8)))])
        self.assertEqual(health.attempts[0].interfaces, LANES[:2])
        self.assertEqual(health.attempts[0].replay_until_ns, 110)
        health.observe([serial_copy(b'bad', lane=1, started=105, completed=115)])
        self.assertEqual(len(health.attempts), 1)
        health.observe([serial_copy(started=115, completed=125)])
        self.assertEqual(len(health.attempts), 2)
        health.observe([serial_copy(started=300, completed=310)])
        self.assertEqual(len(health.attempts), 1)

    @patch('src.common.gateway.serial_receive.time.monotonic_ns', return_value=0)
    def test_replay_collection_is_lazy_matches_numbers_and_retains_unmatched_set(self, mock_clock: MagicMock) -> None:
        """Fetch repeats only on demand and return a different packet to pending."""
        first  = [serial_copy()]
        repeat = [serial_copy(started=130, completed=140)]
        other  = [serial_copy(checked_packet((2).to_bytes(8) + b'other'), started=160)]
        queue  = MagicMock()
        health = MagicMock()
        pending = list(repeat)
        queue.get.side_effect = [Empty, other[0], Empty]
        sets = receive.collect_serial_replay_sets(self.gateway, queue, pending, first, health, grouping_window_ns=10)
        self.assertEqual(next(sets), first)
        queue.get.assert_not_called()
        self.assertEqual(next(sets), repeat)
        self.assertEqual(list(sets), [])
        self.assertEqual(pending, other)
        self.assertEqual(health.observe.call_args_list, [call(repeat), call(other)])
        self.assertEqual(mock_clock.call_count, 4)

    def test_replay_collection_stops_on_timeout_or_unnumbered_packet(self) -> None:
        """Bound repeat waits and avoid waiting for automatic bootstrap repeats."""
        queue = MagicMock()
        queue.get.side_effect = Empty
        self.assertEqual(list(receive.collect_serial_replay_sets(self.gateway, queue, [], [serial_copy()],
                                                                 MagicMock(), grouping_window_ns=10)), [[serial_copy()]])
        queue.get.assert_called_once_with(timeout=30 / 1_000_000_000)
        queue.reset_mock()
        first = [serial_copy(checked_packet(b'key'))]
        self.assertEqual(list(receive.collect_serial_replay_sets(self.gateway, queue, [], first,
                                                                 MagicMock(), grouping_window_ns=10)), [first])
        queue.get.assert_not_called()
        with self.assertRaises(ValueError):
            list(receive.collect_serial_replay_sets(self.gateway, queue, [], first, MagicMock(), grouping_window_ns=0))

    def test_duplicate_set_suppression_retains_valid_different_packets(self) -> None:
        """Suppress only matching hints within the deadline without hiding new data."""
        history = [receive.SerialPacketDelivery(PACKET, 100, 200)]
        for copies, expected in (([serial_copy()], True),
                                 ([serial_copy(started=200)], False),
                                 ([serial_copy(checked_packet((2).to_bytes(8)))], False),
                                 ([serial_copy(), serial_copy(checked_packet(PACKET + b'new'), lane=1)], False),
                                 ([serial_copy(), serial_copy(b'bad', lane=1)], True)):
            self.assertEqual(receive.serial_set_was_delivered(self.gateway, copies, history,
                                                             grouping_window_ns=10), expected)

    def test_reconstruction_validates_policy_and_handles_empty_or_failed_sets(self) -> None:
        """Reject invalid limits and stop at exhaustion or the configured replay limit."""
        for count, window in ((0, 10), (1, 0)):
            with self.assertRaises(ValueError):
                receive.reconstruct_serial_packet(self.gateway, iter([]), replay_count=count, grouping_window_ns=window)
        for sets, count in (([], 1), ([[]], 2), ([[serial_copy(b'bad')]], 1),
                            ([[serial_copy(b'a', lane=i) for i in range(3)]], 1)):
            self.assertIsNone(receive.reconstruct_serial_packet(self.gateway, iter(sets),
                                                                replay_count=count, grouping_window_ns=10))

    def test_reconstruction_recovers_individual_then_votes_across_replays(self) -> None:
        """Recover corrupt copies cumulatively and retain the original start anchor."""
        wire   = checked_packet(PACKET)
        copies = []
        for index in range(3):
            damaged = bytearray(wire)
            for offset in range(8 + index * 3, 11 + index * 3):
                damaged[offset] ^= 0xff
            copies.append(serial_copy(bytes(damaged), started=100 + index * 30, completed=110 + index * 30))
        sets = iter([[copy] for copy in copies])
        self.assertEqual(receive.reconstruct_serial_packet(self.gateway, sets, replay_count=3, grouping_window_ns=10),
                         receive.SerialPacketDelivery(PACKET, 100, 170))
        remaining = iter([[serial_copy()], [serial_copy(b'unconsumed')]])
        self.assertEqual(receive.reconstruct_serial_packet(self.gateway, remaining,
                                                           replay_count=2, grouping_window_ns=10),
                         receive.SerialPacketDelivery(PACKET, 100, 140))
        self.assertEqual(next(remaining), [serial_copy(b'unconsumed')])
        bootstrap = DatagramHeader.LOCAL_KEY + bytes(8)
        self.assertEqual(receive.reconstruct_serial_packet(self.gateway,
                                                           iter([[serial_copy(checked_packet(bootstrap))]]),
                                                           replay_count=3, grouping_window_ns=10),
                         receive.SerialPacketDelivery(bootstrap, 100, 110))

    @patch.object(receive, 'collect_serial_copies')
    def test_receive_delivers_and_remembers_valid_packet(self, mock_collect: MagicMock) -> None:
        """Run real validation and reconstruction through the receive orchestrator."""
        mock_collect.return_value = [serial_copy()]
        history: deque[receive.SerialPacketDelivery] = deque(maxlen=2)
        delivery = receive.receive_serial_packet(self.gateway, MagicMock(), [], history, MagicMock(),
                                                 grouping_window_ns=10, replay_count=MagicMock(value=1))
        self.assertEqual(delivery, receive.SerialPacketDelivery(PACKET, 100, 110))
        self.assertEqual(list(history), [delivery])

    @patch.object(receive, 'collect_serial_copies')
    def test_receive_reports_raw_corruption_without_remembering_it(self, mock_collect: MagicMock) -> None:
        """Return the original wire bytes when all reconstruction attempts fail."""
        mock_collect.return_value = [serial_copy(b'bad')]
        history: deque[receive.SerialPacketDelivery] = deque(maxlen=2)
        self.assertEqual(receive.receive_serial_packet(self.gateway, MagicMock(), [], history, MagicMock(),
                                                       grouping_window_ns=10, replay_count=MagicMock(value=1)), b'bad')
        self.assertEqual(list(history), [])

    @patch.object(receive, 'collect_serial_copies')
    def test_receive_skips_empty_duplicate_and_failed_late_groups(self, mock_collect: MagicMock) -> None:
        """Skip duplicate hints and late corrupt copies without moving the delivery anchor."""
        mock_collect.side_effect = [[], [serial_copy()], [serial_copy(b'bad', started=105)],
                                    [serial_copy(started=300, completed=310)]]
        previous = receive.SerialPacketDelivery(PACKET, 100, 200)
        history  = deque([previous], maxlen=2)
        delivery = receive.receive_serial_packet(self.gateway, MagicMock(), [], history, MagicMock(),
                                                 grouping_window_ns=10, replay_count=MagicMock(value=1))
        self.assertEqual(delivery, receive.SerialPacketDelivery(PACKET, 300, 310))
        self.assertEqual(list(history), [previous, delivery])

    @patch.object(receive, 'reconstruct_serial_packet')
    @patch.object(receive, 'collect_serial_copies')
    def test_receive_suppresses_duplicate_identity_after_reconstruction(self,
                                                                     mock_collect     : MagicMock,
                                                                     mock_reconstruct : MagicMock,
                                                                     ) -> None:
        """Detect a replay recovered from a damaged packet-number hint."""
        mock_collect.side_effect = [[serial_copy(b'broken')], [serial_copy(started=300)]]
        previous = receive.SerialPacketDelivery(PACKET, 100, 200)
        later    = receive.SerialPacketDelivery(PACKET, 300, 310)
        history  = deque([previous], maxlen=2)
        mock_reconstruct.side_effect = [receive.SerialPacketDelivery(PACKET, 105, 115), later]
        self.assertEqual(receive.receive_serial_packet(self.gateway, MagicMock(), [], history, MagicMock(),
                                                       grouping_window_ns=10, replay_count=MagicMock(value=1)), later)
        self.assertEqual(list(history), [previous, later])
