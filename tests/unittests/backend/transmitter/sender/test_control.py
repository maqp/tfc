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

from datetime import datetime
from queue import Queue
from typing import cast
from unittest.mock import patch

import src.backend.transmitter.sender.control as control_module

from src.backend.transmitter.sender.control import SenderControlBackend
from src.common.exceptions import SoftError
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingSignal
from src.common.queues import TxQueue
from src.common.statics import PayloadType
from src.common.types_custom import BoolTrafficMasking
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


class ControlBackend(SenderControlBackend):
    """Compose sender controls with real synchronous queues and window state."""

    def __init__(self, *, masking: bool = False) -> None:
        self.settings = Settings.__new__(Settings)
        self.settings.traffic_masking = BoolTrafficMasking(masking)
        with patch('src.common.queues.Queue', Queue):
            self.queues = TxQueue()
        window         = TxWindow(cast(ContactList, object()), cast(GroupList, object()))
        window.contact = create_contact()
        self.window    = window

        self._packet_tracking_history_cleared = False


def event(packet_id: int) -> PacketTrackingEvent:
    """Create a real tracking event with stable observable fields."""
    return PacketTrackingEvent(direction = PacketDirection.TX_TO_RELAY,
                               status    = PacketStatus.SENT,
                               timestamp = datetime(2026, 1, 1),
                               packet_id = packet_id)


class TestSenderControlBackend(unittest.TestCase):
    """Test cancellation, replay, tracking, and ordered history clearing."""

    def test_cancel_batch_validates_mode_hex_and_exact_length(self) -> None:
        """Reject cancellation tokens before touching traffic-masking queues."""
        backend = ControlBackend()
        self.assertEqual(backend.cancel_traffic_masked_batch('00' * 8, PayloadType.MESSAGE),
                         (False, 'Traffic masking is not enabled.'))

        backend.settings.traffic_masking = BoolTrafficMasking(True)
        for token in ('not-hex', '00' * 7, '00' * 9):
            with self.subTest(token=token):
                self.assertEqual(backend.cancel_traffic_masked_batch(token, PayloadType.FILE),
                                 (False, 'Invalid traffic-masking cancellation ID.'))

    def test_cancel_batch_delegates_valid_typed_request(self) -> None:
        """Decode the trusted GUI token and return the cancellation result unchanged."""
        backend = ControlBackend(masking=True)
        batch_id = b'BATCH123'
        with patch('src.backend.transmitter.sender.control.cancel_traffic_masking_batch',
                   return_value=(True, 'cancelled')) as cancel:
            result = backend.cancel_traffic_masked_batch(batch_id.hex(), PayloadType.MESSAGE)
        self.assertEqual(result, (True, 'cancelled'))
        cancel.assert_called_once_with(PayloadType.MESSAGE, backend.queues, batch_id)

    def test_batch_ack_drain_deduplicates_in_first_seen_order(self) -> None:
        """Return each acknowledged batch ID once while exhausting the queue."""
        backend = ControlBackend(masking=True)
        for batch_id in (b'AAAAAAAA', b'BBBBBBBB', b'AAAAAAAA'):
            backend.queues.tm_no_longer_cancelable.put(batch_id)
        self.assertEqual(backend.drain_traffic_masking_batch_acks(),
                         [b'AAAAAAAA'.hex(), b'BBBBBBBB'.hex()])
        self.assertEqual(backend.drain_traffic_masking_batch_acks(), [])

    def test_tracking_drain_clears_prior_rows_at_signal_and_ignores_unknown_items(self) -> None:
        """Keep only events after the most recent clear-history completion signal."""
        backend = ControlBackend()
        before, after = event(1), event(2)
        for item in (before, object(), PacketTrackingSignal.CLEAR_HISTORY, after):
            backend.queues.packet_tracking_events.put(cast(PacketTrackingEvent | PacketTrackingSignal, item))

        self.assertEqual(backend.drain_packet_tracking_events(), [after])
        self.assertTrue(backend.take_packet_tracking_history_cleared())
        self.assertFalse(backend.take_packet_tracking_history_cleared())

    def test_resend_rejects_masking_and_nonpositive_ids_then_queues_valid_id(self) -> None:
        """Allow only positive standard-mode packet identifiers."""
        masked = ControlBackend(masking=True)
        with self.assertRaises(SoftError):
            masked.resend_packet(1)

        backend = ControlBackend()
        for packet_id in (0, -1):
            with unittest.TestCase.subTest(self, packet_id=packet_id), self.assertRaisesRegex(ValueError, 'positive'):
                backend.resend_packet(packet_id)
        self.assertEqual(backend.resend_packet(7), 'Queued packet 7 for resend.')
        self.assertEqual(backend.queues.resend_packet_numbers.get_nowait(), [7])

    def test_history_clear_queues_receiver_then_relay_then_local_request(self) -> None:
        """Emit both protected remote clears before requesting local row removal."""
        backend = ControlBackend()
        stale = event(1)
        backend.queues.packet_tracking_events.put(stale)

        backend.clear_packet_histories()

        self.assertFalse(backend._packet_tracking_history_cleared)  # noqa: SLF001
        self.assertFalse(backend.queues.command_packet.empty())
        self.assertFalse(backend.queues.relay_packet.empty())
        self.assertTrue(backend.queues.packet_tracking_history_clear_requests.get_nowait())
        queued_events = backend.drain_packet_tracking_events()
        self.assertNotIn(stale, queued_events)
        self.assertEqual(len(queued_events), 2)

    def test_resend_range_rejects_masking_and_invalid_bounds_without_output(self) -> None:
        """Reject reversed, nonpositive, and overflowing ranges before queueing."""
        masked = ControlBackend(masking=True)
        with self.assertRaises(SoftError):
            masked.resend_packet_range(1, 2)
        self.assertTrue(masked.queues.resend_packet_numbers.empty())

        backend = ControlBackend()
        for lowest, highest in ((0, 1), (-1, 1), (2, 1), (1, 2 ** 64)):
            with self.subTest(lowest=lowest, highest=highest):
                with self.assertRaisesRegex(ValueError, 'positive packet numbers.*lowest number first'):
                    backend.resend_packet_range(lowest, highest)
                self.assertTrue(backend.queues.resend_packet_numbers.empty())

    def test_resend_range_queues_compact_inclusive_bounds(self) -> None:
        """Keep single-packet and maximum-size valid requests compact across IPC."""
        backend = ControlBackend()
        for lowest, highest in ((1, 1), (3, 7), (1, 2 ** 64 - 1)):
            with self.subTest(lowest=lowest, highest=highest):
                self.assertEqual(backend.resend_packet_range(lowest, highest),
                                 f'Queued packets {lowest}\u2013{highest} for resend.')
                queued = backend.queues.resend_packet_numbers.get_nowait()
                self.assertIsInstance(queued, range)
                self.assertEqual(queued, range(lowest, highest + 1))
                self.assertEqual(queued[0], lowest)
                self.assertEqual(queued[-1], highest)
                self.assertTrue(backend.queues.resend_packet_numbers.empty())

    def test_history_clear_is_forbidden_during_masking_without_output(self) -> None:
        """Reject clear-history traffic before queueing either destination command."""
        backend = ControlBackend(masking=True)
        with self.assertRaises(SoftError):
            backend.clear_packet_histories()
        self.assertTrue(backend.queues.tm_command_packet.empty())
        self.assertTrue(backend.queues.relay_packet.empty())

    def test_transfer_cancel_returns_soft_error_message_and_fallback(self) -> None:
        """Convert cancellation outcomes into display strings for both payload types."""
        backend = ControlBackend()
        cases   = (('cancel_file',    backend.cancel_file_transfer,    'file result',    'No files to cancel.'),
                   ('cancel_message', backend.cancel_message_transfer, 'message result', 'No messages to cancel.'))
        for target, method, message, fallback in cases:
            with unittest.TestCase.subTest(self, target=target):
                with patch.object(control_module, target, side_effect=SoftError(message)):
                    self.assertEqual(method(), message)
                with patch.object(control_module, target, return_value=None):
                    self.assertEqual(method(), fallback)


if __name__ == '__main__':
    unittest.main()
