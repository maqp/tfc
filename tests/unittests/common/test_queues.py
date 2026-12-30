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

from multiprocessing import sharedctypes
from multiprocessing.queues import Queue

from src.common.queues import RelayQueue, RxQueue, TxQueue
from src.common.statics import MonitorQueueSignal, RelayLimits


def close_queues(queues: object) -> None:
    """Release queue pipes created by a wrapper after each test."""
    for queue in vars(queues).values():
        if isinstance(queue, Queue):
            queue.close()
            queue.cancel_join_thread()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Queue Wrappers                                │
# └───────────────────────────────────────────────────────────────────────────┘

class TestQueueWrappers(unittest.TestCase):
    """Test the queues exposed to each program domain."""

    def test_transmitter_queues_are_distinct_multiprocessing_queues(self) -> None:
        """Create every Transmitter channel and deliver representative data."""
        queues = TxQueue()
        self.addCleanup(close_queues, queues)

        self.assertEqual(len(vars(queues)), 29)
        self.assertEqual(len({id(queue) for queue in vars(queues).values()}), 29)
        self.assertTrue(all(isinstance(queue, Queue) for queue in vars(queues).values()))

        self.assertIsInstance(queues.message_packet, Queue)
        queues.to_process_monitor.put(MonitorQueueSignal.EXIT)
        self.assertIs(queues.to_process_monitor.get(timeout=1), MonitorQueueSignal.EXIT)

        queues.resend_packet_numbers.put([1, 2])
        self.assertEqual(queues.resend_packet_numbers.get(timeout=1), [1, 2])

    def test_receiver_queues_are_distinct_multiprocessing_queues(self) -> None:
        """Create every Receiver channel and preserve datagram and UI data."""
        queues = RxQueue()
        self.addCleanup(close_queues, queues)

        self.assertEqual(len(vars(queues)), 51)
        self.assertEqual(len({id(queue) for queue in vars(queues).values()}), 51)
        self.assertTrue(all(isinstance(queue, Queue) for name, queue in vars(queues).items()
                            if name != 'serial_replay_count'))
        self.assertIsInstance(queues.serial_replay_count, sharedctypes.Synchronized)
        self.assertEqual(queues.serial_replay_count.value, 1)

        for channel in (queues.datagram_local_keys, queues.datagram_messages, queues.datagram_commands):
            with self.subTest(channel=channel):
                self.assertIsInstance(channel, Queue)

        queues.receiver_auto_lock_reset.put(True)
        self.assertIs(queues.receiver_auto_lock_reset.get(timeout=1), True)

        queues.receiver_gui_accent_colors.put('#ffffff')
        self.assertEqual(queues.receiver_gui_accent_colors.get(timeout=1), '#ffffff')

        move = (b'old-window', b'new-window')
        queues.receiver_conversation_moves.put(move)
        self.assertEqual(queues.receiver_conversation_moves.get(timeout=1), move)

    def test_relay_queues_are_distinct_and_contact_requests_are_bounded(self) -> None:
        """Create Relay channels and retain the explicit request queue capacity."""
        queues = RelayQueue()
        self.addCleanup(close_queues, queues)

        self.assertEqual(len(vars(queues)), 103)
        self.assertEqual(len({id(queue) for queue in vars(queues).values()}), 103)
        self.assertTrue(all(isinstance(queue, Queue) for name, queue in vars(queues).items()
                            if name not in ('server_buffer_lock', 'serial_replay_count')))
        self.assertIsInstance(queues.serial_replay_count, sharedctypes.Synchronized)
        self.assertEqual(queues.serial_replay_count.value, 1)
        self.assertTrue(queues.server_buffer_lock.acquire(block=False))
        queues.server_buffer_lock.release()
        self.assertIsInstance(queues.from_sxy_to_rxp_datagram_messages, Queue)
        self.assertIsInstance(queues.relay_gui_hide_migration_ccodes, Queue)
        self.assertEqual(vars(queues.from_srv_to_crm_contact_request_addresses)['_maxsize'],
                         RelayLimits.CONTACT_REQUEST_QUEUE_SIZE)

        queues.relay_status_messages.put('online')
        self.assertEqual(queues.relay_status_messages.get(timeout=1), 'online')
