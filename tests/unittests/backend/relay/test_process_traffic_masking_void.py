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

import queue
import unittest

from unittest import mock

from src.backend.relay.process_traffic_masking_void import process_traffic_masking_void
from src.common.queues import RelayQueue
from src.common.types_custom import BoolUnitTesting


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestTrafficMaskingVoid(unittest.TestCase):
    """Test noise consumption and controlled process-loop exits."""

    def test_discards_every_queued_noise_datagram_then_stops(self) -> None:
        """Drain the entire traffic-masking queue without forwarding payloads."""
        queues = relay_queues()
        queues.from_cli_to_npv_datagram_messages.put(mock.sentinel.first)
        queues.from_cli_to_npv_datagram_messages.put(mock.sentinel.second)
        queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_traffic_masking_void.time.sleep') as sleep:
            process_traffic_masking_void(queues, BoolUnitTesting(True))

        self.assertTrue(queues.from_cli_to_npv_datagram_messages.empty())
        sleep.assert_not_called()

    def test_empty_queue_waits_for_unit_test_stop_signal(self) -> None:
        """Poll an empty input queue and return when the harness requests it."""
        queues = relay_queues()
        queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_traffic_masking_void.time.sleep') as sleep:
            process_traffic_masking_void(queues, BoolUnitTesting(True))

        sleep.assert_called_once_with(0.1)

    def test_interrupt_is_retried_and_production_mode_keeps_polling(self) -> None:
        """Ignore terminal interrupts and never honor test signals in production mode."""
        queues = relay_queues()
        queues.unit_test.put(BoolUnitTesting(True))
        with mock.patch('src.backend.relay.process_traffic_masking_void.time.sleep', side_effect=(KeyboardInterrupt, None)) as sleep:
            process_traffic_masking_void(queues, BoolUnitTesting(True))
        self.assertEqual(sleep.call_count, 2)

        queues = relay_queues()
        queues.from_cli_to_npv_datagram_messages.put(mock.sentinel.noise)
        queues.unit_test.put(BoolUnitTesting(True))
        with mock.patch('src.backend.relay.process_traffic_masking_void.time.sleep', side_effect=(None, RuntimeError('stop'))):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_traffic_masking_void(queues, BoolUnitTesting(False))
        self.assertTrue(queues.from_cli_to_npv_datagram_messages.empty())


if __name__ == '__main__':
    unittest.main()
