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

from src.backend.receiver.commands.security.exit_wipe import exit_tfc, wipe_system
from src.common.queues import RxQueue
from src.common.statics import MonitorQueueSignal


def receiver_queues() -> RxQueue:
    """Create Receiver queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RxQueue()


class TestExitAndWipe(unittest.TestCase):
    """Test exact monitor signals and destructive-action ordering."""

    def test_exit_publishes_one_monitor_signal(self) -> None:
        """Request a normal Receiver shutdown without unrelated effects."""
        queues = receiver_queues()

        exit_tfc(queues)

        self.assertIs(queues.to_process_monitor.get_nowait(), MonitorQueueSignal.EXIT)
        self.assertTrue(queues.to_process_monitor.empty())

    def test_wipe_publishes_one_monitor_signal(self) -> None:
        """Request destructive system teardown with the exact monitor signal."""
        queues       = receiver_queues()
        effects      = []  # type: list[str]
        original_put = queues.to_process_monitor.put

        def record_signal(signal: MonitorQueueSignal) -> None:
            """Record and enqueue the monitor signal."""
            effects.append('signal')
            original_put(signal)

        with mock.patch.object(queues.to_process_monitor, 'put', side_effect=record_signal):
            wipe_system(queues)

        self.assertEqual(effects, ['signal'])
        self.assertIs(queues.to_process_monitor.get_nowait(), MonitorQueueSignal.WIPE)
        self.assertTrue(queues.to_process_monitor.empty())


if __name__ == '__main__':
    unittest.main()
