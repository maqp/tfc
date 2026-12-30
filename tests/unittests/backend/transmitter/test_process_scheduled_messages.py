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

from queue import Empty, Full
from unittest.mock import Mock, call, patch

from src.backend.transmitter.process_scheduled_messages import process_scheduled_messages


class TestProcessScheduledMessages(unittest.TestCase):
    """Test how the scheduler turns deadline updates into backend wakeups."""

    def setUp(self) -> None:
        """Set up queues whose reads and writes can be scripted without sleeping."""
        self.deadlines = Mock()
        self.wakeups   = Mock()

    def test_waits_for_a_deadline_and_honors_its_cancellation(self) -> None:
        """Use a bounded wait for distant deadlines and block when none exists."""
        self.deadlines.get.side_effect = [150, None, KeyboardInterrupt]

        with patch('src.backend.transmitter.process_scheduled_messages.time', return_value=100):
            with self.assertRaises(KeyboardInterrupt):
                process_scheduled_messages(self.deadlines, self.wakeups, None)

        self.assertEqual(self.deadlines.get.call_args_list, [call(timeout=None), call(timeout=1.0), call(timeout=None)])
        self.wakeups.put_nowait.assert_not_called()

    def test_waits_until_the_wall_clock_reaches_the_deadline(self) -> None:
        """Recheck the clock after a timeout and wake the backend only when due."""
        self.deadlines.get.side_effect = [Empty, Empty, None, KeyboardInterrupt]

        with patch('src.backend.transmitter.process_scheduled_messages.time',
                   side_effect=[99.5, 99.75, 100, 100]):
            with self.assertRaises(KeyboardInterrupt):
                process_scheduled_messages(self.deadlines, self.wakeups, 100)

        self.assertEqual(self.deadlines.get.call_args_list,
                         [call(timeout=0.5), call(timeout=0.0), call(timeout=1.0), call(timeout=None)])
        self.wakeups.put_nowait.assert_called_once_with(True)

    def test_retries_after_a_full_wakeup_queue_and_no_new_deadline(self) -> None:
        """Retry a due deadline if the wakeup was already pending and no update arrives."""
        self.deadlines.get.side_effect      = [Empty, Empty, Empty, None, KeyboardInterrupt]
        self.wakeups.put_nowait.side_effect = [Full, None]

        with patch('src.backend.transmitter.process_scheduled_messages.time', return_value=101):
            with self.assertRaises(KeyboardInterrupt):
                process_scheduled_messages(self.deadlines, self.wakeups, 100)

        expected_reads = [call(timeout=0.0), call(timeout=1.0),
                          call(timeout=0.0), call(timeout=1.0), call(timeout=None)]
        self.assertEqual(self.deadlines.get.call_args_list, expected_reads)
        self.assertEqual(self.wakeups.put_nowait.call_args_list, [call(True), call(True)])
