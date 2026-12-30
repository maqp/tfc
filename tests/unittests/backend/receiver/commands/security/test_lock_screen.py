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

from datetime import datetime, timezone
from unittest import mock

from src.backend.receiver.commands.security.lock_screen import lock_screen
from src.common.queues import RxQueue


def receiver_queues() -> RxQueue:
    """Create Receiver queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RxQueue()


class TestLockScreen(unittest.TestCase):
    """Test timestamp-preserving GUI lock notification."""

    def test_publishes_exact_command_timestamp_once(self) -> None:
        """Bind the GUI lock request to the authenticated command timestamp."""
        queues    = receiver_queues()
        timestamp = datetime(2026, 9, 20, 12, 30, tzinfo=timezone.utc)

        lock_screen(timestamp, queues)

        self.assertIs(queues.receiver_lock_screen.get_nowait(), timestamp)
        self.assertTrue(queues.receiver_lock_screen.empty())


if __name__ == '__main__':
    unittest.main()
