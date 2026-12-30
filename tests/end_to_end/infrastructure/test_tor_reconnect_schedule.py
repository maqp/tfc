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

from tests.end_to_end.common.network_reconnect import ReconnectSchedule, TOR_RETRY_DELAYS, TOR_SETTLE_SECONDS


class TestTorReconnectSchedule(unittest.TestCase):
    """Keep the configured Tor retries and final connection grace period exact."""

    def test_retry_tor_connection_on_schedule_and_fail_after_last_attempt(self) -> None:
        """Press at 3:00 through 14:30, then fail at 16:30."""
        schedule = ReconnectSchedule(TOR_RETRY_DELAYS, TOR_SETTLE_SECONDS, 'Tor')
        self.assertIsNone(schedule.check(0))
        for attempt, second in enumerate((180, 210, 240, 270, 390, 510, 630, 750, 870), 1):
            self.assertIsNone(schedule.check(second - 1))
            self.assertEqual(schedule.check(second), attempt)
        self.assertIsNone(schedule.check(989))
        with self.assertRaisesRegex(TimeoutError, 'Tor did not connect after 9 reconnects'):
            schedule.check(990)


if __name__ == '__main__':
    unittest.main()
