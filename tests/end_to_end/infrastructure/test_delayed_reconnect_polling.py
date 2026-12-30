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


class TestDelayedReconnectPolling(unittest.TestCase):
    """Space retries from actual attempt times when the harness polls late."""

    def test_space_retries_from_last_attempt_when_polling_is_delayed(self) -> None:
        """Space later presses from the actual preceding press time."""
        schedule = ReconnectSchedule(TOR_RETRY_DELAYS, TOR_SETTLE_SECONDS, 'Tor')
        schedule.check(0)
        self.assertEqual(schedule.check(240), 1)
        self.assertIsNone(schedule.check(241))
        self.assertEqual(schedule.check(270), 2)


if __name__ == '__main__':
    unittest.main()
