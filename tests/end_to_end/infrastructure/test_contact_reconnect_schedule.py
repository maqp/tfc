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

from tests.end_to_end.common.network_reconnect import PEER_RETRY_DELAYS, PEER_SETTLE_SECONDS, ReconnectSchedule


class TestContactReconnectSchedule(unittest.TestCase):
    """Keep contact reconnect timing and the final connection grace period exact."""

    def test_retry_contact_connection_on_schedule_and_fail_after_last_attempt(self) -> None:
        """Allow five more minutes after the second peer reconnect."""
        schedule = ReconnectSchedule(PEER_RETRY_DELAYS, PEER_SETTLE_SECONDS, 'Peer')
        self.assertIsNone(schedule.check(0))
        self.assertEqual(schedule.check(180), 1)
        self.assertIsNone(schedule.check(479))
        self.assertEqual(schedule.check(480), 2)
        self.assertIsNone(schedule.check(779))
        with self.assertRaisesRegex(TimeoutError, 'Peer did not connect after 2 reconnects'):
            schedule.check(780)


if __name__ == '__main__':
    unittest.main()
