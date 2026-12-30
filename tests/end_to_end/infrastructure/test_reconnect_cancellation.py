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

import time
import unittest

from pathlib import Path
from unittest.mock import Mock, call, patch

from PySide6.QtGui import QGuiApplication
from PySide6.QtTest import QTest

from src.common.statics import PublicKeyEncoding
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney
from tests.end_to_end.common.network_reconnect import (
    PEER_RETRY_DELAYS,
    PEER_SETTLE_SECONDS,
    ReconnectSchedule,
    TOR_RETRY_DELAYS,
    TOR_SETTLE_SECONDS,
)
from tests.end_to_end.common.statics import User


class TestReconnectCancellation(unittest.TestCase):
    """Disarm retry schedules permanently after a verified connection."""

    def test_stop_reconnect_attempts_and_timeouts_after_successful_connection(self) -> None:
        """Cancel Tor and contact retries and deadlines even if later status changes."""
        for label, delays, settle in (('Tor', TOR_RETRY_DELAYS, TOR_SETTLE_SECONDS),
                                      ('Peer', PEER_RETRY_DELAYS, PEER_SETTLE_SECONDS)):
            with self.subTest(connection=label):
                schedule = ReconnectSchedule(delays, settle, label)
                self.assertIsNone(schedule.check(0))
                self.assertEqual(schedule.check(180), 1)
                self.assertIsNone(schedule.check(181, connected=True))
                self.assertIsNone(schedule.check(10_000))

    def test_receiving_the_peer_key_stops_reconnects_without_a_receiver_status_event(self) -> None:
        """Use Relay key delivery to finish the initial peer connection check."""
        journey = HybridJourney(User.Alice, Path('.'), 10_000, manual_feedback=True)
        journey.peer_address = 'bob-test-account'
        journey.window = Mock()
        relay = journey.window.relay
        relay._public_key_tab_index.return_value = 0
        relay._partial_public_key_encoding_by_address = {}
        copy_button = Mock()
        copy_button.text.return_value = 'Copy'
        relay._public_key_tabs.widget.return_value.findChildren.return_value = [copy_button]
        dialog = journey.window.transmitter._conversation_page.active_key_exchange_dialog
        dialog._contact_public_key.encoding = PublicKeyEncoding.BASE58.value

        with patch.object(journey, 'peer_online', return_value=False), \
             patch.object(journey, 'press_reconnect') as reconnect, \
             patch.object(journey, 'type_public_key_with_typo') as enter_key, \
             patch.object(QGuiApplication, 'clipboard') as clipboard, \
             patch.object(QTest, 'mouseClick'), \
             patch.object(time, 'monotonic') as clock:
            clipboard.return_value.text.return_value = 'received-key'
            for second in (0, 180, 480):
                clock.return_value = second
                journey.monitor_peer_connections()
            clock.return_value = 481
            journey.input_relay_key()
            clock.return_value = 780
            journey.monitor_peer_connections()

        self.assertEqual(reconnect.call_args_list, [call('peer URL token bob-t', 1), call('peer URL token bob-t', 2)])
        enter_key.assert_called_once()


if __name__ == '__main__':
    unittest.main()
