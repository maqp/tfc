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

from datetime import datetime
from unittest import mock

from src.backend.relay.client.show_contact_status import queue_contact_online_status, show_contact_status
from src.common.queues import RelayQueue
from src.common.statics import Delay
from src.common.types_custom import BoolIsOnline, FloatCheckDelay
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW = datetime(2026, 1, 2, 3, 4, 5)


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestShowContactStatus(unittest.TestCase):
    """Test authenticated online transitions and offline backoff."""

    def setUp(self) -> None:
        """Create profile-scoped contact and synchronous Relay queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')

    def test_unauthenticated_response_doubles_delay_without_early_transition(self) -> None:
        """Back off below the offline threshold without changing visible state."""
        result = show_contact_status(self.contact,
                                     False,
                                     FloatCheckDelay(1.0),
                                     BoolIsOnline(True),
                                     self.queues,
                                     self.profile)

        self.assertEqual(result, (BoolIsOnline(True), FloatCheckDelay(2.0)))
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        self.assertTrue(self.queues.from_cli_to_rxp_contact_online_statuses.empty())

    def test_unauthenticated_response_marks_online_contact_offline_after_threshold(self) -> None:
        """Emit one profile-attributed offline transition after sustained failure."""
        with mock.patch('src.backend.relay.client.show_contact_status.datetime') as dt:
            dt.now.return_value = NOW

            result = show_contact_status(self.contact,
                                         False,
                                         FloatCheckDelay(4.0),
                                         BoolIsOnline(True),
                                         self.queues,
                                         self.profile)

        self.assertEqual(result, (BoolIsOnline(False), FloatCheckDelay(8.0)))

        timestamp, message = self.queues.relay_gui_log_messages.get_nowait()
        self.assertEqual(message, f'{self.contact.short_address} is now offline')
        self.assertIsInstance(timestamp, datetime)

        datagram = self.queues.from_cli_to_rxp_contact_online_statuses.get_nowait()
        self.assertIs(datagram.pub_key_contact, self.contact)
        self.assertIs(datagram.profile_pub_key, self.profile)
        self.assertFalse(datagram.is_online)
        self.assertEqual(datagram.ts, NOW)

    def test_offline_contact_at_maximum_delay_has_no_duplicate_transition(self) -> None:
        """Keep the capped delay and avoid duplicate offline events."""
        result = show_contact_status(self.contact,
                                     False,
                                     FloatCheckDelay(Delay.RELAY_CLIENT_MAX_DELAY),
                                     BoolIsOnline(False),
                                     self.queues,
                                     self.profile)

        self.assertEqual(result, (BoolIsOnline(False), FloatCheckDelay(Delay.RELAY_CLIENT_MAX_DELAY)))
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        self.assertTrue(self.queues.from_cli_to_rxp_contact_online_statuses.empty())

    def test_authenticated_response_marks_offline_contact_online_and_resets_delay(self) -> None:
        """Publish an online transition only after authenticated URL-token use."""
        with mock.patch('src.backend.relay.client.show_contact_status.datetime') as dt:
            dt.now.return_value = NOW
            result = show_contact_status(self.contact,
                                         True,
                                         FloatCheckDelay(Delay.RELAY_CLIENT_MAX_DELAY),
                                         BoolIsOnline(False),
                                         self.queues,
                                         self.profile)

        self.assertEqual(result, (BoolIsOnline(True), FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY)))
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'{self.contact.short_address} is now online')

        datagram = self.queues.from_cli_to_rxp_contact_online_statuses.get_nowait()
        self.assertTrue(datagram.is_online)
        self.assertIs(datagram.profile_pub_key, self.profile)
        self.assertEqual(datagram.ts, NOW)

    def test_authenticated_online_contact_only_resets_delay(self) -> None:
        """Avoid duplicate events while restoring the minimum polling delay."""
        result = show_contact_status(self.contact,
                                     True,
                                     FloatCheckDelay(4.0),
                                     BoolIsOnline(True),
                                     self.queues,
                                     self.profile)

        self.assertEqual(result, (BoolIsOnline(True), FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY)))
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        self.assertTrue(self.queues.from_cli_to_rxp_contact_online_statuses.empty())

class TestQueueContactOnlineStatus(unittest.TestCase):
    """Test construction of Receiver-facing contact-status datagrams."""

    def test_queues_exact_profile_scoped_datagram(self) -> None:
        """Preserve profile ownership on the queued status datagram."""
        queues  = relay_queues()
        contact = nick_to_contact_pub_key('Alice')
        profile = nick_to_profile_pub_key('Work')

        with mock.patch('src.backend.relay.client.show_contact_status.datetime') as dt:
            dt.now.return_value = NOW
            queue_contact_online_status(queues, contact, BoolIsOnline(True), profile)

        datagram = queues.from_cli_to_rxp_contact_online_statuses.get_nowait()
        self.assertIs(datagram.pub_key_contact, contact)
        self.assertIs(datagram.profile_pub_key, profile)
        self.assertTrue(datagram.is_online)
        self.assertEqual(datagram.ts, NOW)
