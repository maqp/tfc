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

from unittest import mock
from unittest.mock import MagicMock

import requests

from src.backend.relay.client.send_contact_request import send_contact_request
from src.common.statics import Delay
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestSendContactRequest(unittest.TestCase):
    """Test contact-request retries and HTTP response cleanup."""

    def setUp(self) -> None:
        """Create deterministic local and remote Onion identities."""
        self.profile = nick_to_profile_pub_key('Work')
        self.contact = nick_to_contact_pub_key('Alice')
        self.session = MagicMock()
        self.queues = MagicMock()

    def test_successful_request_returns_immediately_and_closes_response(self) -> None:
        """Stop after the first accepted request without an unnecessary delay."""
        response = MagicMock(status_code=200, text='OK')
        response.iter_content.return_value = [b'OK']
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.send_contact_request.time.sleep') as sleep, \
             mock.patch('src.backend.relay.client.send_contact_request.queue_relay_gui_log') as log:
            send_contact_request(self.session, self.profile, self.contact, self.queues)

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(
            f'http://{self.contact.onion_address}.onion/contact_request/{self.profile.onion_address}',
            stream=True, timeout=(Delay.RELAY_CLIENT_CONNECT_TIMEOUT.value, 5), allow_redirects=False)
        response.close.assert_called_once_with()
        sleep.assert_not_called()
        log.assert_called_once_with(
            self.queues, f'Contact request to {self.contact.short_address} accepted by server')

    def test_retries_failures_missing_responses_and_rejections(self) -> None:
        """Retry transient failures while closing every response that was obtained."""
        rejected = MagicMock(status_code=400, text='Rejected')
        misleading = MagicMock(status_code=400, text='OK')
        accepted = MagicMock(status_code=200, text='OK')

        rejected.iter_content.return_value   = [b'Rejected']
        misleading.iter_content.return_value = [b'OK']
        accepted.iter_content.return_value   = [b'OK']

        self.session.get.side_effect = [requests.exceptions.ConnectionError, None, rejected, misleading, accepted]

        with mock.patch('src.backend.relay.client.send_contact_request.time.sleep') as sleep, \
             mock.patch('src.backend.relay.client.send_contact_request.queue_relay_gui_log') as log:
            send_contact_request(self.session, self.profile, self.contact, self.queues)

        self.assertEqual(self.session.get.call_count, 5)
        self.assertEqual(sleep.call_args_list,
                         [mock.call(Delay.RELAY_CLIENT_MIN_DELAY),
                          mock.call(Delay.RELAY_CLIENT_MIN_DELAY),
                          mock.call(Delay.RELAY_CLIENT_MIN_DELAY),
                          mock.call(Delay.RELAY_CLIENT_MIN_DELAY)])

        rejected.close.assert_called_once_with()
        misleading.close.assert_called_once_with()
        accepted.close.assert_called_once_with()
        log.assert_called_once_with(
            self.queues, f'Contact request to {self.contact.short_address} accepted by server')

    def test_response_is_closed_when_reading_reply_fails(self) -> None:
        """Close a received response even when its body raises a request error."""
        failed   = MagicMock()
        accepted = MagicMock(status_code=200, text='OK')

        failed.iter_content.side_effect    = requests.exceptions.ChunkedEncodingError
        accepted.iter_content.return_value = [b'OK']
        self.session.get.side_effect = [failed, accepted]

        with mock.patch('src.backend.relay.client.send_contact_request.time.sleep') as sleep:
            send_contact_request(self.session, self.profile, self.contact, self.queues)

        failed.close.assert_called_once_with()
        accepted.close.assert_called_once_with()
        sleep.assert_called_once_with(Delay.RELAY_CLIENT_MIN_DELAY)
