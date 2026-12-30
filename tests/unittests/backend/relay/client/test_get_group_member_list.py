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

from collections.abc import Iterator
from datetime import datetime
from typing import Optional as O
from unittest import mock
from unittest.mock import MagicMock

import requests

from requests.models import Response

from src.backend.relay.client.get_group_member_list import (
    fetch_group_member_list,
    load_bounded_group_member_list_response,
    MAX_GROUP_MEMBER_LIST_BYTES,
    parse_group_member_list,
)
from src.backend.relay.delivery_receipt import DELIVERY_TIMEOUT
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader
from src.common.types_custom import StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key
from tests.utils import group_name_to_group_id, nick_to_onion_address


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW       = datetime(2026, 1, 2, 3, 4, 5)
URL_TOKEN = StrURLToken('url-token')
GROUP_ID  = GroupID(group_name_to_group_id('Cypherpunks')).hr_value


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class StreamingResponse(Response):
    """Provide the requests response surface used by group-list retrieval."""

    def __init__(self,
                 chunks      : list[bytes],
                 status_code : int = 200,
                 ) -> None:
        """Configure streamed member-list bytes and the HTTP status."""
        super().__init__()
        self.chunks      = chunks
        self.status_code = status_code

        self.close      : MagicMock = MagicMock()
        self.chunk_size : O[int]    = None

    def iter_content(self,
                     chunk_size     : O[int] = 1,
                     decode_unicode : bool   = False,
                     ) -> Iterator[bytes]:
        """Return configured chunks while recording the requested bound."""
        self.chunk_size = chunk_size
        return iter(self.chunks)


class TestGroupMemberListParsing(unittest.TestCase):
    """Test bounded loading and account validation."""

    def test_loader_joins_chunks_skips_empty_chunks_and_accepts_exact_limit(self) -> None:
        """Read through the limit while ignoring streaming keep-alives."""
        response = StreamingResponse([b'a' * 100, b'', b'b' * (MAX_GROUP_MEMBER_LIST_BYTES - 100)])
        result   = load_bounded_group_member_list_response(response)

        self.assertEqual(result, b'a' * 100 + b'b' * (MAX_GROUP_MEMBER_LIST_BYTES - 100))
        self.assertEqual(response.chunk_size, 1024)

    def test_loader_rejects_data_over_the_limit(self) -> None:
        """Stop retaining a group list as soon as its strict cap is crossed."""
        response = StreamingResponse([b'a' * MAX_GROUP_MEMBER_LIST_BYTES, b'b'])

        with self.assertRaisesRegex(ValueError, 'Group member list response was too large'):
            load_bounded_group_member_list_response(response)

    def test_parser_trims_address_lines_and_skips_blank_lines(self) -> None:
        """Return full account addresses in received order, including duplicates."""
        alice = nick_to_onion_address('Alice')
        bob   = nick_to_onion_address('Bob')
        data  = f'  {alice}  \n\n{bob}\n{alice}\n'.encode()

        self.assertEqual(parse_group_member_list(data), (alice, bob, alice))

    def test_parser_rejects_invalid_unicode_and_addresses(self) -> None:
        """Reject malformed text and invalid Onion Addresses at the ingress boundary."""
        cases = [(b'\xff', UnicodeDecodeError),
                 (b'not-an-onion-address\n', ValidationError)]
        for malformed, error_type in cases:
            with self.subTest(malformed=malformed):
                with self.assertRaises(error_type):
                    parse_group_member_list(malformed)


class TestFetchGroupMemberList(unittest.TestCase):
    """Test group refresh attribution, reporting, and cleanup."""

    def setUp(self) -> None:
        """Create profile-scoped contact and synchronous Relay queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')
        self.session = MagicMock()

    def test_success_queues_exact_group_structure_log_and_completion(self) -> None:
        """Attribute a validated member list to the source contact and local profile."""
        alice    = nick_to_onion_address('Alice')
        bob      = nick_to_onion_address('Bob')
        response = StreamingResponse([f'{alice}\n{bob}\n'.encode()])
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_group_member_list.datetime') as dt:
            dt.now.return_value = NOW
            fetch_group_member_list(self.queues, self.session, self.contact, URL_TOKEN, GROUP_ID, self.profile)

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(
            f'http://{self.contact.onion_address}.onion/{URL_TOKEN}/group_member_list/{GROUP_ID}',
            stream=True, timeout=DELIVERY_TIMEOUT, allow_redirects=False)

        self.assertEqual(self.queues.from_any_to_gmm_group_structures.get_nowait(),
                         (NOW, self.profile, GROUP_ID, self.contact.onion_address, (alice, bob), DatagramHeader.GROUP_STRUCTURE))

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Refreshed members for group {GROUP_ID} from {self.contact.short_address}')

        completion = self.queues.relay_gui_group_refresh_events.get_nowait()
        self.assertEqual(completion[1:], (GROUP_ID, self.contact.onion_address, self.profile.onion_address))
        response.close.assert_called_once_with()

    def test_non_success_response_only_queues_completion_and_closes(self) -> None:
        """Complete a failed refresh without parsing or promoting remote state."""
        response = StreamingResponse([b'ignored'], status_code=404)
        self.session.get.return_value = response

        fetch_group_member_list(self.queues, self.session, self.contact, URL_TOKEN, GROUP_ID, self.profile)

        self.assertTrue(self.queues.from_any_to_gmm_group_structures.empty())
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        completion = self.queues.relay_gui_group_refresh_events.get_nowait()
        self.assertEqual(completion[1:], (GROUP_ID, self.contact.onion_address, self.profile.onion_address))
        response.close.assert_called_once_with()

    def test_invalid_group_id_reports_completion_under_the_requested_value(self) -> None:
        """Avoid a network request and preserve the caller's ID in failure feedback."""
        fetch_group_member_list(self.queues, self.session, self.contact, URL_TOKEN, 'invalid', self.profile)

        self.session.get.assert_not_called()
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Received invalid group member list from {self.contact.short_address}')
        completion = self.queues.relay_gui_group_refresh_events.get_nowait()
        self.assertEqual(completion[1:], ('invalid', self.contact.onion_address, self.profile.onion_address))

    def test_invalid_response_is_logged_without_group_state_update(self) -> None:
        """Reject oversized and malformed group lists before the manager sees them."""
        responses = [StreamingResponse([b'a' * (MAX_GROUP_MEMBER_LIST_BYTES + 1)]),
                     StreamingResponse([b'not-an-onion-address'])]

        for response in responses:
            with self.subTest(response=response):
                queues = relay_queues()
                self.session.get.return_value = response
                fetch_group_member_list(queues, self.session, self.contact, URL_TOKEN, GROUP_ID, self.profile)

                self.assertTrue(queues.from_any_to_gmm_group_structures.empty())
                self.assertEqual(queues.relay_gui_log_messages.get_nowait()[1],
                                 f'Received invalid group member list from {self.contact.short_address}')
                self.assertEqual(queues.relay_gui_group_refresh_events.get_nowait()[1:],
                                 (GROUP_ID, self.contact.onion_address, self.profile.onion_address))
                response.close.assert_called_once_with()

    def test_request_failure_is_silent_but_completes_refresh(self) -> None:
        """Let the GUI stop waiting when the contact is unavailable."""
        self.session.get.side_effect = requests.exceptions.ConnectionError

        fetch_group_member_list(self.queues, self.session, self.contact, URL_TOKEN, GROUP_ID, self.profile)

        self.assertTrue(self.queues.from_any_to_gmm_group_structures.empty())
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        self.assertEqual(self.queues.relay_gui_group_refresh_events.get_nowait()[1:],
                         (GROUP_ID, self.contact.onion_address, self.profile.onion_address))
