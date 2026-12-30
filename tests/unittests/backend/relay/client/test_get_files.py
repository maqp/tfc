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

from base64 import b85encode
from collections.abc import Iterator
from datetime import datetime
from typing import cast, Optional as O
from unittest import mock
from unittest.mock import MagicMock

import requests

from requests.models import Response

from src.backend.relay.client.get_files import check_for_files, load_bounded_response_bytes
from src.backend.relay.delivery_receipt import DELIVERY_OVERHEAD, DELIVERY_TIMEOUT, FIRST_DELETE_TOKEN, verify_delivery_response
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, DomainSeparator, RelayLimits
from src.common.types_custom import StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW       = datetime(2026, 1, 2, 3, 4, 5)
URL_TOKEN = StrURLToken('url-token')


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class StreamingResponse(Response):
    """Provide the small requests response surface used by bounded readers."""

    def __init__(self,
                 chunks         : list[bytes],
                 content_length : object = None,
                 ) -> None:
        """Configure streamed bytes and preserve malformed length-header inputs."""
        super().__init__()
        self.chunks = chunks
        if content_length is not None:
            # Retain malformed header values for the bounded reader.
            self.headers['Content-Length'] = cast(str, content_length)

        self.close      : MagicMock = MagicMock()
        self.chunk_size : O[int]    = None

    def iter_content(self,
                     chunk_size     : O[int] = 1,
                     decode_unicode : bool   = False,
                     ) -> Iterator[bytes]:
        """Return configured chunks while recording the requested bound."""
        self.chunk_size = chunk_size
        return iter(self.chunks)


def delivery_response(packet: bytes) -> StreamingResponse:
    """Frame a complete delivery with a nonce and independently computed checksum."""
    nonce    = b'N' * 32
    checksum = blake2b(packet + nonce, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM, digest_size=32)
    return StreamingResponse([packet + b85encode(nonce + checksum)])


class TestLoadBoundedResponseBytes(unittest.TestCase):
    """Test strict streaming bounds for contact-supplied files."""

    def test_reads_nonempty_chunks_through_the_configured_boundary(self) -> None:
        """Combine streamed chunks and ignore keep-alive chunks."""
        response = StreamingResponse([b'first', b'', b'second'], content_length='11')

        self.assertEqual(load_bounded_response_bytes(response), b'firstsecond')
        self.assertEqual(response.chunk_size, RelayLimits.FILE_FETCH_CHUNK_SIZE)

    def test_accepts_exact_limit_with_absent_or_malformed_length(self) -> None:
        """Accept exact-limit data without trusting an unusable length header."""
        for content_length in (None, 'not-a-number', RelayLimits.MAX_FILE_SIZE):
            with self.subTest(content_length=content_length):
                response = StreamingResponse([b'a' * RelayLimits.MAX_FILE_SIZE], content_length)
                self.assertEqual(len(load_bounded_response_bytes(response)), RelayLimits.MAX_FILE_SIZE)

    def test_rejects_declared_and_streamed_oversize_data(self) -> None:
        """Reject both an oversized claim and a lying length header."""
        declared = StreamingResponse([], str(RelayLimits.MAX_FILE_SIZE + 1))
        streamed = StreamingResponse([b'a' * RelayLimits.MAX_FILE_SIZE, b'b'], '1')

        for response in (declared, streamed):
            with self.subTest(response=response):
                with self.assertRaisesRegex(SoftError, 'Discarded oversized file'):
                    load_bounded_response_bytes(response)


class TestCheckForFiles(unittest.TestCase):
    """Test file retrieval, validation, delivery, and response cleanup."""

    def setUp(self) -> None:
        """Create profile-scoped contact and synchronous Relay queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')
        self.session = MagicMock()

    def test_valid_file_is_queued_logged_and_response_is_closed(self) -> None:
        """Attribute a valid file to its contact and local profile before queueing it."""
        response = delivery_response(DatagramHeader.FILE + b'payload')
        parsed   = MagicMock(file_ct=b'ciphertext')
        datagram = MagicMock()

        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_files.datetime') as dt, \
             mock.patch('src.backend.relay.client.get_files.DatagramFileMulticast') as file_datagram:
            dt.now.return_value                        = NOW
            file_datagram.from_server_b85.return_value = parsed
            file_datagram.return_value                 = datagram
            check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile)

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(
            f'http://{self.contact.onion_address}.onion/{URL_TOKEN}/files/{FIRST_DELETE_TOKEN.hex()}',
            stream=True, timeout=DELIVERY_TIMEOUT, allow_redirects=False)
        file_datagram.from_server_b85.assert_called_once_with(NOW, b'payload')
        file_datagram.assert_called_once_with(parsed.file_ct,
                                              pub_key_contact = self.contact,
                                              timestamp       = NOW,
                                              profile_pub_key = self.profile)
        self.assertIs(self.queues.from_cli_to_rxp_datagram_file_mcast.get_nowait(), datagram)
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'File           from contact {self.contact.short_address}'))
        response.close.assert_called_once_with()

    def test_file_trace_logs_receiver_queue_handoff(self) -> None:
        """Record the Receiver queue handoff before the ordinary Relay file log entry."""
        response = delivery_response(DatagramHeader.FILE + b'payload')
        self.session.get.return_value = response
        datagram = MagicMock()

        with (mock.patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}),
              mock.patch('src.backend.relay.client.get_files.DatagramFileMulticast') as file_datagram):
            file_datagram.return_value = datagram
            check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile)

        messages = [self.queues.relay_gui_log_messages.get_nowait()[1] for _ in range(2)]
        self.assertEqual(messages, [
            'E2E file queued for Receiver',
            f'File           from contact {self.contact.short_address}',
        ])
        self.assertIs(self.queues.from_cli_to_rxp_datagram_file_mcast.get_nowait(), datagram)
        response.close.assert_called_once_with()

    def test_empty_response_has_no_file_side_effects(self) -> None:
        """Close an empty response without queueing or logging a file."""
        response = delivery_response(b'')
        self.session.get.return_value = response

        check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile)

        self.assertTrue(self.queues.from_cli_to_rxp_datagram_file_mcast.empty())
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        response.close.assert_called_once_with()

    def test_invalid_header_is_logged_without_queueing(self) -> None:
        """Reject a non-file record before parsing or protected side effects."""
        response = delivery_response(DatagramHeader.MESSAGE + b'payload')

        self.session.get.return_value = response

        check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile)

        self.assertTrue(self.queues.from_cli_to_rxp_datagram_file_mcast.empty())
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Received invalid file packet from {self.contact.short_address}')
        response.close.assert_called_once_with()

    def test_parser_failures_are_logged_without_file_side_effects(self) -> None:
        """Map malformed Base85 and datagram validation to one safe rejection."""
        for error in (ValidationError('invalid'), ValueError('invalid')):
            with self.subTest(error=type(error)):
                queues   = relay_queues()
                response = delivery_response(DatagramHeader.FILE + b'payload')
                self.session.get.return_value = response
                with mock.patch('src.backend.relay.client.get_files.DatagramFileMulticast.from_server_b85', side_effect=error):
                    check_for_files(queues, self.session, self.contact, URL_TOKEN, self.profile)

                self.assertTrue(queues.from_cli_to_rxp_datagram_file_mcast.empty())
                self.assertEqual(queues.relay_gui_log_messages.get_nowait()[1],
                                 f'Received invalid file packet from {self.contact.short_address}')
                response.close.assert_called_once_with()

    def test_oversized_file_is_logged_and_response_is_closed(self) -> None:
        """Report the bounded-reader rejection without retaining attacker data."""
        response = StreamingResponse([], str(RelayLimits.MAX_FILE_SIZE + DELIVERY_OVERHEAD + 1))

        self.session.get.return_value = response

        check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile)

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Discarded oversized file from {self.contact.short_address}')
        self.assertTrue(self.queues.from_cli_to_rxp_datagram_file_mcast.empty())
        response.close.assert_called_once_with()

    def test_request_failure_is_silent(self) -> None:
        """Treat an unavailable contact as normal and produce no Relay event."""
        self.session.get.side_effect = requests.exceptions.ConnectionError

        check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile)

        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        self.assertTrue(self.queues.from_cli_to_rxp_datagram_file_mcast.empty())

    def test_duplicate_delivery_is_closed_without_forwarding(self) -> None:
        """Send the retained acknowledgement and suppress a delivery already accepted."""
        response = delivery_response(DatagramHeader.FILE + b'payload')
        _, token = verify_delivery_response(response.chunks[0])
        tokens   = {'files': token}
        self.session.get.return_value = response

        check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile, tokens)

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(
            f'http://{self.contact.onion_address}.onion/{URL_TOKEN}/files/{token.hex()}',
            stream=True, timeout=DELIVERY_TIMEOUT, allow_redirects=False)
        self.assertEqual(tokens, {'files': token})
        self.assertTrue(self.queues.from_cli_to_rxp_datagram_file_mcast.empty())
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        response.close.assert_called_once_with()

    def test_corrupt_delivery_retains_acknowledgement_without_side_effects(self) -> None:
        """Retry truncated and checksum-invalid deliveries without accepting their tokens."""
        valid = delivery_response(DatagramHeader.FILE + b'payload').chunks[0]
        for received in (b'', b'truncated', valid[:-1] + bytes([valid[-1] ^ 1])):
            with self.subTest(received=received):
                response = StreamingResponse([received])
                tokens   = {'files': b'P' * 32}
                self.session.get.return_value = response
                check_for_files(self.queues, self.session, self.contact, URL_TOKEN,
                                self.profile, tokens)
                self.assertEqual(tokens, {'files': b'P' * 32})
                self.assertTrue(self.queues.from_cli_to_rxp_datagram_file_mcast.empty())
                self.assertTrue(self.queues.relay_gui_log_messages.empty())
                response.close.assert_called_once_with()

    def test_file_delivery_forwards_and_acknowledges_file(self) -> None:
        """Forward the file and retain its acknowledgement after successful validation."""
        response = delivery_response(DatagramHeader.FILE + b'payload')
        tokens: dict[str, bytes] = {}
        self.session.get.return_value = response
        datagram = MagicMock()

        with (mock.patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}),
              mock.patch('src.backend.relay.client.get_files.DatagramFileMulticast') as file_datagram):
            file_datagram.return_value = datagram
            check_for_files(self.queues, self.session, self.contact, URL_TOKEN, self.profile, tokens)

        self.assertIs(self.queues.from_cli_to_rxp_datagram_file_mcast.get_nowait(), datagram)
        self.assertEqual(tokens, {'files': verify_delivery_response(response.chunks[0])[1]})
        messages = [self.queues.relay_gui_log_messages.get_nowait()[1] for _ in range(2)]
        self.assertEqual(messages, ['E2E file queued for Receiver',
                                    f'File           from contact {self.contact.short_address}'])
        response.close.assert_called_once_with()
