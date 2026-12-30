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

import base64
import queue
import unittest

from datetime import datetime
from unittest import mock
from unittest.mock import MagicMock, sentinel

import requests

# noinspection PyProtectedMember
from src.backend.relay.client.get_messages import (
    _cache_received_public_key,
    _expected_hybrid_key_material_type,
    _format_received_public_key,
    _hybrid_public_key_log_label,
    _iter_message_records,
    _queue_rotation_accepted_notice,
    _queue_rotation_public_key_notice,
    load_message_batch,
    process_received_packet,
)
from src.backend.relay.delivery_receipt import DELIVERY_TIMEOUT, FIRST_DELETE_TOKEN, verify_delivery_response
from src.backend.relay.entities import RelayMigrationRequest, RelayMigrationResponse
from src.backend.relay.gui_events import PUBLIC_KEY_ROTATION_INSTRUCTION
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import LowOrderX448PublicKeyError, SoftError, ValidationError
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, DomainSeparator, MLKEMKeyMaterialType, PublicKeyEncoding
from src.common.types_custom import BytesServerB85Payload, StrURLToken
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramIncomingNoiseMessage
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW       = datetime(2026, 1, 2, 3, 4, 5)
URL_TOKEN = StrURLToken('url-token')
PAYLOAD   = BytesServerB85Payload(b'payload')


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class LineResponse:
    """Provide the requests response surface used by message retrieval."""

    def __init__(self, lines: list[bytes]) -> None:
        self.lines = lines
        self.close = MagicMock()

    def iter_content(self, chunk_size: int) -> list[bytes]:
        """Return configured newline-framed records as bounded chunks."""
        packet   = b'\n'.join(self.lines)
        nonce    = b'N' * 32
        checksum = blake2b(packet + nonce, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM, digest_size=32)
        content  = packet + base64.b85encode(nonce + checksum)
        return [content[start:start + chunk_size] for start in range(0, len(content), chunk_size)]


class TestMessageRecords(unittest.TestCase):
    """Test bounded record framing across streamed response chunks."""

    def test_verified_bytes_preserve_records_and_enforce_every_batch_limit(self) -> None:
        """Bound a verified batch before exposing any records to dispatch."""
        with (mock.patch('src.backend.relay.client.get_messages.MAX_MESSAGE_RECORD_SIZE', 4),
              mock.patch('src.backend.relay.client.get_messages.MAX_MESSAGE_BATCH_RECORDS', 3),
              mock.patch('src.backend.relay.client.get_messages.MAX_MESSAGE_BATCH_SIZE', 12)):
            self.assertEqual(list(_iter_message_records(b'ab\ncd\n')), [b'ab', b'cd'])
            self.assertEqual(list(_iter_message_records(b'ab\ncd')), [b'ab', b'cd'])
            self.assertEqual(list(_iter_message_records(b'')), [])
            for packet in (b'abcd\nabcd\nabcd', b'\n\n\n\n', b'abcde'):
                with self.subTest(packet=packet), self.assertRaisesRegex(SoftError, 'oversized message batch'):
                    list(_iter_message_records(packet))

    def test_empty_streams_and_split_records_preserve_framing(self) -> None:
        """Keep empty records and reassemble split records including a final unterminated one."""
        for chunks, expected in (([], []),
                                 ([b'\n'], [b'']),
                                 ([b'ab', b'c\n', b'd', b'ef'], [b'abc', b'def'])):
            with self.subTest(chunks=chunks):
                response = MagicMock(spec=requests.Response)
                response.iter_content.return_value = chunks

                self.assertEqual(list(_iter_message_records(response)), expected)
                response.iter_content.assert_called_once_with(chunk_size=4096)

    def test_record_size_limit_applies_across_chunks(self) -> None:
        """Accept an exact-size record and stop before yielding an oversized partial record."""
        for final_chunk, expected in ((b'cd', [b'ok', b'abcd']),
                                       (b'cde', [b'ok'])):
            with self.subTest(final_chunk=final_chunk):
                response = MagicMock(spec=requests.Response)
                response.iter_content.return_value = [b'ok\n', b'ab', final_chunk]

                with mock.patch('src.backend.relay.client.get_messages.MAX_MESSAGE_RECORD_SIZE', 4):
                    self.assertEqual(list(_iter_message_records(response)), expected)

    def test_batch_byte_limit_stops_before_processing_excess_chunk(self) -> None:
        """Accept the exact byte budget and discard a chunk that exceeds it."""
        for final_chunk, expected in ((b'cd', [b'ok', b'ab', b'cd']),
                                       (b'cde', [b'ok', b'ab'])):
            with self.subTest(final_chunk=final_chunk):
                response = MagicMock(spec=requests.Response)
                response.iter_content.return_value = [b'ok\n', b'ab\n', final_chunk]

                with mock.patch('src.backend.relay.client.get_messages.MAX_MESSAGE_BATCH_SIZE', 8):
                    self.assertEqual(list(_iter_message_records(response)), expected)

    def test_batch_record_limit_counts_empty_lines_and_ignores_trailing_data(self) -> None:
        """Count empty lines against the record budget before accepting any trailing record."""
        response = MagicMock(spec=requests.Response)
        response.iter_content.return_value = [b'\n\nok\ntrailing']

        with mock.patch('src.backend.relay.client.get_messages.MAX_MESSAGE_BATCH_RECORDS', 3):
            self.assertEqual(list(_iter_message_records(response)), [b'', b'', b'ok'])


class TestLoadMessageBatch(unittest.TestCase):
    """Test protected-response framing, authentication, and cleanup."""

    def setUp(self) -> None:
        """Create contact, profile, collaborators, and synchronous Relay queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')
        self.gateway = MagicMock()
        self.buffer  = MagicMock()
        self.session = MagicMock()

    def test_duplicate_delivery_authenticates_without_dispatch_or_token_change(self) -> None:
        """Retain acknowledgement state and suppress records from an already accepted batch."""
        for callback in (None, MagicMock()):
            with self.subTest(callback=callback):
                response = LineResponse([DatagramHeader.MESSAGE + b'payload'])
                _, token = verify_delivery_response(b''.join(response.iter_content(4096)))
                tokens   = {'messages': token}
                self.session.get.return_value = response
                self.session.get.reset_mock()
                with (mock.patch('src.backend.relay.client.get_messages.check_for_files'),
                      mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process):
                    load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN,
                                       self.buffer, self.profile, on_url_token_authenticated=callback,
                                       delete_tokens=tokens)

                # noinspection HttpUrlsUsage
                self.session.get.assert_called_once_with(
                    f'http://{self.contact.onion_address}.onion/{URL_TOKEN}/messages/{token.hex()}',
                    stream=True, timeout=DELIVERY_TIMEOUT, allow_redirects=False)
                self.assertEqual(tokens, {'messages': token})
                process.assert_not_called()
                if callback is not None:
                    callback.assert_called_once_with()
                response.close.assert_called_once_with()

    def test_valid_records_authenticate_once_and_preserve_received_order(self) -> None:
        """Signal only the first valid record and dispatch each valid record in order."""
        lines    = [b'',
                    b'?',
                    DatagramHeader.LOCAL_KEY       + b'disallowed',
                    DatagramHeader.MESSAGE         + b'first',
                    DatagramHeader.TRAFFIC_MASKING + b'second']
        response = LineResponse(lines)
        callback = MagicMock()
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files') as check_files, \
             mock.patch('src.backend.relay.client.get_messages.datetime') as dt, \
             mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process:
            dt.now.side_effect = [NOW, datetime(2026, 1, 2, 3, 4, 6)]
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile,
                               use_user_pubkey_and_contact_ct = False,
                               on_url_token_authenticated     = callback)

        _, token = verify_delivery_response(b''.join(response.iter_content(4096)))
        check_files.assert_called_once_with(self.queues, self.session, self.contact, URL_TOKEN, self.profile,
                                            {'messages': token})

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(
            f'http://{self.contact.onion_address}.onion/{URL_TOKEN}/messages/{FIRST_DELETE_TOKEN.hex()}',
            stream=True, timeout=DELIVERY_TIMEOUT, allow_redirects=False)

        callback.assert_called_once_with()

        self.assertEqual(process.call_args_list,
                         [mock.call(self.queues, self.gateway, NOW,                           DatagramHeader.MESSAGE,         BytesServerB85Payload(b'first'),  self.contact, self.buffer, self.profile, False, True),
                          mock.call(self.queues, self.gateway, datetime(2026, 1, 2, 3, 4, 6), DatagramHeader.TRAFFIC_MASKING, BytesServerB85Payload(b'second'), self.contact, self.buffer, self.profile, False, True)])
        response.close.assert_called_once_with()

    def test_valid_padding_authenticates_and_terminates_parsing(self) -> None:
        """Treat valid final padding as proof of the route and ignore trailing bytes."""
        padding  = DatagramHeader.RESPONSE_PADDING + b'padding'
        trailing = DatagramHeader.MESSAGE + b'attacker-controlled'
        response = LineResponse([padding, trailing])
        callback = MagicMock()
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files'), \
             mock.patch('src.backend.relay.client.get_messages.is_response_padding_packet', return_value=True), \
             mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process:
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile,
                               on_url_token_authenticated=callback)

        callback.assert_called_once_with()
        process.assert_not_called()
        response.close.assert_called_once_with()

    def test_valid_record_without_authentication_callback_is_dispatched(self) -> None:
        """Process valid protected content when no observer needs authentication feedback."""
        response = LineResponse([DatagramHeader.MESSAGE + b'payload'])
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files'), \
             mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process:
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile)

        process.assert_called_once()
        response.close.assert_called_once_with()

    def test_invalid_padding_does_not_authenticate_or_dispatch(self) -> None:
        """Ignore malformed padding without granting URL-token authentication."""
        response = LineResponse([DatagramHeader.RESPONSE_PADDING + b'invalid'])
        callback = MagicMock()
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files'), \
             mock.patch('src.backend.relay.client.get_messages.is_response_padding_packet', return_value=False), \
             mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process:
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile,
                               on_url_token_authenticated=callback)

        callback.assert_not_called()
        process.assert_not_called()
        response.close.assert_called_once_with()

    def test_response_without_line_stream_is_closed_without_authentication(self) -> None:
        """Reject an object that does not provide the streaming response contract."""
        response = MagicMock(spec=['close'])
        callback = MagicMock()
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files'):
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile,
                               on_url_token_authenticated=callback)

        callback.assert_not_called()
        response.close.assert_called_once_with()

    def test_request_failure_is_silent(self) -> None:
        """Treat an unavailable contact as normal and leave no response to close."""
        self.session.get.side_effect = requests.exceptions.ConnectionError

        with mock.patch('src.backend.relay.client.get_messages.check_for_files'):
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile)

    def test_migration_only_rejects_other_records_without_authenticating(self) -> None:
        """Ignore user traffic and migration requests on the confirmation endpoint."""
        response = LineResponse([DatagramHeader.MESSAGE + b'message',
                                 DatagramHeader.MIGRATION_REQUEST + b'request'])
        callback = MagicMock()
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files') as check_files, \
             mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process:
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile,
                               on_url_token_authenticated = callback,
                               migration_only             = True)

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(
            f'http://{self.contact.onion_address}.onion/{URL_TOKEN}/migration_responses/{FIRST_DELETE_TOKEN.hex()}',
            stream=True, timeout=DELIVERY_TIMEOUT, allow_redirects=False)
        check_files.assert_not_called()
        callback.assert_not_called()
        process.assert_not_called()
        response.close.assert_called_once_with()

    def test_migration_only_dispatches_acknowledgement_and_stops_at_padding(self) -> None:
        """Authenticate the acknowledgement once and ignore records after final padding."""
        response = LineResponse([DatagramHeader.MIGRATION_RESPONSE + b'acknowledgement',
                                 DatagramHeader.RESPONSE_PADDING + b'padding',
                                 DatagramHeader.MIGRATION_RESPONSE + b'trailing'])
        callback = MagicMock()
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.get_messages.check_for_files') as check_files, \
             mock.patch('src.backend.relay.client.get_messages.datetime') as dt, \
             mock.patch('src.backend.relay.client.get_messages.is_response_padding_packet', return_value=True), \
             mock.patch('src.backend.relay.client.get_messages.process_received_packet') as process:
            dt.now.return_value = NOW
            load_message_batch(self.queues, self.gateway, self.session, self.contact, URL_TOKEN, self.buffer, self.profile,
                               on_url_token_authenticated = callback,
                               migration_only             = True)

        check_files.assert_not_called()
        callback.assert_called_once_with()
        process.assert_called_once_with(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_RESPONSE,
                                        BytesServerB85Payload(b'acknowledgement'), self.contact, self.buffer,
                                        self.profile, None, True)
        response.close.assert_called_once_with()


class TestProcessReceivedPacket(unittest.TestCase):
    """Test exact routing and rejection for each accepted record family."""

    def setUp(self) -> None:
        """Create profile-scoped contact and synchronous Relay queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')
        self.gateway = MagicMock()
        self.buffer  = MagicMock()

    def test_hybrid_public_key_is_cached_displayed_and_compared(self) -> None:
        """Route valid role-compatible key material through every intended consumer."""
        datagram = MagicMock()

        datagram.ml_kem_key_material     = MLKEMKeyMaterialType.PUBLIC_KEY + b'ml-kem-key'
        datagram.hybrid_public_key_bytes = b'hybrid-key'

        datagram.x448_public_key.x448_public_key.public_bytes_raw.return_value = b'x448-key'

        with mock.patch('src.backend.relay.client.get_messages.DatagramHybridPublicKey.from_server_b85', return_value=datagram), \
             mock.patch('src.backend.relay.client.get_messages._format_received_public_key',             return_value='display-key') as format_key, \
             mock.patch('src.backend.relay.client.get_messages.b58encode',                               return_value='x448-b58')    as b58encode, \
             mock.patch('src.backend.relay.client.get_messages._cache_received_public_key') as cache, \
             mock.patch('src.backend.relay.client.get_messages.queue_relay_gui_public_key') as queue_key:
            process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.HYBRID_PUBLIC_KEY, PAYLOAD,
                                    self.contact, self.buffer, self.profile, False)

        format_key.assert_called_once_with(b'hybrid-key', self.contact, self.profile)
        b58encode.assert_called_once_with(b'x448-key', public_key=True)

        cache.assert_called_once_with(self.queues, self.gateway, NOW, self.contact.onion_address, self.buffer,
                                      datagram, 'x448-b58', 'request public key', self.profile)

        queue_key.assert_called_once_with(self.queues, self.profile.onion_address,
                                          self.contact.onion_address, 'display-key', NOW, 'request public key')

        self.assertEqual(self.queues.from_cli_to_diff_comp_received_x448_public_keys.get_nowait(),
                         (self.contact, datagram.x448_public_key, self.profile))

    def test_low_order_x448_key_warns_without_caching_or_comparison(self) -> None:
        """Warn about a malicious key even after normal public-key acceptance closes."""
        for accept_public_keys in (True, False):
            with self.subTest(accept_public_keys=accept_public_keys):
                with (mock.patch('src.backend.relay.client.get_messages.DatagramHybridPublicKey.from_server_b85',
                                 side_effect=LowOrderX448PublicKeyError('low-order key')),
                      mock.patch('src.backend.relay.client.get_messages.queue_relay_gui_public_key') as queue_key,
                      mock.patch('src.backend.relay.client.get_messages._cache_received_public_key') as cache):
                    process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.HYBRID_PUBLIC_KEY, PAYLOAD,
                                            self.contact, self.buffer, self.profile,
                                            accept_public_keys=accept_public_keys)

                queue_key.assert_called_once_with(
                    self.queues, self.profile.onion_address, self.contact.onion_address, '', NOW,
                    key_label   = 'invalid public key',
                    instruction = 'Warning: Received a potentially malicious low-order X448 public key')
                cache.assert_not_called()
                self.assertTrue(self.queues.from_cli_to_diff_comp_received_x448_public_keys.empty())
                self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_invalid_hybrid_key_is_only_logged_when_keys_are_accepted(self) -> None:
        """Avoid revealing irrelevant invalid-key noise after key acceptance closes."""
        for accept_public_keys in (True, False):
            with self.subTest(accept_public_keys=accept_public_keys):
                queues = relay_queues()
                with mock.patch('src.backend.relay.client.get_messages.DatagramHybridPublicKey.from_server_b85',
                                side_effect=ValidationError('invalid')):
                    process_received_packet(queues, self.gateway, NOW, DatagramHeader.HYBRID_PUBLIC_KEY, PAYLOAD,
                                            self.contact, self.buffer, self.profile,
                                            accept_public_keys=accept_public_keys)

                if accept_public_keys:
                    self.assertEqual(queues.relay_gui_log_messages.get_nowait(),
                                     (NOW, f'Received invalid packet from {self.contact.short_address}'))
                else:
                    self.assertTrue(queues.relay_gui_log_messages.empty())

                self.assertTrue(queues.from_cli_to_diff_comp_received_x448_public_keys.empty())

    def test_closed_key_acceptance_only_caches_rotation_and_queues_notice(self) -> None:
        """Cache a rotation for later entry without displaying its key material early."""
        for is_rotation in (False, True):
            with self.subTest(is_rotation=is_rotation):
                datagram = MagicMock(is_new_key_exchange=not is_rotation)
                datagram.ml_kem_key_material     = MLKEMKeyMaterialType.CIPHERTEXT + b'ciphertext'
                datagram.hybrid_public_key_bytes = b'hybrid-key'
                datagram.x448_public_key.x448_public_key.public_bytes_raw.return_value = b'x448'

                with mock.patch('src.backend.relay.client.get_messages.DatagramHybridPublicKey.from_server_b85', return_value=datagram), \
                     mock.patch('src.backend.relay.client.get_messages._format_received_public_key'), \
                     mock.patch('src.backend.relay.client.get_messages.b58encode', return_value='x448-b58'), \
                     mock.patch('src.backend.relay.client.get_messages._cache_received_public_key') as cache, \
                     mock.patch('src.backend.relay.client.get_messages._queue_rotation_public_key_notice') as notice:
                    process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.HYBRID_PUBLIC_KEY,
                                            PAYLOAD, self.contact, self.buffer, self.profile,
                                            accept_public_keys=False)

                self.assertEqual(cache.call_count, int(is_rotation))
                self.assertEqual(notice.call_count, int(is_rotation))
                if is_rotation:
                    notice.assert_called_once_with(self.queues, self.contact.onion_address, NOW, self.profile)

    def test_role_mismatch_only_acknowledges_rotation(self) -> None:
        """Do not cache or display key material for the opposite KEM role."""
        for is_rotation in (False, True):
            with self.subTest(is_rotation=is_rotation):
                datagram = MagicMock(is_new_key_exchange=not is_rotation)
                datagram.ml_kem_key_material     = MLKEMKeyMaterialType.CIPHERTEXT + b'ciphertext'
                datagram.hybrid_public_key_bytes = b'hybrid-key'
                datagram.x448_public_key.x448_public_key.public_bytes_raw.return_value = b'x448'

                with mock.patch('src.backend.relay.client.get_messages.DatagramHybridPublicKey.from_server_b85', return_value=datagram), \
                     mock.patch('src.backend.relay.client.get_messages._format_received_public_key'), \
                     mock.patch('src.backend.relay.client.get_messages.b58encode', return_value='x448-b58'), \
                     mock.patch('src.backend.relay.client.get_messages._cache_received_public_key') as cache, \
                     mock.patch('src.backend.relay.client.get_messages._queue_rotation_accepted_notice') as notice:
                    process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.HYBRID_PUBLIC_KEY,
                                            PAYLOAD, self.contact, self.buffer, self.profile, False)

                cache.assert_not_called()
                self.assertEqual(notice.call_count, int(is_rotation))

    def test_message_is_attributed_queued_and_logged(self) -> None:
        """Rebuild a server message with trusted connection and profile attribution."""
        parsed   = MagicMock(ct_header=sentinel.header, ct_packet=sentinel.packet)
        datagram = sentinel.datagram
        with mock.patch('src.backend.relay.client.get_messages.DatagramIncomingMessage') as message:
            message.from_server_b85.return_value = parsed
            message.return_value                 = datagram
            process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MESSAGE, PAYLOAD,
                                    self.contact, self.buffer, self.profile)

        message.from_server_b85.assert_called_once_with(NOW, PAYLOAD)
        message.assert_called_once_with(self.contact, sentinel.header, sentinel.packet, NOW, self.profile)
        self.assertIs(self.queues.from_cli_to_rxp_datagram_messages.get_nowait(), datagram)
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Message   from contact {self.contact.short_address}'))

    def test_noise_message_is_queued_without_user_visible_success_log(self) -> None:
        """Route valid traffic-masking noise only to the noise consumer."""
        parsed   = MagicMock(ct_header=sentinel.header, ct_packet=sentinel.packet)
        datagram = sentinel.datagram
        with mock.patch('src.backend.relay.client.get_messages.DatagramIncomingNoiseMessage') as message:
            message.from_server_b85.return_value = parsed
            message.return_value = datagram
            process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.TRAFFIC_MASKING, PAYLOAD,
                                    self.contact, self.buffer, self.profile)

        message.assert_called_once_with(self.contact, sentinel.header, sentinel.packet, NOW, self.profile)
        self.assertIs(self.queues.from_cli_to_npv_datagram_messages.get_nowait(), datagram)
        self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_invalid_message_and_noise_are_logged_without_queueing(self) -> None:
        """Reject malformed ciphertext records before Receiver-facing side effects."""
        cases = [(DatagramHeader.MESSAGE,         DatagramIncomingMessage,      'from_cli_to_rxp_datagram_messages'),
                 (DatagramHeader.TRAFFIC_MASKING, DatagramIncomingNoiseMessage, 'from_cli_to_npv_datagram_messages')]
        for header, message_type, queue_name in cases:
            with self.subTest(header=header):
                queues = relay_queues()
                with mock.patch.object(message_type, message_type.from_server_b85.__name__, side_effect=ValueError):
                    process_received_packet(queues, self.gateway, NOW, header, PAYLOAD,
                                            self.contact, self.buffer, self.profile)

                self.assertTrue(getattr(queues, queue_name).empty())
                self.assertEqual(queues.relay_gui_log_messages.get_nowait(),
                                 (NOW, f'Received invalid packet from {self.contact.short_address}'))

    def test_group_records_decode_and_preserve_header_attribution(self) -> None:
        """Route each group event with decoded bytes, sender, local profile, and receipt time."""
        payload_bytes = b'group-event'
        payload_b85   = BytesServerB85Payload(base64.b85encode(payload_bytes))
        headers       = (DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN,
                         DatagramHeader.GROUP_ADD_MEMBER, DatagramHeader.GROUP_REM_MEMBER,
                         DatagramHeader.GROUP_EXIT_GROUP)
        for header in headers:
            with self.subTest(header=header):
                process_received_packet(self.queues, self.gateway, NOW, header, payload_b85,
                                        self.contact, self.buffer, self.profile)
                self.assertEqual(self.queues.from_cli_to_gmm_group_mgmt_messages.get_nowait(),
                                 (header, payload_bytes, self.contact, self.profile, NOW))

    def test_invalid_group_record_is_logged_without_queueing(self) -> None:
        """Reject malformed Base85 before the group manager sees attacker bytes."""
        process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.GROUP_INVITE,
                                BytesServerB85Payload(b'\x00'), self.contact, self.buffer, self.profile)

        self.assertTrue(self.queues.from_cli_to_gmm_group_mgmt_messages.empty())
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Received invalid packet from {self.contact.short_address}'))

    def test_contact_card_is_displayed_and_compared_with_profile_scope(self) -> None:
        """Queue the shared account for both GUI feedback and account comparison."""
        shared = nick_to_contact_pub_key('Bob')
        card   = MagicMock(shared_pub_key=shared)
        with mock.patch('src.backend.relay.client.get_messages.DatagramRelayContactCard.from_server_b85', return_value=card), \
             mock.patch('src.backend.relay.client.get_messages.queue_relay_gui_contact_card') as queue_card:
            process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.CONTACT_CARD, PAYLOAD,
                                    self.contact, self.buffer, self.profile)

        queue_card.assert_called_once_with(self.queues, self.profile.onion_address,
                                           self.contact.onion_address, shared.onion_address, NOW)
        self.assertEqual(self.queues.from_crm_to_diff_comp_received_addresses.get_nowait(),
                         (self.profile, shared))

    def test_invalid_contact_card_and_unhandled_file_record_are_logged(self) -> None:
        """Reject malformed cards and records owned by the separate file endpoint."""
        with mock.patch('src.backend.relay.client.get_messages.DatagramRelayContactCard.from_server_b85', side_effect=ValidationError('invalid')):
            process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.CONTACT_CARD, PAYLOAD,
                                    self.contact, self.buffer, self.profile)

        process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.FILE, PAYLOAD,
                                self.contact, self.buffer, self.profile)

        expected = (NOW, f'Received invalid packet from {self.contact.short_address}')
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(), expected)
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(), expected)
        self.assertTrue(self.queues.from_crm_to_diff_comp_received_addresses.empty())

    def test_migration_request_preserves_contact_and_receiving_profile(self) -> None:
        """Attribute a validated migration request to its sender and local profile."""
        destination = nick_to_profile_pub_key('Alice new')
        payload     = self.contact.onion_address.encode('ascii') + destination.onion_address.encode('ascii')

        process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_REQUEST,
                                BytesServerB85Payload(base64.b85encode(payload)),
                                self.contact, self.buffer, self.profile)

        self.assertEqual(self.queues.relay_gui_migration_requests.get_nowait(),
                         RelayMigrationRequest(NOW, self.contact.onion_address, destination.onion_address,
                                               self.profile.onion_address))
        self.assertTrue(self.queues.relay_gui_migration_requests.empty())
        self.assertTrue(self.queues.relay_gui_migration_responses.empty())
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Migration request from contact {self.contact.short_address}'))
        self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_migration_request_rejects_another_contacts_source_address(self) -> None:
        """Reject a well-formed request whose source differs from the contact server."""
        source      = nick_to_profile_pub_key('Bob')
        destination = nick_to_profile_pub_key('Bob new')
        payload     = source.onion_address.encode('ascii') + destination.onion_address.encode('ascii')

        process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_REQUEST,
                                BytesServerB85Payload(base64.b85encode(payload)),
                                self.contact, self.buffer, self.profile)

        self.assertTrue(self.queues.relay_gui_migration_requests.empty())
        self.assertTrue(self.queues.relay_gui_migration_responses.empty())
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Received invalid packet from {self.contact.short_address}'))
        self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_malformed_migration_requests_are_logged_without_queueing(self) -> None:
        """Reject invalid length, Base85, and account data before GUI publication."""
        payloads = (b'', b'\x00' * 140, base64.b85encode(b'!' * 112))
        for payload in payloads:
            with self.subTest(payload=payload):
                process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_REQUEST,
                                        BytesServerB85Payload(payload), self.contact, self.buffer, self.profile)

                self.assertTrue(self.queues.relay_gui_migration_requests.empty())
                self.assertTrue(self.queues.relay_gui_migration_responses.empty())
                self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                                 (NOW, f'Received invalid packet from {self.contact.short_address}'))
                self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_migration_response_stays_on_the_profile_that_received_it(self) -> None:
        """Keep responses delivered to the old and new routes on their own profiles."""
        destination = nick_to_profile_pub_key('Work new')
        payload     = (self.contact.onion_address.encode('ascii')
                       + self.profile.onion_address.encode('ascii')
                       + destination.onion_address.encode('ascii'))

        for receiving_profile in (self.profile, destination):
            with self.subTest(receiving_profile=receiving_profile.onion_address), \
                    mock.patch('src.backend.relay.client.get_messages.RelayMigrationInbox') as inbox:
                inbox.return_value.store.side_effect = lambda response: response
                process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_RESPONSE,
                                        BytesServerB85Payload(base64.b85encode(payload)),
                                        self.contact, self.buffer, receiving_profile)

                self.assertEqual(self.queues.relay_gui_migration_responses.get_nowait(),
                                 RelayMigrationResponse(NOW, self.contact.onion_address, destination.onion_address,
                                                         receiving_profile.onion_address,
                                                         source_address=self.profile.onion_address))
                inbox.return_value.store.assert_called_once()
                self.assertTrue(self.queues.relay_gui_migration_responses.empty())
                self.assertTrue(self.queues.relay_gui_migration_requests.empty())
                self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                                 (NOW, f'Migration response from contact {self.contact.short_address}'))
                self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_migration_response_save_failure_is_reported_without_publishing(self) -> None:
        """Leave the response unpublished and report a retriable failure if saving fails."""
        destination = nick_to_profile_pub_key('Work new')
        payload     = self.contact.serialize() + self.profile.serialize() + destination.serialize()
        error       = OSError('Disk full')

        with mock.patch('src.backend.relay.client.get_messages.RelayMigrationInbox') as inbox:
            inbox.return_value.store.side_effect = error
            with self.assertRaisesRegex(SoftError, 'Migration response has not reached disk') as caught:
                process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_RESPONSE,
                                        BytesServerB85Payload(base64.b85encode(payload)),
                                        self.contact, self.buffer, self.profile)

        inbox.return_value.store.assert_called_once()
        self.assertIs(caught.exception.__cause__, error)
        self.assertTrue(self.queues.relay_gui_migration_responses.empty())
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Could not save migration response from {self.contact.short_address}'))
        self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_migration_response_rejects_mismatched_sender_or_receiving_profile(self) -> None:
        """Reject sender impersonation and delivery to an unaddressed local profile."""
        responder   = nick_to_contact_pub_key('Bob')
        destination = nick_to_profile_pub_key('Work new')
        unrelated   = nick_to_profile_pub_key('Personal')
        cases       = ((responder, self.profile, 'Migration responder did not match the contact server.'),
                       (self.contact, unrelated, 'Migration response did not address the receiving profile.'))

        for sender, receiving_profile, error in cases:
            with self.subTest(error=error):
                payload = (sender.onion_address.encode('ascii')
                           + self.profile.onion_address.encode('ascii')
                           + destination.onion_address.encode('ascii'))

                process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_RESPONSE,
                                        BytesServerB85Payload(base64.b85encode(payload)),
                                        self.contact, self.buffer, receiving_profile)

                self.assertTrue(self.queues.relay_gui_migration_responses.empty())
                self.assertTrue(self.queues.relay_gui_migration_requests.empty())
                self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                                 (NOW, f'Received invalid migration response from {self.contact.short_address}: {error}'))
                self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_malformed_migration_responses_are_logged_without_queueing(self) -> None:
        """Reject invalid response framing and identities before GUI publication."""
        payloads = (b'', b'\x00' * 210, base64.b85encode(b'!' * 168))
        for payload in payloads:
            with self.subTest(payload=payload):
                process_received_packet(self.queues, self.gateway, NOW, DatagramHeader.MIGRATION_RESPONSE,
                                        BytesServerB85Payload(payload), self.contact, self.buffer, self.profile)

                self.assertTrue(self.queues.relay_gui_migration_responses.empty())
                self.assertTrue(self.queues.relay_gui_migration_requests.empty())

                timestamp, message = self.queues.relay_gui_log_messages.get_nowait()
                self.assertEqual(timestamp, NOW)
                self.assertTrue(message.startswith(
                    f'Received invalid migration response from {self.contact.short_address}: '))
                self.assertTrue(self.queues.relay_gui_log_messages.empty())


class TestPublicKeyHelpers(unittest.TestCase):
    """Test key-role selection, formatting, notices, and durable caching."""

    def setUp(self) -> None:
        """Create key owners and synchronous Relay queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')

    def test_expected_material_type_maps_contact_role(self) -> None:
        """Map unknown, initiator, and responder roles to accepted material."""
        self.assertIsNone(_expected_hybrid_key_material_type(None))
        self.assertIs(_expected_hybrid_key_material_type(True),  MLKEMKeyMaterialType.CIPHERTEXT)
        self.assertIs(_expected_hybrid_key_material_type(False), MLKEMKeyMaterialType.PUBLIC_KEY)

    def test_key_format_is_bound_to_both_addresses(self) -> None:
        """Bind profiled display material to its remote sender and local recipient."""
        with mock.patch('src.backend.relay.client.get_messages.encode_bound_public_key',
                        return_value='bound') as encode_bound:
            self.assertEqual(_format_received_public_key(b'key', self.contact, self.profile), 'bound')

        encode_bound.assert_called_once_with(b'key', PublicKeyEncoding.BASE58,
                                             self.contact.onion_address, self.profile.onion_address)

    def test_rotation_notice_helpers_hide_public_key_material(self) -> None:
        """Emit instructional events with an empty public-key field."""
        with mock.patch('src.backend.relay.client.get_messages.queue_relay_gui_public_key') as queue_key, \
             mock.patch('src.backend.relay.client.get_messages.public_key_rotation_accepted_instruction', return_value='accepted') as accepted:
            _queue_rotation_public_key_notice(self.queues, self.contact.onion_address, NOW, self.profile)
            _queue_rotation_accepted_notice(self.queues, self.contact.onion_address, NOW, self.profile)

        self.assertEqual(queue_key.call_args_list,
                         [mock.call(self.queues, self.profile.onion_address, self.contact.onion_address, '', NOW, 'key rotation notice',     PUBLIC_KEY_ROTATION_INSTRUCTION),
                          mock.call(self.queues, self.profile.onion_address, self.contact.onion_address, '', NOW, 'key rotation acceptance', 'accepted')])
        accepted.assert_called_once_with(self.contact.onion_address)

    def test_cache_uses_gateway_program_and_profile_scope(self) -> None:
        """Persist the exact X448 and ML-KEM material under the active profile."""
        gateway  = MagicMock()
        buffer   = MagicMock()
        datagram = MagicMock(ml_kem_key_material=b'ml-kem', is_new_key_exchange=False)
        pending  = MagicMock()
        with mock.patch('src.backend.relay.client.get_messages.PendingKeys', return_value=pending) as pending_keys:
            _cache_received_public_key(self.queues, gateway, NOW, self.contact.onion_address, buffer,
                                       datagram, 'x448', 'response public key', self.profile)

        pending_keys.assert_called_once_with(buffer, gateway.settings.program_id, profile_pub_key=self.profile)
        pending.add_hybrid_public_key.assert_called_once_with(self.contact.onion_address, 'x448', b'ml-kem', False)
        self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_cache_failure_is_logged_without_escaping(self) -> None:
        """Report durable-cache failure while allowing message polling to continue."""
        gateway  = MagicMock()
        datagram = MagicMock()

        with mock.patch('src.backend.relay.client.get_messages.PendingKeys', side_effect=OSError('disk full')):
            _cache_received_public_key(self.queues, gateway, NOW, self.contact.onion_address, MagicMock(),
                                       datagram, 'x448', 'request public key', self.profile)

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Failed to cache request public key from {self.contact.onion_address[:5]}: disk full'))

    def test_material_log_label_distinguishes_request_and_response(self) -> None:
        """Name public-key and ciphertext ML-KEM records independently."""
        self.assertEqual(_hybrid_public_key_log_label(MLKEMKeyMaterialType.PUBLIC_KEY + b'key'), 'request public key')
        self.assertEqual(_hybrid_public_key_log_label(MLKEMKeyMaterialType.CIPHERTEXT + b'ct'),  'response public key')
