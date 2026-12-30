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

import importlib
import logging
import queue
import signal
import unittest

from contextlib import nullcontext
from multiprocessing.queues import Queue as ProcessQueue
from pathlib import Path
from random import Random, SystemRandom
from tempfile import TemporaryDirectory
from typing import cast
from unittest import mock

import flask.cli

from flask import Flask

from src.backend.relay.delivery_receipt import FIRST_DELETE_TOKEN, verify_delivery_response
from src.backend.relay.entities import RelayProfileContactRequest
from src.backend.relay.process_server_flask import process_flask_server
from src.common.crypto.algorithms.x448 import X448
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import ValidationError
from src.common.queues import RelayQueue
from src.common.statics import BufferFileDir, BufferFileName, DatagramHeader
from src.common.types_custom import BoolUnitTesting, IntPortNumberFlask, StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key
from tests.utils import nick_to_onion_address


flask_server = importlib.import_module('src.backend.relay.process_server_flask')


class TestFlaskServer(unittest.TestCase):
    """Test HTTP ingress validation, profile attribution, and loader routing."""

    def setUp(self) -> None:
        """Create synchronous queues and preserve process-global Flask settings."""
        with mock.patch('src.common.queues.Queue', queue.Queue):
            self.queues = RelayQueue()
        self.public_key = X448PubKey(X448.generate_private_key().public_key())
        self.buffer_key = mock.sentinel.buffer_key
        self.profile    = nick_to_profile_pub_key('Work')
        self.contact    = nick_to_contact_pub_key('Alice')
        self.port       = IntPortNumberFlask(18080)

        banner = flask.cli.show_server_banner
        logger = logging.getLogger('werkzeug')
        level  = logger.level
        self.addCleanup(setattr, flask.cli, 'show_server_banner', banner)
        self.addCleanup(logger.setLevel, level)

    def make_app(self) -> Flask:
        """Create a bounded profile Flask application."""
        app = process_flask_server(
            self.queues,
            self.public_key,
            self.port,
            BoolUnitTesting(True),
            self.profile.onion_address,
            self.buffer_key)
        self.assertIsNotNone(app)
        return cast(Flask, app)

    def test_unhandled_request_error_logs_no_bearer_token_or_exception_message(self) -> None:
        """Report the failing endpoint and category while keeping request secrets out of logs."""
        app = self.make_app()
        with (mock.patch('src.backend.relay.process_server_flask.load_file_from_server_buffer_file',
                         side_effect=RuntimeError('secret exception detail')),
              mock.patch.object(app.logger, 'error') as error):
            response = app.test_client().get(f'/secret-bearer-token/files/{FIRST_DELETE_TOKEN.hex()}')
        self.assertEqual(response.status_code, 500)
        error.assert_called_once_with('Request failed: endpoint=%s status=500 error=%s',
                                      'file_get', 'RuntimeError')

    def test_root_returns_raw_url_token_public_key(self) -> None:
        """Expose only the hexadecimal URL-token public key at the root route."""
        app = self.make_app()
        self.assertIsNotNone(app)
        response = app.test_client().get('/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data,
                         self.public_key.x448_public_key.public_bytes_raw().hex().encode())
        flask.cli.show_server_banner(False, 'test')
        self.assertEqual(logging.getLogger('werkzeug').level, logging.ERROR)

    def test_server_process_restores_default_sigterm_handler(self) -> None:
        """A forked Flask worker must not run its parent's Tor cleanup handler."""
        with mock.patch('src.backend.relay.process_server_flask.signal.signal') as install, \
             mock.patch.object(Flask, 'run') as run:
            result = process_flask_server(self.queues,
                                          self.public_key,
                                          self.port,
                                          BoolUnitTesting(False),
                                          self.profile.onion_address,
                                          self.buffer_key)

        self.assertIsNone(result)
        install.assert_called_once_with(signal.SIGTERM, signal.SIG_DFL)
        run.assert_called_once_with(host='127.0.0.1', port=self.port, use_reloader=False)

    def test_profile_contact_requests_are_bound_at_construction(self) -> None:
        """Ignore caller query data and attribute valid requests to the local service."""
        app               = self.make_app()
        purported_profile = nick_to_onion_address('Cypherpunks')
        response          = app.test_client().get(
            f'/contact_request/{self.contact.onion_address}?profile={purported_profile}')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b'OK')
        self.assertEqual(self.queues.from_srv_to_crm_contact_request_addresses.get_nowait(),
                         RelayProfileContactRequest(self.profile.onion_address,
                                                    self.contact.onion_address))

    def test_invalid_and_full_contact_requests_have_no_ingress_effect(self) -> None:
        """Reject malformed addresses and bounded-queue overflow without attribution."""
        existing = RelayProfileContactRequest(self.profile.onion_address, self.contact.onion_address)
        bounded  = cast('ProcessQueue[RelayProfileContactRequest]', cast(object, queue.Queue(maxsize=1)))
        bounded.put(existing)
        self.queues.from_srv_to_crm_contact_request_addresses = bounded
        app = self.make_app()
        client = app.test_client()

        for address in ('short', '!' * 56, self.contact.onion_address):
            with self.subTest(address=address):
                self.assertEqual(client.get(f'/contact_request/{address}').status_code, 400)
        self.assertIs(bounded.get_nowait(), existing)
        self.assertTrue(bounded.empty())

    def test_data_routes_forward_exact_dependencies_and_record_authenticated_activity(self) -> None:
        """Route file, message, and group requests and report only authenticated contacts."""
        receiver = mock.sentinel.receiver
        app      = cast(Flask, process_flask_server(
            self.queues, self.public_key, self.port, BoolUnitTesting(True),
            self.profile.onion_address, self.buffer_key, receiver))
        loaders = {
            'load_file_from_server_buffer_file': (f'/file-token/files/{FIRST_DELETE_TOKEN.hex()}', b'file'),
            'load_messages_from_server_buffer_file': (f'/message-token/messages/{FIRST_DELETE_TOKEN.hex()}', b'messages'),
        }
        with mock.patch('src.backend.relay.process_server_flask._record_contact_circuit_activity') as activity:
            for loader_name, (path, output) in loaders.items():
                with self.subTest(loader=loader_name), \
                     mock.patch.object(flask_server, loader_name, return_value=output) as loader:
                    response = app.test_client().get(path)
                    self.assertEqual(response.data, output)
                    token = path.split('/')[1]
                    loader.assert_called_once_with(StrURLToken(token), self.queues, mock.ANY, self.buffer_key, self.profile, receiver,
                                                   delete_token=FIRST_DELETE_TOKEN.hex())
                    activity.assert_called_with(self.queues, self.profile.onion_address, mock.ANY, token)

            with mock.patch('src.backend.relay.process_server_flask.load_group_member_list', return_value=b'group') as load_group:
                response = app.test_client().get('/group-token/group_member_list/abcd')
            self.assertEqual(response.data, b'group')
            load_group.assert_called_once_with(StrURLToken('group-token'), 'abcd', self.queues,
                                               mock.ANY, self.buffer_key, self.profile, receiver)
            activity.assert_called_with(self.queues, self.profile.onion_address,
                                        mock.ANY, 'group-token')

    def test_migration_route_forwards_profile_dependencies_and_confirmation_mode(self) -> None:
        """Return the confirmation loader's body for both rejected and accepted requests."""
        receiver = mock.sentinel.receiver
        app      = cast(Flask, process_flask_server(
            self.queues, self.public_key, self.port, BoolUnitTesting(True),
            self.profile.onion_address, self.buffer_key, receiver))

        for output in (b'', b'acknowledgement\npadding'):
            with self.subTest(output=output), \
                 mock.patch('src.backend.relay.process_server_flask.load_messages_from_server_buffer_file',
                            return_value=output) as loader:
                response = app.test_client().get(f'/migration-token/migration_responses/{FIRST_DELETE_TOKEN.hex()}')

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, output)
            loader.assert_called_once_with(StrURLToken('migration-token'), self.queues, {},
                                            self.buffer_key, self.profile, receiver, migration_only=True,
                                            delete_token=FIRST_DELETE_TOKEN.hex())

    def test_rotated_token_fetches_real_encrypted_buffers_once_and_preserves_other_contact(self) -> None:
        """Serve ordered disk buffers only through the latest authenticated token."""
        self.buffer_key = BufferKey(nick_to_key('buffer'))
        bob = nick_to_contact_pub_key('Bob')
        with TemporaryDirectory() as directory:
            subdir   = self.contact.derive_relay_buffer_sub_dir(self.buffer_key, self.profile)
            messages = Path(directory) / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES / subdir
            files    = Path(directory) / BufferFileDir.RELAY_BUF_OUTGOING_FILES / subdir
            other    = Path(directory) / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES / bob.derive_relay_buffer_sub_dir(self.buffer_key, self.profile)
            for path in (messages, files, other):
                path.mkdir(parents=True)
            first      = messages / f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.2'
            second     = messages / f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.10'
            attachment = files / f'{BufferFileName.RELAY_BUF_OUTGOING_FILE}.0'
            untouched  = other / f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.0'
            for path, data in ((first, b'packet1'), (second, b'packet2'),
                               (attachment, b'file contents'), (untouched, b"Bob's packet")):
                path.write_bytes(self.buffer_key.encrypt_and_sign(data))
            other_ciphertext = untouched.read_bytes()

            self.queues.from_cli_to_srv_url_tokens.put((self.contact, 'old-token'))
            self.queues.from_cli_to_srv_url_tokens.put((self.contact, 'new-token'))
            app = self.make_app()
            with mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir',
                            return_value=directory), \
                 mock.patch('src.backend.relay.server.read_from_server_buffer_file.HideRunTime',
                            side_effect=lambda **_kwargs: nullcontext()), \
                 mock.patch('src.backend.relay.server.url_token.HideRunTime',
                            side_effect=lambda **_kwargs: nullcontext()), \
                 mock.patch.object(SystemRandom, Random.normalvariate.__name__, return_value=2), \
                 mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet',
                            return_value=b''):
                client = app.test_client()
                for token in ('old-token', 'unknown-token', 'ä' * 56):
                    for endpoint in ('messages', 'files'):
                        with self.subTest(token=token, endpoint=endpoint):
                            self.assertEqual(client.get(f'/{token}/{endpoint}/{FIRST_DELETE_TOKEN.hex()}').data, b'')
                            self.assertTrue(all(path.exists() for path in (first, second, attachment)))
                self.assertTrue(self.queues.from_srv_to_onion_contact_activity.empty())

                messages_response = cast(bytes, client.get(f'/new-token/messages/{FIRST_DELETE_TOKEN.hex()}').data)
                files_response    = cast(bytes, client.get(f'/new-token/files/{FIRST_DELETE_TOKEN.hex()}').data)
                messages_payload, messages_token = verify_delivery_response(messages_response)
                files_payload,    files_token    = verify_delivery_response(files_response)
                self.assertEqual(messages_payload, b'packet1\npacket2\n')
                self.assertEqual(files_payload, b'file contents')
                self.assertTrue(all(path.exists() for path in (first, second, attachment)))
                self.assertEqual(client.get(f'/new-token/messages/{FIRST_DELETE_TOKEN.hex()}').data,
                                 messages_response)
                self.assertEqual(client.get(f'/new-token/files/{FIRST_DELETE_TOKEN.hex()}').data, files_response)

                empty_files    = cast(bytes, client.get(f'/new-token/files/{files_token.hex()}').data)
                empty_messages = cast(bytes, client.get(f'/new-token/messages/{messages_token.hex()}').data)
                self.assertEqual(verify_delivery_response(empty_files)[0], b'')
                self.assertFalse(any(path.exists() for path in (first, second, attachment)))
                padding_lines = verify_delivery_response(empty_messages)[0].splitlines()
                self.assertEqual(len(padding_lines), 2)
                self.assertTrue(all(line.startswith(bytes(DatagramHeader.TRAFFIC_MASKING)) for line in padding_lines))
                self.assertEqual(untouched.read_bytes(), other_ciphertext)

    def test_activity_requires_an_authenticated_token(self) -> None:
        """Publish circuit correlation only for a known token."""
        from src.backend.relay.process_server_flask import _record_contact_circuit_activity

        pub_keys = {'valid': self.contact}
        _record_contact_circuit_activity(self.queues, self.profile.onion_address, pub_keys, 'invalid')
        self.assertTrue(self.queues.from_srv_to_onion_contact_activity.empty())

        _record_contact_circuit_activity(self.queues, self.profile.onion_address, pub_keys, 'valid')
        self.assertEqual(self.queues.from_srv_to_onion_contact_activity.get_nowait(),
                         (self.profile.onion_address, self.contact.onion_address))
        self.assertTrue(self.queues.from_srv_to_onion_contact_activity.empty())

    def test_rejects_invalid_local_profile_address_before_server_creation(self) -> None:
        """Validate a configured local Onion Address at the construction boundary."""
        with self.assertRaisesRegex(ValidationError, 'Invalid address length'):
            process_flask_server(self.queues, self.public_key, self.port,
                                 BoolUnitTesting(True), 'invalid', self.buffer_key)

    def test_full_activity_queue_preserves_pending_event_without_blocking(self) -> None:
        """Drop display-only circuit activity when its bounded queue is full."""
        pending = (self.profile.onion_address, nick_to_contact_pub_key('Bob').onion_address)

        bounded: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=1)
        bounded.put_nowait(pending)

        with mock.patch.object(self.queues, 'from_srv_to_onion_contact_activity', bounded):
            flask_server._record_contact_circuit_activity(
                self.queues, self.profile.onion_address, {'valid': self.contact}, 'valid')

        self.assertEqual(bounded.get_nowait(), pending)
        self.assertTrue(bounded.empty())


if __name__ == '__main__':
    unittest.main()
