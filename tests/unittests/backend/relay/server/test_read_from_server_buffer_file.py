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
import os
import tempfile
import unittest

from typing import BinaryIO, cast
from unittest import mock

from flask import Response

from src.backend.relay.delivery_receipt import verify_delivery_response
from src.backend.relay.server.pending_delivery import PendingDelivery
from src.backend.relay.server.read_from_server_buffer_file import (
    create_traffic_masking_packet,
    FLASK_PREPARE_DELAY,
    list_buffer_files,
    load_file_from_server_buffer_file,
    load_messages_from_server_buffer_file,
    MESSAGE_CHUNK_MAX,
    MESSAGE_CHUNK_MIN,
    NOISE_ONION_ADDRESS,
    prepare_message_chunk,
    prepare_migration_responses,
    read_packet_from_buffer_file,
)
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.statics import BufferFileDir, BufferFileName, CompoundFieldLength, DatagramHeader
from src.common.types_custom import StrContactBufferFileDir, StrUniqueBufferedFileName, StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


class TestServerBufferEndpoints(unittest.TestCase):
    """Test request authorization, scoped paths, and HTTP response construction."""

    def setUp(self) -> None:
        """Create one authenticated contact and its buffer key."""
        self.token      = StrURLToken('token')
        self.contact    = nick_to_contact_pub_key('Alice')
        self.profile    = nick_to_profile_pub_key('Work')
        self.buffer_key = BufferKey(nick_to_key('buffer'))
        self.queues     = mock.Mock()
        self.pub_keys   = {str(self.token): self.contact}
        self.receiver   = mock.Mock()

        lock     = mock.patch('src.backend.relay.server.read_from_server_buffer_file.lock_contact_buffer')
        database = mock.patch('src.backend.relay.server.read_from_server_buffer_file.PendingDeliveryDatabase')
        lock.start()
        self.database_type = database.start()
        self.addCleanup(lock.stop)
        self.addCleanup(database.stop)
        self.database_type.return_value.confirm_pending.return_value = None
        self.database_type.return_value.load_pending.return_value = None

    def test_invalid_tokens_stop_both_endpoints_before_identity_lookup(self) -> None:
        """Return empty bodies without touching contact-scoped storage."""
        guarded_keys = mock.MagicMock()
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token',
                        return_value=False) as validate:
            message_response = load_messages_from_server_buffer_file(self.token,
                                                                     self.queues,
                                                                     guarded_keys,
                                                                     self.buffer_key,
                                                                     self.profile, self.receiver)

            file_response = load_file_from_server_buffer_file(self.token,
                                                              self.queues,
                                                              guarded_keys,
                                                              self.buffer_key,
                                                              self.profile, self.receiver)

        self.assertEqual((message_response, file_response), ('', ''))
        self.assertEqual(validate.call_args_list,
                         [mock.call(self.token, self.queues, guarded_keys, self.receiver),
                          mock.call(self.token, self.queues, guarded_keys, self.receiver)])
        guarded_keys.__getitem__.assert_not_called()

    def test_message_endpoint_uses_scoped_directory_and_fixed_runtime_boundary(self) -> None:
        """Prepare one contact's chunk inside the configured response delay."""
        lines = [b'message\n', b'padding']
        runtime = mock.MagicMock()
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True), \
             mock.patch.object(self.contact, 'derive_relay_buffer_sub_dir',                         return_value='subdir'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir',    return_value='/work'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.ensure_dir') as ensure, \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.HideRunTime',           return_value=runtime) as hide, \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.prepare_message_chunk', return_value=lines) as prepare:
            response = load_messages_from_server_buffer_file(self.token,
                                                             self.queues,
                                                             self.pub_keys,
                                                             self.buffer_key, self.profile)

        expected_dir = os.path.join('/work', BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, 'subdir')

        ensure.assert_called_once_with(expected_dir)
        hide.assert_called_once_with(duration=FLASK_PREPARE_DELAY)

        runtime.__enter__.assert_called_once_with()
        runtime.__exit__.assert_called_once()

        prepare.assert_called_once_with(expected_dir, self.buffer_key, {}, frozenset())
        flask_response = cast(Response, response)
        self.assertEqual(verify_delivery_response(flask_response.get_data())[0], b'message\npadding')
        self.assertEqual(flask_response.mimetype, 'application/octet-stream')
        self.assertEqual(flask_response.headers['Cache-Control'], 'no-store')

    def test_migration_endpoint_prepares_only_acknowledgements(self) -> None:
        """Use the contact's message directory and response delay for confirmation polls."""
        pub_keys = {str(self.token): self.contact}

        lines   = [b'acknowledgement\n', b'padding']
        runtime = mock.MagicMock()
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True) as validate, \
             mock.patch.object(self.contact, 'derive_relay_buffer_sub_dir', return_value='subdir'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir', return_value='/work'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.ensure_dir') as ensure, \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.HideRunTime', return_value=runtime) as hide, \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.prepare_message_chunk') as messages, \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.prepare_migration_responses', return_value=lines) as prepare:
            response = load_messages_from_server_buffer_file(self.token, self.queues, pub_keys, self.buffer_key,
                                                             self.profile, self.receiver, migration_only=True)

        expected_dir = os.path.join('/work', BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, 'subdir')

        validate.assert_called_once_with(self.token, self.queues, pub_keys, self.receiver)
        ensure.assert_called_once_with(expected_dir)
        hide.assert_called_once_with(duration=FLASK_PREPARE_DELAY)
        runtime.__enter__.assert_called_once_with()
        runtime.__exit__.assert_called_once()
        prepare.assert_called_once_with(expected_dir, self.buffer_key, {}, frozenset())
        messages.assert_not_called()

        flask_response = cast(Response, response)
        self.assertEqual(verify_delivery_response(flask_response.get_data())[0], b'acknowledgement\npadding')
        self.assertEqual(flask_response.mimetype, 'application/octet-stream')

    def test_file_endpoint_returns_empty_when_no_readable_packet_exists(self) -> None:
        """Return no file for an empty directory or a concurrently removed entry."""
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True), \
             mock.patch.object(self.contact, 'derive_relay_buffer_sub_dir', return_value='subdir'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir', return_value='/work'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.ensure_dir'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files', side_effect=[[], ['file.0']]), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.read_packet_from_buffer_file', return_value=None):

            for _ in range(2):
                response = load_file_from_server_buffer_file(self.token, self.queues, self.pub_keys,
                                                             self.buffer_key, self.profile)
                assert isinstance(response, Response)
                self.assertEqual(verify_delivery_response(response.get_data())[0], b'')
        self.assertEqual(self.database_type.return_value.store_pending.call_count, 2)

    def test_file_endpoint_sends_oldest_decrypted_packet_from_memory(self) -> None:
        """Serve the first ordered entry without exposing its filesystem path."""
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True), \
             mock.patch.object(self.contact, 'derive_relay_buffer_sub_dir',                         return_value='subdir'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir',    return_value='/work'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.ensure_dir'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files',            return_value=['file.2', 'file.3']), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.read_packet_from_buffer_file', return_value=b'plaintext') as read, \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.lock_contact_buffer'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.PendingDeliveryDatabase') as database_type:
            database_type.return_value.confirm_pending.return_value = None
            response = load_file_from_server_buffer_file(self.token,
                                                         self.queues,
                                                         self.pub_keys,
                                                         self.buffer_key, self.profile)

        assert isinstance(response, Response)
        self.assertEqual(verify_delivery_response(response.get_data())[0], b'plaintext')
        read.assert_called_once_with(os.path.join('/work', BufferFileDir.RELAY_BUF_OUTGOING_FILES, 'subdir'),
                                     'file.2',
                                     self.buffer_key, {})
        self.assertEqual(response.mimetype, 'application/octet-stream')
        database_type.return_value.store_pending.assert_called_once()

    def test_malformed_acknowledgement_returns_bad_request_before_storage(self) -> None:
        """Reject invalid delete tokens on both endpoints without opening storage."""
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True):
            for endpoint in (load_messages_from_server_buffer_file, load_file_from_server_buffer_file):
                with self.subTest(endpoint=endpoint.__name__):
                    response = endpoint(self.token, self.queues, self.pub_keys, self.buffer_key,
                                        self.profile, delete_token='invalid')
                    assert isinstance(response, Response)
                    self.assertEqual(response.status_code, 400)
        self.database_type.assert_not_called()

    def test_unacknowledged_batches_are_retried_without_preparing_new_records(self) -> None:
        """Reuse retained responses and leave buffers untouched until confirmation."""
        pending = PendingDelivery(b'retained', {})
        self.database_type.return_value.confirm_pending.return_value = pending
        with (mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir', return_value='/work'),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.ensure_dir'),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.HideRunTime'),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.prepare_message_chunk') as prepare,
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files') as listing):
            for endpoint in (load_messages_from_server_buffer_file, load_file_from_server_buffer_file):
                response = endpoint(self.token, self.queues, self.pub_keys, self.buffer_key, self.profile)
                assert isinstance(response, Response)
                self.assertEqual(response.get_data(), pending.response)
        prepare.assert_not_called()
        listing.assert_not_called()
        self.database_type.return_value.store_pending.assert_not_called()

    def test_normal_batch_excludes_files_retained_by_the_migration_channel(self) -> None:
        """Exclude migration responses already awaiting their own acknowledgement."""
        self.database_type.return_value.load_pending.return_value = PendingDelivery(b'migration', {'message.1': b'digest'})
        with (mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir', return_value='/work'),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.ensure_dir'),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.HideRunTime'),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.prepare_message_chunk',
                         return_value=[b'padding']) as prepare):
            load_messages_from_server_buffer_file(self.token, self.queues, self.pub_keys, self.buffer_key, self.profile)

        self.assertEqual(prepare.call_args.args[2:], ({}, frozenset({'message.1'})))


class TestMigrationResponsePreparation(unittest.TestCase):
    """Test selective acknowledgement draining, batch limits, and missing files."""

    def test_drains_only_acknowledgements_up_to_chunk_limit(self) -> None:
        """Preserve user traffic and excess acknowledgements while padding every batch."""
        buffer_key = BufferKey(nick_to_key('buffer'))
        for count in (0, 2, MESSAGE_CHUNK_MAX + 1):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as directory:
                prefix = BufferFileName.RELAY_BUF_OUTGOING_MESSAGE

                message_path = os.path.join(directory, f'{prefix}.0')
                message_ct   = buffer_key.encrypt_and_sign(DatagramHeader.MESSAGE + b'user traffic')
                with open(message_path, 'wb') as output:
                    output.write(message_ct)

                packets = [DatagramHeader.MIGRATION_RESPONSE + str(index).encode() for index in range(count)]
                for index, packet in enumerate(packets, start=1):
                    with open(os.path.join(directory, f'{prefix}.{index}'), 'wb') as output:
                        output.write(buffer_key.encrypt_and_sign(packet))

                buffered_files: dict[str, bytes] = {}
                with mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet',
                                return_value=b'padding') as padding:
                    lines = prepare_migration_responses(StrContactBufferFileDir(directory), buffer_key, buffered_files)

                expected = [packet + b'\n' for packet in packets[:MESSAGE_CHUNK_MAX]]
                self.assertEqual(lines, expected + [b'padding'])
                padding.assert_called_once_with()
                with open(message_path, 'rb') as remaining:
                    self.assertEqual(remaining.read(), message_ct)

                expected_files = [f'{prefix}.{index}' for index in range(count + 1)]
                self.assertEqual(sorted(os.listdir(directory)), sorted(expected_files))
                self.assertEqual(set(buffered_files), {f'{prefix}.{index}'
                                                       for index in range(1, min(count, MESSAGE_CHUNK_MAX) + 1)})

    def test_excluded_migration_records_are_not_opened(self) -> None:
        """Leave records belonging to another pending batch out of this response."""
        with (mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files', return_value=['msg.0']),
              mock.patch('builtins.open') as open_file,
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet',
                         return_value=b'padding')):
            lines = prepare_migration_responses(StrContactBufferFileDir('/buffer'), BufferKey(nick_to_key('buffer')),
                                                 excluded_files=frozenset({'msg.0'}))
        self.assertEqual(lines, [b'padding'])
        open_file.assert_not_called()

    def test_missing_files_during_read_are_skipped_without_consuming_later_records(self) -> None:
        """Read later acknowledgements after another request removes an earlier file."""
        buffer_key = BufferKey(nick_to_key('buffer'))
        with tempfile.TemporaryDirectory() as directory:
            prefix = BufferFileName.RELAY_BUF_OUTGOING_MESSAGE

            missing_path = os.path.join(directory, f'{prefix}.0')
            raced_path   = os.path.join(directory, f'{prefix}.1')
            last_path    = os.path.join(directory, f'{prefix}.2')

            packet = DatagramHeader.MIGRATION_RESPONSE + b'acknowledgement'
            for path in (raced_path, last_path):
                with open(path, 'wb') as output:
                    output.write(buffer_key.encrypt_and_sign(packet))

            open_file = open

            def open_after_competing_poll(file_path: str, mode: str) -> BinaryIO:
                """Simulate a selected file disappearing before it can be opened."""
                if file_path == raced_path:
                    raise FileNotFoundError(file_path)
                return cast(BinaryIO, open_file(file_path, mode))

            with mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files',
                            return_value=[f'{prefix}.0', f'{prefix}.1', f'{prefix}.2']), \
                 mock.patch('builtins.open', side_effect=open_after_competing_poll), \
                 mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet',
                            return_value=b'padding'):
                lines = prepare_migration_responses(StrContactBufferFileDir(directory), buffer_key)

            self.assertEqual(lines, [packet + b'\n', b'padding'])
            self.assertFalse(os.path.exists(missing_path))
            self.assertEqual(sorted(os.listdir(directory)), [f'{prefix}.1', f'{prefix}.2'])


class TestMessageChunkPreparation(unittest.TestCase):
    """Test bounded real/noise chunk composition and response padding."""

    def test_chunk_clamps_size_and_replaces_missing_packets_with_noise(self) -> None:
        """Include readable real packets, fill the target, and append padding last."""
        rng = mock.Mock()
        rng.normalvariate.return_value = MESSAGE_CHUNK_MAX + 100
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.random.SystemRandom',            return_value=rng), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files',              return_value=['msg.1', 'msg.2']), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.read_packet_from_buffer_file',   side_effect=[b'real', None]), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_traffic_masking_packet',  return_value=b'noise'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet', return_value=b'padding'):
            lines = prepare_message_chunk(StrContactBufferFileDir('/buffer'), self.buffer_key())

        self.assertEqual(len(lines), MESSAGE_CHUNK_MAX + 1)
        self.assertEqual(lines[0], b'real\n')
        self.assertTrue(all(line == b'noise\n' for line in lines[1:-1]))
        self.assertEqual(lines[-1], b'padding')

    def test_chunk_clamps_minimum_and_omits_empty_padding(self) -> None:
        """Always return at least one noise packet and ignore empty padding."""
        rng = mock.Mock()
        rng.normalvariate.return_value = MESSAGE_CHUNK_MIN - 100
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.random.SystemRandom',            return_value=rng), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.list_buffer_files',              return_value=[]), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_traffic_masking_packet',  return_value=b'noise'), \
             mock.patch('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet', return_value=b''):
            lines = prepare_message_chunk(StrContactBufferFileDir('/buffer'), self.buffer_key())

        self.assertEqual(lines, [b'noise\n'])

    @staticmethod
    def buffer_key() -> BufferKey:
        """Return a deterministic BufferKey."""
        return BufferKey(nick_to_key('buffer'))


class TestBufferFileHelpers(unittest.TestCase):
    """Test traffic-masking framing and durable file selection/removal."""

    def test_file_endpoint_retries_real_encrypted_record_and_deletes_only_after_acknowledgement(self) -> None:
        """Keep a file across polls and retire it only after its response is acknowledged."""
        contact = nick_to_contact_pub_key('Alice')
        profile = nick_to_profile_pub_key('Work')
        key     = BufferKey(nick_to_key('buffer'))
        token   = StrURLToken('token')
        packet  = DatagramHeader.FILE + b'payload'
        with (tempfile.TemporaryDirectory() as directory,
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.get_working_dir', return_value=directory),
              mock.patch('src.backend.relay.server.read_from_server_buffer_file.validate_url_token', return_value=True)):
            contact_dir = os.path.join(directory, BufferFileDir.RELAY_BUF_OUTGOING_FILES,
                                       contact.derive_relay_buffer_sub_dir(key, profile))
            os.makedirs(contact_dir)
            path = os.path.join(contact_dir, f'{BufferFileName.RELAY_BUF_OUTGOING_FILE}.0')
            with open(path, 'wb') as output:
                output.write(key.encrypt_and_sign(packet))

            first = load_file_from_server_buffer_file(token, mock.Mock(), {token: contact}, key, profile)
            retry = load_file_from_server_buffer_file(token, mock.Mock(), {token: contact}, key, profile)
            assert isinstance(first, Response) and isinstance(retry, Response)
            self.assertEqual(first.get_data(), retry.get_data())
            self.assertTrue(os.path.exists(path))
            received, acknowledgement = verify_delivery_response(first.get_data())
            self.assertEqual(received, packet)

            following = load_file_from_server_buffer_file(token, mock.Mock(), {token: contact}, key, profile,
                                                          delete_token=acknowledgement.hex())
            assert isinstance(following, Response)
            self.assertEqual(verify_delivery_response(following.get_data())[0], b'')
            self.assertFalse(os.path.exists(path))

    def test_traffic_masking_packet_has_exact_header_and_decodable_payload(self) -> None:
        """Construct a valid-size noise datagram from fresh header and packet bytes."""
        header = b'h' * CompoundFieldLength.CT_HEADER
        packet = b'p' * CompoundFieldLength.CT_ASSEMBLY_PACKET
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.os.getrandom',
                        side_effect=[header, packet]):
            encoded = create_traffic_masking_packet()

        self.assertEqual(encoded[:1],                   DatagramHeader.TRAFFIC_MASKING)
        self.assertEqual(base64.b85decode(encoded[1:]), NOISE_ONION_ADDRESS + header + packet)

    def test_listing_filters_prefix_and_numeric_suffix_then_sorts_numerically(self) -> None:
        """Ignore unrelated/malformed names and return oldest numbered files first."""
        prefix = BufferFileName.RELAY_BUF_OUTGOING_MESSAGE
        with mock.patch('src.backend.relay.server.read_from_server_buffer_file.os.listdir',
                        return_value=[f'{prefix}.10',
                                      f'{prefix}.2',
                                      f'{prefix}.bad',
                                      f'other.1', f'{prefix}.01']):
            files = list_buffer_files(StrContactBufferFileDir('/buffer'), prefix)

        self.assertEqual(files, [f'{prefix}.01', f'{prefix}.2', f'{prefix}.10'])

    def test_read_retains_ciphertext_and_records_digest_for_later_confirmation(self) -> None:
        """Keep the authenticated file until acknowledgement and bind its ciphertext digest."""
        buffer_key                               = mock.Mock(spec=BufferKey)
        buffer_key.auth_and_decrypt.return_value = b'plaintext'

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'message.1')
            with open(path, 'wb') as output:
                output.write(b'ciphertext')

            buffered_files: dict[str, bytes] = {}
            plaintext = read_packet_from_buffer_file(StrContactBufferFileDir(directory),
                                                     StrUniqueBufferedFileName('message.1'),
                                                     buffer_key, buffered_files)

            self.assertTrue(os.path.exists(path))
            self.assertEqual(buffered_files, {'message.1': blake2b(b'ciphertext')})
            self.assertEqual(read_packet_from_buffer_file(StrContactBufferFileDir(directory),
                                                          StrUniqueBufferedFileName('message.1'), buffer_key),
                             b'plaintext')

        self.assertEqual(plaintext, b'plaintext')
        self.assertEqual(buffer_key.auth_and_decrypt.call_args_list,
                         [mock.call(b'ciphertext', database=path), mock.call(b'ciphertext', database=path)])

    def test_missing_buffer_file_returns_none(self) -> None:
        """Return None when another request consumed the selected file first."""
        buffer_key = mock.Mock(spec=BufferKey)
        with tempfile.TemporaryDirectory() as directory:
            result = read_packet_from_buffer_file(StrContactBufferFileDir(directory),
                                                  StrUniqueBufferedFileName('missing.1'),
                                                  buffer_key)

        self.assertIsNone(result)
        buffer_key.auth_and_decrypt.assert_not_called()
