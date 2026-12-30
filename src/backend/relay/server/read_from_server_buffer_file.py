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
import random

from typing import Optional as O, TYPE_CHECKING

from flask import Response

from src.backend.relay.delivery_receipt import decode_delete_token, FIRST_DELETE_TOKEN
from src.backend.relay.response_padding import create_response_padding_packet
from src.backend.relay.server.pending_delivery import lock_contact_buffer, PendingDelivery, PendingDeliveryDatabase
from src.backend.relay.server.url_token import validate_url_token
from src.backend.transmitter.sender.sender_traffic_masking import HideRunTime
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.statics import BufferFileDir, BufferFileName, CompoundFieldLength, DatagramHeader
from src.common.types_custom import FloatTMDelay, StrContactBufferFileDir, StrUniqueBufferedFileName, StrURLToken
from src.common.utils.io import ensure_dir, get_working_dir

if TYPE_CHECKING:
    import multiprocessing.connection

    from src.backend.relay.process_server_flask import PubKeyDict
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue


MESSAGE_CHUNK_MIN     = 1
MESSAGE_CHUNK_MAX     = 50
MESSAGE_CHUNK_MEAN    = (MESSAGE_CHUNK_MIN + MESSAGE_CHUNK_MAX) / 2
MESSAGE_CHUNK_STDDEV  = (MESSAGE_CHUNK_MAX - MESSAGE_CHUNK_MIN) / 6
MESSAGE_PAYLOAD_BYTES = CompoundFieldLength.MESSAGE_DATAGRAM_PAYLOAD
FLASK_PREPARE_DELAY   = FloatTMDelay(0.3)
NOISE_ONION_ADDRESS   = OnionServicePrivateKey(bytes(range(1, 33))).onion_addr.encode()


def load_messages_from_server_buffer_file(purp_url_token         : StrURLToken,
                                          queues                 : 'RelayQueue',
                                          pub_key_dict           : 'PubKeyDict',
                                          buffer_key             : 'BufferKey',
                                          profile_pub_key        : 'OnionPublicKeyProfile',
                                          profile_token_receiver : O['multiprocessing.connection.Connection'] = None,
                                          migration_only         : bool                                       = False,
                                          delete_token           : str                                        = FIRST_DELETE_TOKEN.hex(),
                                          ) -> Response | str:
    """Confirm the previous batch and retain the next batch until acknowledged."""
    if not validate_url_token(purp_url_token, queues, pub_key_dict, profile_token_receiver):
        return ''
    try:
        acknowledgement = decode_delete_token(delete_token)
    except ValueError:
        return Response(status=400)

    identified_onion_pub_key = pub_key_dict[purp_url_token]

    sub_dir     = identified_onion_pub_key.derive_relay_buffer_sub_dir(buffer_key, profile_pub_key)
    buf_dir_str = os.path.join(get_working_dir(), BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, sub_dir)
    buf_dir     = StrContactBufferFileDir(buf_dir_str)

    ensure_dir(buf_dir)

    with HideRunTime(duration=FLASK_PREPARE_DELAY), lock_contact_buffer(buf_dir):
        channel  = 'migration_responses' if migration_only else 'messages'
        database = PendingDeliveryDatabase(buffer_key, buf_dir, channel)
        pending  = database.confirm_pending(acknowledgement)
        if pending is None:
            # Leave in-flight migration responses to their confirmation poller.
            # That poller must still progress if a normal client has retired
            # with an unacknowledged batch containing a migration response.
            other = (None if migration_only else
                     PendingDeliveryDatabase(buffer_key, buf_dir, 'migration_responses').load_pending())
            excluded_files = frozenset(other.buffered_files) if other is not None else frozenset()

            buffered_files: dict[str, bytes] = {}
            response_lines = (prepare_migration_responses(buf_dir, buffer_key, buffered_files, excluded_files)
                              if migration_only else
                              prepare_message_chunk(buf_dir, buffer_key, buffered_files, excluded_files))
            pending = PendingDelivery(b''.join(response_lines), buffered_files)
            database.store_pending(pending)

    return Response(pending.response, mimetype='application/octet-stream', headers={'Cache-Control': 'no-store'})


def prepare_migration_responses(buffer_file_dir : StrContactBufferFileDir,
                                buffer_key      : 'BufferKey',
                                buffered_files  : O[dict[str, bytes]] = None,
                                excluded_files  : frozenset[str]     = frozenset(),
                                ) -> list[bytes]:
    """Read migration responses without consuming their encrypted records."""
    lines: list[bytes] = []
    for file_name in list_buffer_files(buffer_file_dir, BufferFileName.RELAY_BUF_OUTGOING_MESSAGE):
        if file_name in excluded_files:
            continue
        path = os.path.join(buffer_file_dir, file_name)
        try:
            with open(path, 'rb') as file:
                ciphertext = file.read()
            packet = buffer_key.auth_and_decrypt(ciphertext, database=path)
            if not packet.startswith(bytes(DatagramHeader.MIGRATION_RESPONSE)):
                continue
        except FileNotFoundError:
            continue
        if buffered_files is not None:
            buffered_files[file_name] = blake2b(ciphertext)
        lines.append(packet + b'\n')
        if len(lines) >= MESSAGE_CHUNK_MAX:
            break
    lines.append(create_response_padding_packet())
    return lines


def load_file_from_server_buffer_file(purp_url_token         : StrURLToken,
                                      queues                 : 'RelayQueue',
                                      pub_key_dict           : 'PubKeyDict',
                                      buffer_key             : 'BufferKey',
                                      profile_pub_key        : 'OnionPublicKeyProfile',
                                      profile_token_receiver : O['multiprocessing.connection.Connection'] = None,
                                      delete_token           : str                                        = FIRST_DELETE_TOKEN.hex(),
                                      ) -> Response | str:
    """Confirm the previous file and retain the next file until acknowledged."""
    if not validate_url_token(purp_url_token, queues, pub_key_dict, profile_token_receiver):
        return ''
    try:
        acknowledgement = decode_delete_token(delete_token)
    except ValueError:
        return Response(status=400)

    identified_onion_pub_key = pub_key_dict[purp_url_token]

    sub_dir     = identified_onion_pub_key.derive_relay_buffer_sub_dir(buffer_key, profile_pub_key)
    buf_dir_str = os.path.join(get_working_dir(), BufferFileDir.RELAY_BUF_OUTGOING_FILES, sub_dir)
    buf_dir     = StrContactBufferFileDir(buf_dir_str)

    ensure_dir(buf_dir)

    with lock_contact_buffer(buf_dir):
        database = PendingDeliveryDatabase(buffer_key, buf_dir, 'files')
        pending  = database.confirm_pending(acknowledgement)

        if pending is None:
            buffer_files = list_buffer_files(buf_dir, BufferFileName.RELAY_BUF_OUTGOING_FILE)
            buffered_files: dict[str, bytes] = {}
            packet = None
            if buffer_files:
                packet = read_packet_from_buffer_file(buf_dir, buffer_files[0], buffer_key, buffered_files)

            pending = PendingDelivery(packet or b'', buffered_files)
            database.store_pending(pending)

    return Response(pending.response, mimetype='application/octet-stream', headers={'Cache-Control': 'no-store'})


def prepare_message_chunk(buffer_file_dir : StrContactBufferFileDir,
                          buffer_key      : 'BufferKey',
                          buffered_files  : O[dict[str, bytes]] = None,
                          excluded_files  : frozenset[str]     = frozenset(),
                          ) -> list[bytes]:
    """Load a fixed-size chunk of real packets and masking packets."""
    rng          = random.SystemRandom()
    chunk_size   = max(MESSAGE_CHUNK_MIN, min(MESSAGE_CHUNK_MAX, round(rng.normalvariate(MESSAGE_CHUNK_MEAN, MESSAGE_CHUNK_STDDEV))))
    buffer_files = [name for name in list_buffer_files(buffer_file_dir, BufferFileName.RELAY_BUF_OUTGOING_MESSAGE)
                    if name not in excluded_files]

    chunk_lines = []

    for file_name in buffer_files[:chunk_size]:
        packet = read_packet_from_buffer_file(buffer_file_dir, StrUniqueBufferedFileName(file_name), buffer_key,
                                               buffered_files)
        if packet is not None:
            chunk_lines.append(packet + b'\n')

    noise_packet = create_traffic_masking_packet()
    for _ in range(chunk_size - len(chunk_lines)):
        chunk_lines.append(noise_packet + b'\n')

    response_padding = create_response_padding_packet()
    if response_padding:
        chunk_lines.append(response_padding)

    return chunk_lines


def create_traffic_masking_packet() -> bytes:
    """Create a syntactically valid masking packet matching message datagram length."""
    payload = base64.b85encode(NOISE_ONION_ADDRESS
                               + os.getrandom(CompoundFieldLength.CT_HEADER)
                               + os.getrandom(CompoundFieldLength.CT_ASSEMBLY_PACKET))
    return bytes(DatagramHeader.TRAFFIC_MASKING) + payload


def list_buffer_files(buffer_file_dir  : StrContactBufferFileDir,
                      buffer_file_name : BufferFileName
                      ) -> list[StrUniqueBufferedFileName]:
    """Return buffered files sorted from oldest to newest."""
    prefix     = f'{buffer_file_name}.'
    prefix_len = len(prefix)

    file_numbers = [f[prefix_len:] for f in os.listdir(buffer_file_dir) if f.startswith(prefix)]

    return [StrUniqueBufferedFileName(f'{buffer_file_name}.{n}')
            for n in sorted((n for n in file_numbers if n.isdigit()), key=int)]


def read_packet_from_buffer_file(buffer_file_dir  : StrContactBufferFileDir,
                                 buffer_file_name : StrUniqueBufferedFileName,
                                 buffer_key       : 'BufferKey',
                                 buffered_files   : O[dict[str, bytes]] = None,
                                 ) -> O[bytes]:
    """Authenticate a buffered packet and retain its file until batch confirmation."""
    buffer_file_path = os.path.join(buffer_file_dir, buffer_file_name)

    try:
        with open(buffer_file_path, 'rb') as f:
            packet_ct = f.read()
    except FileNotFoundError:
        return None

    packet = buffer_key.auth_and_decrypt(packet_ct, database=buffer_file_path)
    if buffered_files is not None:
        buffered_files[buffer_file_name] = blake2b(packet_ct)
    return packet
