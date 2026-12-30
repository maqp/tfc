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

from base64 import b85encode
from collections.abc import Iterator, Sequence
from types import SimpleNamespace
from typing import cast

from requests import Session

from src.backend.relay.client.get_messages import load_message_batch
from src.backend.relay.delivery_receipt import DELIVERY_NONCE_SIZE, DELIVERY_TIMEOUT
from src.backend.relay.response_padding import (
    create_response_padding_packet,
    is_response_padding_packet,
    MESSAGE_RESPONSE_RECORD_SIZE,
    PaddingRandom,
    RESPONSE_PADDING_ALPHABET,
    sample_response_padding_size,
)
from src.backend.relay.server.read_from_server_buffer_file import prepare_message_chunk
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.gateway.gateway import Gateway
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, DomainSeparator
from src.common.types_custom import StrContactBufferFileDir, StrURLToken

_checks = unittest.TestCase()


class FakeRandom(PaddingRandom):
    """Return deterministic samples and padding bytes."""

    def __init__(self, sample: float, fill: int = ord('x')) -> None:
        self.sample = sample
        self.fill = fill

    def normalvariate(self, mu: float, sigma: float) -> float:
        """Return the configured normal-distribution sample."""
        return self.sample

    def choice(self, seq: Sequence[int]) -> int:
        """Return the configured byte after checking membership."""
        _checks.assertIn(self.fill, seq)
        return self.fill


def test_wire_record_size_includes_header_base85_and_newline() -> None:
    _checks.assertEqual(MESSAGE_RESPONSE_RECORD_SIZE, 502)


def test_padding_size_is_bounded_to_every_wire_remainder() -> None:
    _checks.assertEqual(sample_response_padding_size(FakeRandom(-1000)), 0)
    _checks.assertEqual(sample_response_padding_size(FakeRandom(137)), 137)
    _checks.assertEqual(sample_response_padding_size(FakeRandom(1000)), MESSAGE_RESPONSE_RECORD_SIZE - 1)


def test_padding_packet_has_exact_length_reserved_header_and_no_line_breaks() -> None:
    packet = create_response_padding_packet(FakeRandom(137))

    _checks.assertEqual(len(packet), 137)
    _checks.assertTrue(packet.startswith(bytes(DatagramHeader.RESPONSE_PADDING)))
    _checks.assertTrue(b'\n' not in packet and b'\r' not in packet)
    _checks.assertTrue(set(packet[1:]).issubset(set(RESPONSE_PADDING_ALPHABET)))
    _checks.assertTrue(is_response_padding_packet(packet))


def test_zero_padding_and_malformed_padding_are_rejected() -> None:
    _checks.assertEqual(create_response_padding_packet(FakeRandom(0)), b'')
    _checks.assertFalse(is_response_padding_packet(b''))
    _checks.assertFalse(is_response_padding_packet(bytes(DatagramHeader.RESPONSE_PADDING) + b'\n'))
    _checks.assertFalse(is_response_padding_packet(b'Qpadding'))
    _checks.assertFalse(is_response_padding_packet(bytes(DatagramHeader.RESPONSE_PADDING)
                                          + b'x' * (MESSAGE_RESPONSE_RECORD_SIZE - 1)))


def test_server_appends_padding_after_newline_terminated_records(tmp_path, monkeypatch) -> None:
    padding = bytes(DatagramHeader.RESPONSE_PADDING) + b'padding'
    monkeypatch.setattr('src.backend.relay.server.read_from_server_buffer_file.create_response_padding_packet',
                        lambda: padding)

    response_parts = prepare_message_chunk(StrContactBufferFileDir(str(tmp_path)),
                                           cast(BufferKey, cast(object, SimpleNamespace())))

    _checks.assertEqual(response_parts[-1], padding)
    _checks.assertTrue(all(part.endswith(b'\n') for part in response_parts[:-1]))
    _checks.assertEqual(len(b''.join(response_parts)) % MESSAGE_RESPONSE_RECORD_SIZE, len(padding))


class FakeResponse:
    """Minimal streaming response with observable closure."""

    def __init__(self, lines: list[bytes]) -> None:
        self.lines = lines
        self.closed = False

    def iter_content(self, chunk_size: int) -> Iterator[bytes]:
        """Yield the configured response records as bounded chunks."""
        content = b'\n'.join(self.lines)
        if content:
            nonce    = bytes(DELIVERY_NONCE_SIZE)
            checksum = blake2b(content + nonce, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM)
            content += b85encode(nonce + checksum)
        for start in range(0, len(content), chunk_size):
            yield content[start:start + chunk_size]

    def close(self) -> None:
        """Record that the client closed the response."""
        self.closed = True


class FakeSession:
    """Minimal HTTP session returning one configured response."""

    def __init__(self, response: FakeResponse) -> None:
        self.response = response

    def get(self,
            _url            : str,
            *,
            stream          : bool,
            timeout         : tuple[int, int],
            allow_redirects : bool,
            ) -> FakeResponse:
        """Return the configured streaming response."""
        _checks.assertIs(stream, True)
        _checks.assertEqual(timeout, DELIVERY_TIMEOUT)
        _checks.assertIs(allow_redirects, False)
        return self.response


def test_client_discards_final_padding_without_datagram_processing(monkeypatch) -> None:
    padding = create_response_padding_packet(FakeRandom(137))
    response = FakeResponse([padding, bytes(DatagramHeader.MESSAGE) + b'invalid'])
    processed = []
    authenticated = []
    monkeypatch.setattr('src.backend.relay.client.get_messages.check_for_files', lambda *_args: None)
    monkeypatch.setattr('src.backend.relay.client.get_messages.process_received_packet',
                        lambda *_args: processed.append(True))

    load_message_batch(RelayQueue(),
                       cast(Gateway, cast(object, SimpleNamespace())),
                       cast(Session, cast(object, FakeSession(response))),
                       cast(OnionPublicKeyContact, cast(object, SimpleNamespace(onion_address='a' * 56))),
                       StrURLToken('token'),
                       cast(BufferKey, cast(object, SimpleNamespace())),
                       cast(OnionPublicKeyProfile, cast(object, SimpleNamespace(onion_address='p' * 56))),
                       on_url_token_authenticated=lambda: authenticated.append(True))

    _checks.assertEqual(processed, [])
    _checks.assertEqual(authenticated, [True])
    _checks.assertTrue(response.closed)


def test_client_does_not_authenticate_url_token_from_empty_response(monkeypatch) -> None:
    response = FakeResponse([])
    authenticated = []
    monkeypatch.setattr('src.backend.relay.client.get_messages.check_for_files', lambda *_args: None)

    load_message_batch(RelayQueue(),
                       cast(Gateway, cast(object, SimpleNamespace())),
                       cast(Session, cast(object, FakeSession(response))),
                       cast(OnionPublicKeyContact, cast(object, SimpleNamespace(onion_address='a' * 56))),
                       StrURLToken('token'),
                       cast(BufferKey, cast(object, SimpleNamespace())),
                       cast(OnionPublicKeyProfile, cast(object, SimpleNamespace(onion_address='p' * 56))),
                       on_url_token_authenticated=lambda: authenticated.append(True))

    _checks.assertEqual(authenticated, [])
    _checks.assertTrue(response.closed)


def test_client_does_not_authenticate_url_token_from_invalid_response(monkeypatch) -> None:
    response = FakeResponse([b'not-a-tfc-record'])
    authenticated = []
    monkeypatch.setattr('src.backend.relay.client.get_messages.check_for_files', lambda *_args: None)

    load_message_batch(RelayQueue(),
                       cast(Gateway, cast(object, SimpleNamespace())),
                       cast(Session, cast(object, FakeSession(response))),
                       cast(OnionPublicKeyContact, cast(object, SimpleNamespace(onion_address='a' * 56))),
                       StrURLToken('token'),
                       cast(BufferKey, cast(object, SimpleNamespace())),
                       cast(OnionPublicKeyProfile, cast(object, SimpleNamespace(onion_address='p' * 56))),
                       on_url_token_authenticated=lambda: authenticated.append(True))

    _checks.assertEqual(authenticated, [])
    _checks.assertTrue(response.closed)
