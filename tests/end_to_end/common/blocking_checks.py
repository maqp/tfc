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

import http.client
import time

from pathlib import Path

from src.backend.relay.delivery_receipt import FIRST_DELETE_TOKEN
from src.common.statics import BufferFileDir, BufferFileName, CryptoVarLength
from tests.end_to_end.common.e2e_settings import HTTP_PROBE_TIMEOUT_SECONDS, NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


def wait_for_profile_route(
        session : FunctionalitySession,
        address : str,
        *,
        online  : bool,
        ) -> None:
    """Require the actual profile service to be published or withdrawn by Relay."""
    deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
    while session.router.has_route(address) != online:
        session.check_workers()
        if time.monotonic() >= deadline:
            raise AssertionError('The profile service route did not match the requested online state')
        time.sleep(0.1)


def probe_token(
        port     : int,
        token    : str,
        endpoint : str,
        ) -> int:
    """Probe a real server without adding observer requests to its client-polling trace."""
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=HTTP_PROBE_TIMEOUT_SECONDS)
    try:
        connection.request('GET', f'/{token}/{endpoint}/{FIRST_DELETE_TOKEN.hex()}')
        response = connection.getresponse()
        size     = len(response.read())
        if response.status != 200:
            raise AssertionError('The token probe did not reach the live Relay endpoint')
        return size
    finally:
        connection.close()


def probe_profile_root(session: FunctionalitySession, address: str) -> bytes:
    """Validate the profile's public X448 key through its actual onion route."""
    connection = http.client.HTTPConnection('127.0.0.1', session.router.port, timeout=HTTP_PROBE_TIMEOUT_SECONDS)
    try:
        connection.request('GET', '/', headers={'Host': f'{address}.onion'})
        response = connection.getresponse()
        body     = response.read()
        if response.status != 200 or len(body) != 2 * CryptoVarLength.X448_PUBLIC_KEY:
            raise AssertionError('The profile root stopped advertising its public token key')
        public_key = bytes.fromhex(body.decode('ascii'))
        if len(public_key) != CryptoVarLength.X448_PUBLIC_KEY or not any(public_key):
            raise AssertionError('The public profile root returned an invalid token key')
        return body
    finally:
        connection.close()


def relay_buffer_files(working: Path) -> tuple[list[Path], list[Path]]:
    """List buffered message and file records that still need acknowledgement."""
    messages = list((working / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES).rglob(
        f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*'))
    files = list((working / BufferFileDir.RELAY_BUF_OUTGOING_FILES).rglob(
        f'{BufferFileName.RELAY_BUF_OUTGOING_FILE}.*'))
    return messages, files


def wait_for_relay_buffers(session      : FunctionalitySession,
                           side         : User,
                           *,
                           pending      : bool = True,
                           min_messages : int  = 1,
                           ) -> None:
    """Wait for a file and the required message packets, or for both Relay buffers to clear."""
    deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
    working  = session.working_dirs[side]
    while time.monotonic() < deadline:
        session.check_workers()
        messages, files = relay_buffer_files(working)
        messages_ready = len(messages) >= min_messages if pending else not messages
        if messages_ready and bool(files) == pending:
            return
        time.sleep(0.1)
    expected = f'at least {min_messages} message packets and a file' if pending else 'empty message and file buffers'
    raise AssertionError(f'{side}: Relay buffers did not reach the expected state: {expected}')


def deliver_file(session   : FunctionalitySession,
                 sender    : User,
                 peer      : User,
                 file_name : str,
                 ) -> None:
    """Deliver an attachment through the real picker and check its progress, bytes, and link."""
    run_action(session, peer, 'watch_incoming_file')
    check_id = session.send(peer, 'check_file', file_name=file_name)
    run_action(session, sender, 'send_file', file_name=file_name)
    session.wait_result(peer, check_id)
