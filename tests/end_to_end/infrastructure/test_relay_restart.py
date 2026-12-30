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

import os
import socket
import time
import unittest

from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from src.backend.relay.delivery_receipt import verify_delivery_response
from src.common.statics import BufferFileDir, BufferFileName, DatagramHeader, ProgramID
from tests.end_to_end.common.e2e_settings import NETWORK_RECOVERY_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestRelayRestart(unittest.TestCase):
    """Recover a serving Relay using the existing Source and Destination programs."""

    session: FunctionalitySession

    def start_session(self, transport: str) -> None:
        """Open two saved users and prove their initial message route works."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_RELAY_RESTART': transport}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
        self.deliver_message('Relay is serving before the crash')

    def test_restart_serving_relay_after_delivery_before_acknowledgement(self) -> None:
        """Preserve the delivered batch through a crash while the peer keeps its acknowledgement."""
        self.start_session('loopback')
        session = self.session
        router  = session.router
        sender  = read_record(session.shared / 'alice.address.json')
        assert sender is not None

        address = sender['address']

        buffer_dir = session.working_dirs[User.Alice] / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
        pattern    = f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*'
        self.wait_for(lambda: not any(buffer_dir.rglob(pattern)), 'The initial greeting was not acknowledged')

        held_tokens: set[str] = set()
        dropped = 0

        def observe_batch(onion : str,
                          path  : str,
                          body  : bytes,
                          ) -> bytes:
            """Remember the token from the intact response that carries the new message."""
            if onion == address and '/messages/' in path and body.startswith(DatagramHeader.MESSAGE):
                with router.lock:
                    if not held_tokens:
                        _, receipt = verify_delivery_response(body)
                        held_tokens.add(receipt.hex())
            return body

        def drop_acknowledgement(onion: str, path: str) -> bool:
            """Drop only acknowledgements for the batch that Bob has downloaded."""
            nonlocal dropped
            if onion == address and '/messages/' in path:
                with router.lock:
                    if path.rpartition('/')[2] in held_tokens:
                        dropped += 1
                        return True
            return False

        def dropped_acknowledgements() -> int:
            """Read the blocked acknowledgement count across router threads."""
            with router.lock:
                return dropped

        router.filter_response = observe_batch
        router.drop_request    = drop_acknowledgement
        message = 'One copy after the serving Relay crashes'
        self.deliver_message(message)
        self.wait_for(lambda: dropped_acknowledgements() > 0, 'Bob did not try to acknowledge its delivered message')

        outgoing = list(buffer_dir.rglob(pattern))
        self.assertEqual(len(outgoing), 1)
        pending    = outgoing[0].parent / f'{ProgramID.RP}_pending_messages'
        ciphertext = {path: path.read_bytes() for path in (*outgoing, pending)}
        with router.lock:
            old_port = router.routes[address]

        run_action(session, User.Alice, 'crash_serving_relay')
        self.wait_for(lambda: self.port_closed(old_port), 'The old Relay HTTP server was still listening')
        router.interrupt_route(address)
        self.assert_buffer_unchanged(ciphertext)

        self.restore_serving_relay()
        self.assertTrue(router.has_route(address))
        before_retry = dropped_acknowledgements()
        self.wait_for(lambda: dropped_acknowledgements() > before_retry,
                      'Bob did not retry its acknowledgement on the restored route')
        self.assert_buffer_unchanged(ciphertext)
        run_action(session, User.Bob, 'check_message', text=message, direction=MsgDir.Incoming)

        router.drop_request    = None
        router.filter_response = None
        self.wait_for(lambda: not outgoing[0].exists(),
                      'The restored Relay did not clear the acknowledged batch')
        self.deliver_message('A fresh message after the Relay restart')
        run_action(session, User.Bob, 'check_message', text=message, direction=MsgDir.Incoming)

    def test_republish_onion_service_and_deliver_queued_message_after_tor_stops(self) -> None:
        """Restart the Relay and Tor and fetch a message queued during the real outage."""
        self.start_session('tor')
        session = self.session
        run_action(session, User.Alice, 'crash_serving_relay')

        waiting = 'Bob queued this while Alice Tor was stopped'
        run_action(session, User.Bob, 'send_message', text=waiting)
        buffer_dir = session.working_dirs[User.Bob] / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
        pattern    = f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*'
        self.wait_for(lambda: any(buffer_dir.rglob(pattern)), 'Bob did not buffer the message during the Tor outage')
        run_action(session, User.Alice, 'check_message_absent', text=waiting)

        self.restore_serving_relay()
        run_action(session, User.Alice, 'check_message', text=waiting, direction=MsgDir.Incoming)
        self.deliver_message('Fresh traffic through the republished onion service')
        run_action(session, User.Alice, 'check_message', text=waiting, direction=MsgDir.Incoming)

    def restore_serving_relay(self) -> None:
        """Start the new Relay and resend setup through the ordinary Transmitter dialog."""
        run_action(self.session, User.Alice, 'restart_serving_relay')
        run_action(self.session, User.Alice, 'resend_relay_setup_with_password_policy', enabled=True)
        run_action(self.session, User.Alice, 'check_restarted_relay')

    def deliver_message(self, message: str) -> None:
        """Send from Alice and require exactly one incoming copy in Bob's conversation."""
        run_action(self.session, User.Alice, 'send_message', text=message)
        run_action(self.session, User.Bob, 'check_message', text=message, direction=MsgDir.Incoming)

    def wait_for(self, condition: Callable[[], bool], failure: str) -> None:
        """Poll an observable delivery or process boundary and surface worker errors."""
        deadline = time.monotonic() + NETWORK_RECOVERY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            self.session.check_workers()
            if condition():
                return
            time.sleep(0.1)
        self.fail(failure)

    def assert_buffer_unchanged(self, ciphertext: dict[Path, bytes]) -> None:
        """Verify the unacknowledged encrypted batch and its datagram survived intact."""
        for path, contents in ciphertext.items():
            self.assertEqual(path.read_bytes(), contents, 'Unacknowledged Relay ciphertext changed')

    @staticmethod
    def port_closed(port: int) -> bool:
        """Probe the old loopback server port without altering route publication."""
        with socket.socket() as probe:
            return probe.connect_ex(('127.0.0.1', port)) != 0


if __name__ == '__main__':
    unittest.main()
