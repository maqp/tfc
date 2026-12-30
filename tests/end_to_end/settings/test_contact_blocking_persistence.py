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

import json
import time
import unittest

from tests.end_to_end.common.e2e_settings import NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.blocking_checks import deliver_file, probe_token, wait_for_relay_buffers
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestContactBlockingPersistence(unittest.TestCase):
    """Keep saved blocking through full restart and profile service reconnection."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob with saved messages and file reception enabled."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_keep_contact_blocked_after_restart_and_reconnecting_profile(self) -> None:
        """Keep requests and queued traffic blocked across restart and reconnect until unblocking."""
        session    = self.session
        address    = json.loads((session.shared / 'alice.address.json').read_text(encoding='utf-8'))['address']
        trace_path = session.root / 'router.log'
        for recovery in ('restart', 'reconnect'):
            wait_for_relay_buffers(session, User.Bob, pending=False)
            if recovery == 'reconnect':
                # Use a fresh Relay acknowledgement history when checking reconnection.
                session.restart()
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'select_group_contact', which=peer)
            pending   = f'bob queued message across blocked {recovery}'
            file_name = f'bob-blocked-{recovery}.bin'
            run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
            run_action(session, User.Alice, 'check_restored_blocking')
            token_before = self.observe_blocked_relay(trace_start=trace_path.stat().st_size)
            run_action(session, User.Bob, 'send_message', text=pending)
            run_action(session, User.Bob, 'send_file', file_name=file_name)
            # The attachment and its key travel separately. Wait for the text and key packets before restarting.
            wait_for_relay_buffers(session, User.Bob, min_messages=2)
            trace_start = trace_path.stat().st_size
            if recovery == 'restart':
                session.restart()
                run_action(session, User.Bob, 'select_group_contact', which=User.Alice)
            else:
                run_action(session, User.Alice, 'set_profile_online', profile='main', online=False)
                self.wait_for_profile_route(address, online=False)
                run_action(session, User.Alice, 'check_restored_blocking')
                run_action(session, User.Alice, 'set_profile_online', profile='main', online=True)
                self.wait_for_profile_route(address, online=True)

            with self.subTest(recovery=recovery, blocked=True):
                run_action(session, User.Alice, 'check_restored_blocking')
                token_after = self.observe_blocked_relay(trace_start=trace_start)
                with session.router.lock:
                    port = session.router.routes[address]
                for token in (token_before, token_after):
                    for endpoint in ('messages', 'files'):
                        self.assertEqual(probe_token(port, token, endpoint), 0,
                                         'Restart or reconnect restored access for a blocked contact token')
                wait_for_relay_buffers(session, User.Bob, min_messages=2)
                run_action(session, User.Alice, 'check_message_absent', text=pending)
                run_action(session, User.Alice, 'check_file_cancelled', file_name=file_name)

            # Authenticate the current token after unblocking to distinguish refusal from a dead route.
            with self.subTest(recovery=recovery, blocked=False):
                run_action(session, User.Alice, 'watch_incoming_file')
                run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
                deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
                while not probe_token(port, token_after, 'messages'):
                    session.check_workers()
                    if time.monotonic() >= deadline:
                        self.fail('Explicit unblocking did not publish the current peer token')
                    time.sleep(0.1)
                run_action(session, User.Alice, 'check_saved_message', text=pending)
                run_action(session, User.Alice, 'check_file', file_name=file_name)
                for sender, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} fresh delivery after blocked {recovery}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
                    deliver_file(session, sender, peer, f'{sender}-after-blocked-{recovery}.bin')

    def observe_blocked_relay(
            self,
            *,
            trace_start : int,
            ) -> str:
        """Reject blocked-client attempts and return the token from fresh denied peer polling."""
        session = self.session

        alice = json.loads((session.shared / 'alice.address.json').read_text(encoding='utf-8'))['address']
        bob   = json.loads((session.shared / 'bob.address.json').read_text(encoding='utf-8'))['address']

        trace_path = session.root / 'router.log'
        with trace_path.open(encoding='utf-8') as trace:
            trace.seek(trace_start)
            previous_lines = len(trace.read().splitlines())

        started  = time.monotonic()
        deadline = started + 30
        while time.monotonic() < deadline:
            session.check_workers()
            with trace_path.open(encoding='utf-8') as trace:
                trace.seek(trace_start)
                lines = trace.read().splitlines()

            messages = 0
            files    = 0
            token    = ''
            for index, line in enumerate(lines):
                fields = line.split()
                if len(fields) < 3:
                    continue
                if fields[0] in ('get', 'miss', 'fail', 'closed') and fields[1] == bob[:8]:
                    self.fail('Restart or reconnect started the blocked contact client')
                if len(fields) != 5 or fields[:2] != ['get', alice[:8]]:
                    continue
                path = fields[2].rsplit('/', 1)[0]
                if not path.endswith(('/messages', '/files')):
                    continue
                if fields[3:] != ['200', '0']:
                    self.fail('Restart or reconnect published a usable token for the blocked contact')
                if index >= previous_lines:
                    messages += int(path.endswith('/messages'))
                    files    += int(path.endswith('/files'))
                    token = path.split('/')[1]
            if messages >= 3 and files >= 3 and time.monotonic() - started >= 3:
                return token
            time.sleep(0.1)
        self.fail('The live peer made no fresh denied message or file requests after restart or reconnect')

    def wait_for_profile_route(
            self,
            address : str,
            *,
            online  : bool,
            ) -> None:
        """Require actual service withdrawal/publication alongside the profile menu confirmation."""
        session  = self.session
        deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        while session.router.has_route(address) != online:
            session.check_workers()
            if time.monotonic() >= deadline:
                self.fail('The profile service route did not match the requested online state')
            time.sleep(0.1)


if __name__ == '__main__':
    unittest.main()
