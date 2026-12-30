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

from tests.end_to_end.common.blocking_checks import deliver_file, probe_profile_root, probe_token, wait_for_relay_buffers
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestBlockedPeerAccess(unittest.TestCase):
    """Deny formerly valid peer tokens while the profile stays online with queued ciphertext."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob with saved history and both incoming file routes enabled."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_stop_blocked_contact_from_downloading_messages_and_files(self) -> None:
        """Revoke both protected endpoints on each server and release retained data only after unblocking."""
        session  = self.session
        addresses = {side: json.loads((session.shared / f'{side}.address.json').read_text(encoding='utf-8'))['address']
                    for side in session.sides}
        trace_path = session.root / 'router.log'
        for owner, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            baseline = f'{owner} server-access baseline'
            run_action(session, owner, 'send_message', text=baseline)
            run_action(session, peer, 'check_saved_message', text=baseline)
            root_before = probe_profile_root(session, addresses[owner])
            token       = ''
            for line in trace_path.read_text(encoding='utf-8').splitlines():
                fields = line.split()
                if (len(fields) == 5 and fields[:2] == ['get', addresses[owner][:8]]
                        and '/messages/' in fields[2] and fields[3] == '200' and int(fields[4]) > 0):
                    token = fields[2].split('/')[1]
            self.assertTrue(token, 'The peer had no authenticated server route before blocking')
            with session.router.lock:
                port = session.router.routes[addresses[owner]]
            self.assertGreater(probe_token(port, token, 'messages'), 0,
                               'The observed token was not authenticated before blocking')

            held      = f'{owner} retained message denied to blocked peer'
            file_name = f'{owner}-retained-for-blocked-peer.bin'
            run_action(session, peer, 'watch_incoming_file')
            session.router.set_outage(True)
            run_action(session, owner, 'send_message', text=held)
            run_action(session, owner, 'send_file', file_name=file_name)
            wait_for_relay_buffers(session, owner)
            run_action(session, owner, 'change_contact_blocking', method='menu', enabled=True, value='apply')
            trace_start = trace_path.stat().st_size
            session.router.set_outage(False)

            started  = time.monotonic()
            deadline = started + 30
            while True:
                session.check_workers()
                with trace_path.open(encoding='utf-8') as trace:
                    trace.seek(trace_start)
                    requests = [line.split() for line in trace.read().splitlines()]

                messages = 0
                files    = 0
                for fields in requests:
                    if len(fields) != 5 or fields[:2] != ['get', addresses[owner][:8]]:
                        continue
                    path = fields[2].rsplit('/', 1)[0]
                    if not path.startswith('/' + token + '/') or not path.endswith(('/messages', '/files')):
                        continue
                    self.assertTrue(fields[3:] == ['200', '0'], 'The peer downloaded through a revoked token')
                    messages += int(path.endswith('/messages'))
                    files    += int(path.endswith('/files'))
                if messages >= 3 and files >= 3 and time.monotonic() - started >= 3:
                    break
                if time.monotonic() >= deadline:
                    self.fail('The live peer did not keep polling both denied endpoints')
                time.sleep(0.1)
            for endpoint in ('messages', 'files'):
                with self.subTest(owner=owner, blocked_endpoint=endpoint):
                    self.assertEqual(probe_token(port, token, endpoint), 0,
                                     'The blocked peer retained protected server access')
            self.assertTrue(probe_profile_root(session, addresses[owner]) == root_before,
                            'Blocking changed or hid the public profile root')
            wait_for_relay_buffers(session, owner)
            run_action(session, peer, 'check_message_absent', text=held)
            run_action(session, peer, 'check_file_cancelled', file_name=file_name)

            run_action(session, owner, 'change_contact_blocking', method='menu', enabled=False, value='apply')
            run_action(session, peer, 'check_saved_message', text=held)
            run_action(session, peer, 'check_file', file_name=file_name)
            self.assertGreater(probe_token(port, token, 'messages'), 0,
                               'Explicit unblocking did not restore token authentication')
            for sender, receiver in ((owner, peer), (peer, owner)):
                text = f'{sender} after {owner} server access restored'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                deliver_file(session, sender, receiver, f'{sender}-after-{owner}-server-unblock.bin')


if __name__ == '__main__':
    unittest.main()
