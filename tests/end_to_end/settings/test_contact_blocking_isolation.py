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
import unittest

from tests.end_to_end.common.blocking_checks import deliver_file, probe_profile_root, probe_token, wait_for_relay_buffers
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestContactBlockingIsolation(unittest.TestCase):
    """Keep Alice's profile and two unrelated contacts online while Bob stays blocked."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable logged messages and attachments on Alice's three routes."""
        self.session = load_test_users(self)
        for peer in (User.Bob, User.Chuck, User.David):
            for side, recipient in ((User.Alice, peer), (peer, User.Alice)):
                run_action(self.session, side, 'select_group_contact', which=recipient)
                run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_block_one_contact_and_keep_other_contacts_and_profile_online(self) -> None:
        """Keep real message/file traffic and the public profile root available without reviving Bob's blocked route."""
        session  = self.session
        addresses = {side: json.loads((session.shared / f'{side}.address.json').read_text(encoding='utf-8'))['address']
                    for side in session.sides}
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        for sender, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} contact-isolation baseline'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, peer, 'check_saved_message', text=text)
        root_before = probe_profile_root(session, addresses[User.Alice])
        trace_path  = session.root / 'router.log'

        # Match the original pair's token across both servers without exposing its value.
        observed: dict[User, set[str]] = {User.Alice: set(), User.Bob: set()}
        for line in trace_path.read_text(encoding='utf-8').splitlines():
            fields = line.split()
            if (len(fields) != 5 or fields[0] != 'get' or fields[3] != '200' or int(fields[4]) == 0
                    or '/messages/' not in fields[2]):
                continue
            for side in observed:
                if fields[1] == addresses[side][:8]:
                    observed[side].add(fields[2].split('/')[1])
        matching = observed[User.Alice] & observed[User.Bob]
        self.assertEqual(len(matching), 1, 'Alice/Bob had no unique authenticated route')
        token = next(iter(matching))
        with session.router.lock:
            port = session.router.routes[addresses[User.Alice]]
        self.assertGreater(probe_token(port, token, 'messages'), 0,
                           'The peer token must work before blocking')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        trace_start = trace_path.stat().st_size
        pending     = 'bob queued while Chuck and David remain available'
        file_name   = 'bob-isolated-by-contact-blocking.bin'
        run_action(session, User.Bob, 'send_message', text=pending)
        run_action(session, User.Bob, 'send_file', file_name=file_name)
        wait_for_relay_buffers(session, User.Bob)

        for peer in (User.Chuck, User.David):
            for side, recipient in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, side, 'select_group_contact', which=recipient)
            run_action(session, User.Alice, 'check_unrelated_blocking', which=peer, enabled=True)
            for sender, receiver in ((User.Alice, peer), (peer, User.Alice)):
                with self.subTest(unrelated_contact=peer, sender=sender):
                    text = f'{sender} to {receiver} while Bob is blocked'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                    deliver_file(session, sender, receiver, f'{sender}-to-{receiver}-while-bob-blocked.bin')
            run_action(session, User.Alice, 'check_unrelated_blocking', which=peer, enabled=True)
        with self.subTest(blocked_profile_root='online'):
            self.assertTrue(probe_profile_root(session, addresses[User.Alice]) == root_before,
                            'Blocking changed or hid the public profile root')
            for endpoint in ('messages', 'files'):
                self.assertEqual(probe_token(port, token, endpoint), 0, 'The blocked peer retained server access')

        with trace_path.open(encoding='utf-8') as trace:
            trace.seek(trace_start)
            requests = [line.split() for line in trace.read().splitlines()]
        fetched: dict[User, set[str]] = {peer: set() for peer in (User.Chuck, User.David)}
        for fields in requests:
            if len(fields) < 3:
                continue
            path = fields[2].rsplit('/', 1)[0]
            if (fields[0] in ('get', 'miss', 'fail', 'closed') and fields[1] == addresses[User.Bob][:8]
                    and path.startswith('/' + token + '/')):
                self.fail('The blocked Alice/Bob client restarted while other contacts were active')
            if len(fields) != 5 or fields[0] != 'get' or fields[3] != '200' or int(fields[4]) == 0:
                continue
            for peer in fetched:
                if fields[1] == addresses[peer][:8]:
                    for endpoint in ('messages', 'files'):
                        if path.endswith('/' + endpoint):
                            fetched[peer].add(endpoint)
        for peer, endpoints in fetched.items():
            self.assertTrue(endpoints == {'messages', 'files'}, f'The unrelated {peer} client did not fetch real traffic')
        wait_for_relay_buffers(session, User.Bob)
        run_action(session, User.Alice, 'check_message_absent', text=pending)
        run_action(session, User.Alice, 'check_file_cancelled', file_name=file_name)

        run_action(session, User.Alice, 'check_restored_blocking')
        run_action(session, User.Alice, 'watch_incoming_file')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        run_action(session, User.Alice, 'check_saved_message', text=pending)
        run_action(session, User.Alice, 'check_file', file_name=file_name)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        for sender, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} after contact-isolation unblock'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
        for peer in (User.Chuck, User.David):
            for side, recipient in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, side, 'select_group_contact', which=recipient)
            run_action(session, User.Alice, 'check_unrelated_blocking', which=peer, enabled=False)
            text = f'{peer} remains available after Bob is unblocked'
            run_action(session, peer, 'send_message', text=text)
            run_action(session, User.Alice, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
