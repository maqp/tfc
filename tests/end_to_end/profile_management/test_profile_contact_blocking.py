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


class TestProfileContactBlocking(unittest.TestCase):
    """Block one route to Bob while his other route and an unrelated contact stay usable."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob/Chuck and add the original Bob account to Alice's Work profile."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        session = self.session
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

    def test_block_contact_in_one_profile_and_keep_other_profile_working(self) -> None:
        """Revoke only Main/Bob's Relay access and release queued traffic after explicit unblocking."""
        session = self.session

        def select_route(profile_name: str, peer_name: User) -> None:
            """Select both ends of the original full profile/contact pair."""
            run_action(session, User.Alice, 'select_navigation_contact', profile=profile_name, which=peer_name)
            run_action(session, peer_name, 'select_navigation_contact', profile='main', which=User.Alice,
                       method='work' if profile_name == 'work' else '')

        def exchange_route(profile_name : str,
                           peer_name    : User,
                           stage        : str,
                           ) -> None:
            """Deliver fresh bidirectional messages and byte-checked files through the selected route."""
            select_route(profile_name, peer_name)
            for route_sender, route_recipient in ((User.Alice, peer_name), (peer_name, User.Alice)):
                route_text = f'{route_sender} to {route_recipient} via {profile_name} {stage}'
                run_action(session, route_sender, 'send_message', text=route_text)
                run_action(session, route_recipient, 'check_message', text=route_text, direction=MsgDir.Incoming)
                run_action(session, route_recipient, 'check_saved_message', text=route_text)
                deliver_file(session, route_sender, route_recipient,
                             f'{route_sender}-{peer_name}-{profile_name}-{stage}.bin')

        for profile, peer in (('main', User.Bob), ('work', User.Bob), ('main', User.Chuck)):
            select_route(profile, peer)
            for side in (User.Alice, peer):
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
            for sender, recipient in ((User.Alice, peer), (peer, User.Alice)):
                text = f'{sender} to {recipient} via {profile} before profile blocking'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

        main = json.loads((session.shared / 'alice.address.json').read_text(encoding='utf-8'))['address']
        work = json.loads((session.shared / 'alice.ordering_Work.json').read_text(encoding='utf-8'))['address']
        bob  = json.loads((session.shared / 'bob.address.json').read_text(encoding='utf-8'))['address']

        root_before = probe_profile_root(session, main)
        self.assertTrue(probe_profile_root(session, work) != root_before,
                        'The two local profiles shared a public URL-token key')
        trace_path = session.root / 'router.log'

        observed: dict[str, set[str]] = {'main': set(), 'work': set(), User.Bob: set()}
        for line in trace_path.read_text(encoding='utf-8').splitlines():
            fields = line.split()
            if (len(fields) != 5 or fields[0] != 'get' or fields[3] != '200' or int(fields[4]) == 0
                    or fields[2].split('/')[2:3] != ['messages']):
                continue
            for profile, address in (('main', main), ('work', work), (User.Bob, bob)):
                if fields[1] == address[:8]:
                    observed[profile].add(fields[2].split('/')[1])

        # Main also serves Chuck. A shared token seen at both ends identifies Bob's actual route.
        tokens: dict[str, str] = {}
        for profile in ('main', 'work'):
            matching = observed[profile] & observed[User.Bob]
            self.assertEqual(len(matching), 1, 'The peer had no unique authenticated route to this profile')
            tokens[profile] = next(iter(matching))
        self.assertTrue(tokens['main'] != tokens['work'],
                        'The shared peer did not have distinct authenticated routes to both profiles')
        with session.router.lock:
            main_port = session.router.routes[main]
            work_port = session.router.routes[work]
        for port, token, other_token in ((main_port, tokens['main'], tokens['work']),
                                          (work_port, tokens['work'], tokens['main'])):
            self.assertGreater(probe_token(port, token, 'messages'), 0,
                               'The original profile token was not authenticated before blocking')
            self.assertEqual(probe_token(port, other_token, 'messages'), 0,
                             'A sibling profile token opened the wrong profile route')

        select_route('main', User.Bob)
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        run_action(session, User.Alice, 'check_profile_blocking_isolation', which=User.Chuck, enabled=True)
        trace_start = trace_path.stat().st_size
        pending     = 'Bob Main message held while Work Bob remains available'
        file_name   = 'bob-main-held-while-work-is-available.bin'
        run_action(session, User.Bob, 'send_message', text=pending)
        run_action(session, User.Bob, 'send_file', file_name=file_name)
        wait_for_relay_buffers(session, User.Bob)

        for profile, peer in (('work', User.Bob), ('main', User.Chuck)):
            with self.subTest(available_profile=profile, peer=peer):
                exchange_route(profile, peer, 'while-main-bob-blocked')
                run_action(session, User.Alice, 'check_profile_blocking_isolation', which=User.Chuck, enabled=True)
                run_action(session, User.Alice, 'check_message_absent', text=pending)
                run_action(session, User.Alice, 'check_file_cancelled', file_name=file_name)
        self.assertTrue(probe_profile_root(session, main) == root_before,
                        "Blocking one route changed or hid Main's public root")
        for endpoint in ('messages', 'files'):
            self.assertEqual(probe_token(main_port, tokens['main'], endpoint), 0,
                             'The blocked profile route retained protected endpoint access')
        self.assertGreater(probe_token(work_port, tokens['work'], 'messages'), 0,
                           "Blocking Main revoked the shared peer's Work token")

        with trace_path.open(encoding='utf-8') as trace:
            trace.seek(trace_start)
            requests = [line.split() for line in trace.read().splitlines()]

        denied_messages = 0
        denied_files    = 0
        work_messages   = False
        work_files      = False
        for fields in requests:
            if len(fields) < 3:
                continue
            path      = fields[2].rstrip('/')
            endpoints = path.split('/')[2:3]
            if (fields[0] in ('get', 'miss', 'fail', 'closed') and fields[1] == bob[:8]
                    and path.startswith('/' + tokens['main'] + '/')):
                self.fail('The blocked Main client fetched from Bob while the Work client remained active')
            if len(fields) != 5 or fields[0] != 'get':
                continue
            if fields[1] == main[:8] and path.startswith('/' + tokens['main'] + '/'):
                self.assertTrue(fields[3:] == ['200', '0'], 'Main republished the blocked peer token')
                denied_messages += int(endpoints == ['messages'])
                denied_files    += int(endpoints == ['files'])
            if (fields[1] == bob[:8] and path.startswith('/' + tokens['work'] + '/')
                    and fields[3] == '200' and int(fields[4]) > 0):
                work_messages |= endpoints == ['messages']
                work_files    |= endpoints == ['files']
        self.assertGreaterEqual(denied_messages, 3, 'The peer did not keep polling the denied Main message route')
        self.assertGreaterEqual(denied_files, 3, 'The peer did not keep polling the denied Main file route')
        self.assertTrue(work_messages and work_files, 'The independent Work client did not fetch real traffic')
        wait_for_relay_buffers(session, User.Bob)

        run_action(session, User.Alice, 'check_restored_blocking')
        run_action(session, User.Alice, 'check_profile_blocking_isolation', which=User.Chuck, enabled=True)
        run_action(session, User.Alice, 'check_message_absent', text=pending)
        run_action(session, User.Alice, 'check_file_cancelled', file_name=file_name)
        run_action(session, User.Alice, 'watch_incoming_file')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        run_action(session, User.Alice, 'check_saved_message', text=pending)
        run_action(session, User.Alice, 'check_file', file_name=file_name)
        for profile, peer in (('main', User.Bob), ('work', User.Bob), ('main', User.Chuck)):
            with self.subTest(restored_profile=profile, peer=peer):
                exchange_route(profile, peer, 'after-main-bob-unblocked')
                run_action(session, User.Alice, 'check_profile_blocking_isolation', which=User.Chuck, enabled=False)


if __name__ == '__main__':
    unittest.main()
