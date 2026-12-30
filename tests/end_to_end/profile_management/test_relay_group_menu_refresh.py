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

from src.common.statics import FieldLength
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestRelayGroupMenuRefresh(unittest.TestCase):
    """Keep an unknown member's Add menu usable while real membership fetches finish."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and expose unknown members only to Alice's Work profile."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_expanded_group', name='Friends', members=[User.Alice],
                   member_profiles={User.Alice: 'work'})
        run_action(session, User.Bob, 'edit_group', members=[User.Alice, User.Chuck, User.David],
                   member_profiles={User.Alice: 'work'})

        # Receiver adds these setup notices to the history checked by the menu probe.
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Alice, 'check_receiver_group_notice', text='Bob joined the group.')
        for peer in (User.Chuck, User.David):
            address = json.loads((session.shared / f'{peer}.address.json').read_text(encoding='utf-8'))['address']
            run_action(session, User.Alice, 'check_receiver_group_notice',
                       text=f'Bob added {address[:FieldLength.ONION_ADDRESS_TRUNC]} to the group.')
        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)

    def test_keep_add_contact_menu_open_while_relay_refreshes_group_members(self) -> None:
        """Retain the exact popup/action across refresh completion, then dismiss, reopen, and select it."""
        session  = self.session
        group_id = json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8'))['id']
        bob      = json.loads((session.shared / 'bob.address.json').read_text(encoding='utf-8'))['address']
        for gesture in ('right', 'left'):
            for peer in (User.Chuck, User.David):
                with self.subTest(gesture=gesture, member=peer):
                    trace_path  = session.root / 'router.log'
                    trace_start = trace_path.stat().st_size
                    run_action(session, User.Alice, 'exercise_relay_group_menu', profile='work', which=peer,
                               method=gesture, value='refresh')
                    with trace_path.open(encoding='utf-8') as trace:
                        trace.seek(trace_start)
                        requests = trace.read().splitlines()

                    fetched = sum(line.startswith(f'get {bob[:8]} ') and f'/group_member_list/{group_id} 200 ' in line
                                  for line in requests)
                    self.assertGreaterEqual(fetched, 2, 'The menu check did not fetch membership before and during use')
        run_action(session, User.Alice, 'check_group_membership', profile='work', name='Friends', members=[User.Bob])
        for peer in (User.Bob, User.Chuck, User.David):
            for side, recipient in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, side, 'select_navigation_contact', profile='main', which=recipient)
            for sender, receiver in ((User.Alice, peer), (peer, User.Alice)):
                text = f'{sender} Main route to {receiver} after Work menu refresh'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_the_list_distinguishes_local_members_from_a_peers_claims_in_another_profile(self) -> None:
        """Show mutual, one-way, and missing claims without adding remote members to the Work group."""
        run_action(self.session, User.Alice, 'inspect_relay_group_views', profile='work', members=[User.Bob],
                   which=User.Bob, value='incomplete')
        run_action(self.session, User.Alice, 'check_group_membership', profile='work', name='Friends', members=[User.Bob])


if __name__ == '__main__':
    unittest.main()
