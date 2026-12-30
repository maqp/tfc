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
from tests.end_to_end.common.blocking_checks import deliver_file
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestRelayGroupContactAddition(unittest.TestCase):
    """Discover unknown members in Alice's Work profile and complete their contact exchanges."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and let Bob advertise Chuck/David to Alice's separate Work account."""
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

    def test_add_unknown_group_member_as_contact_from_relay_menu(self) -> None:
        """Create one owned request per member, verify typed input against it, and deliver with fresh keys."""
        session     = self.session
        trace_path  = session.root / 'router.log'
        trace_start = trace_path.stat().st_size
        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
        for gesture in ('right', 'left'):
            for peer in (User.Chuck, User.David):
                try:
                    run_action(session, User.Alice, 'exercise_relay_group_menu', profile='work', which=peer, method=gesture)
                except AssertionError as error:
                    error.add_note(f'While opening the Relay menu for {peer} with a {gesture} click.')
                    raise
        for peer in (User.Chuck, User.David):
            try:
                self.add_and_check_work_contact(peer)
            except AssertionError as error:
                error.add_note(f'While exchanging keys or checking delivery with {peer}.')
                raise

        with trace_path.open(encoding='utf-8') as trace:
            trace.seek(trace_start)
            requests = trace.read().splitlines()
        group_id = json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8'))['id']
        bob      = json.loads((session.shared / 'bob.address.json').read_text(encoding='utf-8'))['address']
        self.assertTrue(any(line.startswith(f'get {bob[:8]} ') and f'/group_member_list/{group_id} 200 ' in line
                            for line in requests), 'Relay did not fetch Bob\'s real group membership')

    def add_and_check_work_contact(self, peer: User) -> None:
        """Exchange Work keys, verify deliveries, and confirm the Main friendship."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=peer, value='compare')
        peer_id  = session.send(peer, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(peer, peer_id)
        run_action(session, User.Alice, 'check_contact_comparison_cleared', profile='work', which=peer)

        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=peer)
        run_action(session, peer, 'select_navigation_contact', profile='main', which=User.Alice, method='work')
        for side in (User.Alice, peer):
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
        for sender, receiver in ((User.Alice, peer), (peer, User.Alice)):
            text = f'{sender} to {receiver} after Work contact addition from Relay'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
            for side in (User.Alice, peer):
                run_action(session, side, 'check_saved_message', text=text)
            deliver_file(session, sender, receiver, f'{sender}-{receiver}-after-relay-contact-addition.bin')

        for side, target in ((User.Alice, peer), (peer, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=target)
        for sender, receiver in ((User.Alice, peer), (peer, User.Alice)):
            text = f'{sender} Main friendship with {receiver} after Work contact addition'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
