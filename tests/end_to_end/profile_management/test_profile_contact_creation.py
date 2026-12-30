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

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestProfileContactCreation(unittest.TestCase):
    """Create a profile inside contact setup and complete its real hybrid exchange."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select their original Main contacts."""
        self.session = load_test_users(self)
        for side, peer in PEERS.items():
            run_action(self.session, side, 'select_group_contact', which=peer)

    def test_correct_oversized_profile_and_contact_details_then_chat_on_the_new_profile(self) -> None:
        """Create the intended profile and contact while retaining each original Main contact."""
        session = self.session
        run_action(session, User.Alice, 'create_profile_from_contact', method='oversized-pastes')
        run_action(session, User.Bob, 'create_bob_profile')

        alice_id = session.send(User.Alice, 'start_dedicated_contact', method='oversized-pastes')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        for side in session.sides:
            peers = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_profile_contacts', profile='main', peers=peers)
        for profile in ('private', 'main'):
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'select_history_contact', which=profile)
                peers = [PEERS[side]] if profile == 'private' else [peer for peer in session.sides if peer != side]
                run_action(session, side, 'check_profile_contacts', profile=profile, peers=peers)
            if profile == 'private':
                run_action(session, User.Alice, 'check_contact_nickname', nick='Private Bob')
            for sender in (User.Alice, User.Bob):
                with self.subTest(profile=profile, sender=sender):
                    text = f'{sender} {profile} message after creating a profile during contact setup'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)

        for sender in (User.Chuck, User.David):
            with self.subTest(original_route=sender):
                run_action(session, sender, 'send_message', text=f'{sender} original friendship after new profile')
                run_action(session, PEERS[sender], 'check_message',
                           text=f'{sender} original friendship after new profile', direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
