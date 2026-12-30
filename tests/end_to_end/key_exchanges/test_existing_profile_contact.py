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


class TestExistingProfileContact(unittest.TestCase):
    """Add Bob's extra account alongside Alice's existing Main contacts without allocating another profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob independently and give Bob a new real Work account."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        run_action(self.session, User.Bob, 'create_navigation_profile', text='Work')
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'check_contact_profiles', method='before')

    def test_add_contact_to_existing_profile(self) -> None:
        """Explicitly choose existing profiles, exchange fresh keys, and retain old and new routes after restart."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='main', which=User.Bob, method='work')
        bob_id   = session.send(User.Bob, 'add_peer_contact', profile='work', which=User.Alice)
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        self.check_routes('after contact addition')
        run_action(session, User.Bob, 'select_navigation_contact', profile='work', which=User.Alice)
        run_action(session, User.Bob, 'check_profile_contacts', profile='work', peers=[User.Alice])
        session.restart()
        self.check_routes('after restart')

    def check_routes(self, phase: str) -> None:
        """Keep the original profile identities, Receiver UIDs, and both working Alice/Bob friendships."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'check_contact_profiles', method='after')
        for profile in ('main', 'work'):
            run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob,
                       method='work' if profile == 'work' else '')
            run_action(session, User.Bob, 'select_navigation_contact', profile=profile, which=User.Alice)
            for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                text = f'{sender} uses Bob {profile} {phase}'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice)
        run_action(session, User.Bob, 'check_profile_contacts', profile='main', peers=[User.Alice, User.Chuck, User.David])


if __name__ == '__main__':
    unittest.main()
