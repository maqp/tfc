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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestMultipleContacts(unittest.TestCase):
    """Add three different peers consecutively to the same fresh profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create Bob's empty Work profile."""
        self.session = load_test_users(self)
        run_action(self.session, User.Bob, 'create_navigation_profile', text='Work')
        for side in self.session.sides:
            run_action(self.session, side, 'check_contact_profiles', method='before')

    def test_add_multiple_contacts_without_reusing_previous_address_input(self) -> None:
        """Require empty forms, exact new identities, and independent working routes after repeated additions."""
        session = self.session
        for peer in (User.Alice, User.Chuck, User.David):
            with self.subTest(new_contact=peer):
                bob_id  = session.send(User.Bob, 'add_peer_contact', profile='work', which=peer)
                peer_id = session.send(peer, 'add_peer_contact', profile='main', which=User.Bob, method='work')
                session.wait_result(User.Bob, bob_id)
                session.wait_result(peer, peer_id)
                self.check_messages(peer, 'after addition')
        run_action(session, User.Bob, 'check_profile_contacts', profile='work', peers=[User.Alice, User.Chuck, User.David])
        session.restart()
        for peer in (User.Alice, User.Chuck, User.David):
            with self.subTest(restored_contact=peer):
                self.check_messages(peer, 'after restart')
        for side in session.sides:
            run_action(session, side, 'check_contact_profiles', method='after')
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice)
        run_action(session, User.Bob, 'check_profile_contacts', profile='main', peers=[User.Alice, User.Chuck, User.David])

    def check_messages(self,
                       peer  : User,
                       phase : str,
                       ) -> None:
        """Select each Work contact and check that both Receivers get their messages."""
        session = self.session
        run_action(session, User.Bob, 'select_navigation_contact', profile='work', which=peer)
        run_action(session, peer, 'select_navigation_contact', profile='main', which=User.Bob, method='work')
        for sender, recipient in ((User.Bob, peer), (peer, User.Bob)):
            text = f'{sender} to {recipient} after repeated contact input {phase}'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
