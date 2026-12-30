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
from tests.end_to_end.common.statics import User


class TestProfileMessageDeletionPolicy(unittest.TestCase):
    """Choose independently whether to honor the same contact's requests in two profiles."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Add Bob's original account to Alice's Work profile as well as Main."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        session = self.session
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

    def test_keep_the_same_contacts_message_in_one_profile_and_delete_it_in_the_other(self) -> None:
        """Keep Bob's Main message and delete his Work message using independent contact choices."""
        session = self.session
        for profile, respect in (('main', False), ('work', True)):
            run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=User.Bob)
            run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice,
                       method='work' if profile == 'work' else '')
            for side in session.sides:
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, User.Alice, 'save_deletion_policy', enabled=respect)
        for profile, respect in (('work', True), ('main', False)):
            with self.subTest(profile=profile):
                original = f'bob original for {profile} deletion choice'
                reply    = f'alice reply for {profile} deletion choice'
                probe    = f'bob follow-up for {profile} deletion choice'
                run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=User.Bob)
                run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice,
                           method='work' if profile == 'work' else '')
                for sender, text in ((User.Bob, original), (User.Alice, reply)):
                    run_action(session, sender, 'send_message', text=text)
                    for side in session.sides:
                        run_action(session, side, 'check_saved_message', text=text)
                run_action(session, User.Bob, 'delete_message', text=original)
                run_action(session, User.Bob, 'send_message', text=probe)
                for side in session.sides:
                    run_action(session, side, 'check_saved_message', text=probe)
                run_action(session, User.Bob, 'check_deleted_message', which=User.Bob, missing=original, order=[reply, probe])
                action = 'check_deleted_message' if respect else 'check_retained_message'
                run_action(session, User.Alice, action, which=User.Bob, text=original,
                           missing=original if respect else '', order=[reply, probe])
                expected = [reply, probe] if respect else [original, reply, probe]
                run_action(session, User.Alice, 'load_history', method='command', keep=reply, order=expected,
                           missing=original if respect else '')
                run_action(session, User.Alice, 'export_history', keep=reply, order=expected,
                           missing=original if respect else '')


if __name__ == '__main__':
    unittest.main()
