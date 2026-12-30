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


class TestContactAddressComparison(unittest.TestCase):
    """Compare typed Source accounts against real requests scoped to Bob's separate Work profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore independent Alice/Bob/Chuck users and an empty Work profile for Bob's extra contacts."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        run_action(self.session, User.Bob, 'create_navigation_profile', text='Work')
        for side in self.session.sides:
            run_action(self.session, side, 'check_contact_profiles', method='before')

    def test_compare_typed_address_with_relay_contact_request(self) -> None:
        """Show mismatch and full-match feedback, clear stale input, and remove requests without changing drafts."""
        session = self.session
        for peer, mode in ((User.Alice, 'compare'), (User.Chuck, 'compare-delete')):
            with self.subTest(request_from=peer, removal=mode):
                run_action(session, peer, 'select_navigation_contact', profile='main', which=User.Bob)
                run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=peer)
                run_action(session, peer, 'add_peer_contact', profile='main', which=User.Bob, method='work', value='pause')
                bob_id  = session.send(User.Bob, 'add_peer_contact', profile='work', which=peer, value=mode)
                peer_id = session.send(peer, 'continue_peer_contact', which=User.Bob)
                session.wait_result(User.Bob, bob_id)
                session.wait_result(peer, peer_id)
                run_action(session, User.Bob, 'check_contact_comparison_cleared', profile='work', which=peer)
                for side in (peer, User.Bob):
                    run_action(session, side, 'check_contact_profiles', method='after')
                for profile in ('work', 'main'):
                    run_action(session, User.Bob, 'select_navigation_contact', profile=profile, which=peer)
                    run_action(session, peer, 'select_navigation_contact', profile='main', which=User.Bob,
                               method='work' if profile == 'work' else '')
                    for sender, recipient in ((User.Bob, peer), (peer, User.Bob)):
                        text = f'{sender} uses the {profile} route after {mode} address comparison'
                        run_action(session, sender, 'send_message', text=text)
                        run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Bob, 'select_navigation_contact', profile='work', which=User.Alice)
        run_action(session, User.Bob, 'check_profile_contacts', profile='work', peers=[User.Alice, User.Chuck])
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice)
        run_action(session, User.Bob, 'check_profile_contacts', profile='main', peers=[User.Alice, User.Chuck, User.David])


if __name__ == '__main__':
    unittest.main()
