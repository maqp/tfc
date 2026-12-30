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
from tests.end_to_end.common.statics import User


class TestRelayNameLookups(unittest.TestCase):
    """Resolve Relay's Main names while both endpoint views display Work."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and give the same peer different local names in Main and Work."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'change_nick_command', nick=f'{side.title()} Main {peer.title()}')
            run_action(session, side, 'select_group')
            run_action(session, side, 'edit_group', name=f'{side.title()} Main Group', members=[peer])
            run_action(session, side, 'create_navigation_profile', text='Work')
        for owner, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            owner_id = session.send(owner, 'add_peer_contact', profile='work', which=peer)
            peer_id  = session.send(peer, 'add_peer_contact', which=owner, method='work')
            session.wait_result(owner, owner_id)
            session.wait_result(peer, peer_id)
            run_action(session, owner, 'change_nick_command', nick=f'{owner.title()} Work {peer.title()}')
            run_action(session, owner, 'create_preview_group', profile='work', which=peer,
                       text=f'{owner.title()} Work Group')

    def test_look_up_relay_group_and_member_names_while_viewing_another_profile(self) -> None:
        """Keep Work selected and preserve histories while each lookup returns Main's saved name."""
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for method in ('member', 'group'):
                with self.subTest(viewer=side, lookup=method):
                    run_action(self.session, side, 'exercise_relay_group_whois', which=peer, method=method)


if __name__ == '__main__':
    unittest.main()
