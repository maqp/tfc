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

from itertools import combinations

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.statics import MsgDir
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users


class TestFourWorkingContacts(unittest.TestCase):
    """Require all six saved friendships to work independently in both directions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four users without repeating their contact exchanges."""
        self.session = load_test_users(self)
        for side in self.session.sides:
            run_action(self.session, side, 'check_contact_profiles', method='before')

    def test_confirm_all_four_people_have_three_working_contacts(self) -> None:
        """Keep exactly three contacts per user and deliver messages in all twelve directions across restart."""
        session = self.session
        for phase in ('saved users', 'after restart'):
            if phase == 'after restart':
                session.restart()
            for side in session.sides:
                peers = [peer for peer in session.sides if peer != side]
                run_action(session, side, 'select_navigation_contact', profile='main', which=peers[0])
                run_action(session, side, 'check_profile_contacts', profile='main', peers=peers)
                run_action(session, side, 'check_contact_profiles', method='after')
            for first, second in combinations(session.sides, 2):
                with self.subTest(pair=(first, second), phase=phase):
                    for side, peer in ((first, second), (second, first)):
                        run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                    for sender, recipient in ((first, second), (second, first)):
                        text = f'{sender} to {recipient}: three working contacts {phase}'
                        run_action(session, sender, 'send_message', text=text)
                        run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
                        run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
