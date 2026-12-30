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

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestGroupCreation(unittest.TestCase):
    """Choose Bob, Chuck, and David in Alice's real group creation form."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four independent friends and keep Alice on her original Main profile."""
        self.session = load_test_users(self)
        run_action(self.session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob)
        for side in self.session.sides:
            run_action(self.session, side, 'check_contact_profiles', method='before')

    def test_create_group_and_choose_its_members(self) -> None:
        """Reject an empty membership, select and reselect exact peers, then retain the group after restart."""
        session = self.session
        run_action(session, User.Alice, 'create_group_with_members')
        group = json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8'))
        self.assertEqual(group['name'], 'Friends')
        self.assertTrue(group['id'])
        for phase in ('after creation', 'after restart'):
            with self.subTest(phase=phase):
                if phase == 'after restart':
                    session.restart()
                run_action(session, User.Alice, 'check_group_membership', name='Friends', members=[User.Bob, User.Chuck, User.David])
                self.assertEqual(json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8')), group)
                for side in session.sides:
                    run_action(session, side, 'check_contact_profiles', method='after')


if __name__ == '__main__':
    unittest.main()
