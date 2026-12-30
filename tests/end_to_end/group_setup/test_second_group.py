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
from tests.end_to_end.common.statics import MsgDir, User


class TestSecondGroup(unittest.TestCase):
    """Keep Bob and Chuck's Side Room separate from the original four-person Friends group."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and establish their independent four-person group."""
        self.session = load_test_users(self)
        run_action(self.session, User.Alice, 'create_group_with_members')
        for side in (User.Bob, User.Chuck, User.David):
            run_action(self.session, side, 'join_invited_group')

    def test_create_second_group_with_different_members_and_settings(self) -> None:
        """Create a smaller group after changing Friends preferences and retain settings and routing isolation."""
        session = self.session
        for participant in (User.Bob, User.Chuck):
            run_action(session, participant, 'select_group')
            for setting in ('logging', 'unread'):
                run_action(session, participant, 'save_group_option', setting=setting, enabled=False)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Chuck, 'join_control_group')
        for participant in (User.Bob, User.Chuck):
            run_action(session, participant, 'select_control_group')
            for setting in ('logging', 'unread'):
                run_action(session, participant, 'save_group_option', which='control', setting=setting, enabled=True)
        main = json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8'))
        side = json.loads((session.shared / 'bob.control_group.json').read_text(encoding='utf-8'))
        self.assertNotEqual(main['id'], side['id'])
        self.assertNotEqual(main['name'], side['name'])
        for phase in ('after creation', 'after restart'):
            with self.subTest(phase=phase):
                if phase == 'after restart':
                    session.restart()
                for participant, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
                    run_action(session, participant, 'select_group')
                    run_action(session, participant, 'check_group_membership', name='Friends',
                               members=[other for other in session.sides if other != participant])
                    run_action(session, participant, 'check_group_settings', enabled=False)
                    run_action(session, participant, 'select_control_group')
                    run_action(session, participant, 'check_group_membership', which='control',
                               name='Side Room', members=[peer])
                    run_action(session, participant, 'check_group_settings', which='control', enabled=True)
                text = f'Side Room exclusive traffic {phase}'
                run_action(session, User.Bob, 'send_control_group_message', text=text)
                run_action(session, User.Chuck, 'check_control_group_message', text=text, direction=MsgDir.Incoming)
                for participant in (User.Bob, User.Chuck):
                    run_action(session, participant, 'check_control_group_saved', text=text)
                for excluded in (User.Alice, User.David):
                    run_action(session, excluded, 'check_group_absent', which='control', text=text)


if __name__ == '__main__':
    unittest.main()
