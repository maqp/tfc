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


class TestSelfDestructAuthentication(unittest.TestCase):
    """Apply the renamed timer's password policy to real Contact Settings edits."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends and select their original conversation."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def test_require_a_password_to_change_self_destructing_messages_unless_i_disable_protection(self) -> None:
        """Reject incorrect passwords and Cancel, then disable and restore protection across restarts."""
        session = self.session
        for phase, protected, seconds in (('protected', True, 60), ('disabled', False, 300), ('restored', True, 0)):
            with self.subTest(phase=phase):
                if phase != 'protected':
                    run_action(session, User.Alice, 'open_settings_dialog')
                    run_action(session, User.Alice, 'edit_bool_setting', setting='auth_self_destruct_msg_timer',
                               enabled=protected)
                    run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'check_self_destruct_policy_label')
                run_action(session, User.Alice, 'check_bool_setting', setting='auth_self_destruct_msg_timer', enabled=protected)
                run_action(session, User.Alice, 'close_settings_dialog')
                run_action(session, User.Alice, 'prepare_settings_contact')
                run_action(session, User.Alice, 'change_self_destruct_timer_with_password_policy',
                           enabled=protected, value=seconds)
                run_action(session, User.Alice, 'check_self_destruct_timer', value=seconds)
                run_action(session, User.Bob, 'prepare_settings_contact')
                run_action(session, User.Bob, 'check_self_destruct_timer', value=0)


if __name__ == '__main__':
    unittest.main()
