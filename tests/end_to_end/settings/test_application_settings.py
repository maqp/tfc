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


class TestApplicationSettings(unittest.TestCase):
    """Commit application settings only after an explicit and authenticated save."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four isolated installations with their original settings."""
        self.session = load_test_users(self)

    def test_save_and_cancel_application_settings(self) -> None:
        """Discard canceled edits, reject bad passwords, and persist the approved mixed batch."""
        session   = self.session
        ordinary  = 'show_notifications_by_default'
        protected = 'log_messages_by_default'
        for side in session.sides:
            with self.subTest(installation=side):
                for close in ('close_settings_dialog', 'escape_settings_dialog'):
                    run_action(session, side, 'open_settings_dialog')
                    run_action(session, side, 'check_bool_setting', setting=ordinary, enabled=True)
                    run_action(session, side, 'check_bool_setting', setting=protected, enabled=False)
                    run_action(session, side, 'edit_bool_setting', setting=ordinary, enabled=False)
                    run_action(session, side, 'edit_bool_setting', setting=protected, enabled=True)
                    run_action(session, side, close)

                run_action(session, side, 'open_settings_dialog')
                run_action(session, side, 'check_bool_setting', setting=ordinary, enabled=True)
                run_action(session, side, 'check_bool_setting', setting=protected, enabled=False)
                run_action(session, side, 'edit_bool_setting', setting=ordinary, enabled=False)
                run_action(session, side, 'edit_bool_setting', setting=protected, enabled=True)
                run_action(session, side, 'begin_protected_settings_save')
                run_action(session, side, 'reject_settings_password')
                run_action(session, side, 'cancel_settings_authentication')
                run_action(session, side, 'check_bool_setting', setting=ordinary, enabled=False)
                run_action(session, side, 'check_bool_setting', setting=protected, enabled=True)
                run_action(session, side, 'close_settings_dialog')
                for setting, enabled in ((ordinary, True), (protected, False)):
                    run_action(session, side, 'check_setting_owner', which='receiver', setting=setting, value=enabled)

                run_action(session, side, 'open_settings_dialog')
                run_action(session, side, 'check_bool_setting', setting=ordinary, enabled=True)
                run_action(session, side, 'check_bool_setting', setting=protected, enabled=False)
                run_action(session, side, 'edit_bool_setting', setting=ordinary, enabled=False)
                run_action(session, side, 'edit_bool_setting', setting=protected, enabled=True)
                run_action(session, side, 'begin_protected_settings_save')
                run_action(session, side, 'authenticate_settings_save')
                run_action(session, side, 'open_settings_dialog')
                run_action(session, side, 'check_bool_setting', setting=ordinary, enabled=False)
                run_action(session, side, 'check_bool_setting', setting=protected, enabled=True)

                # An ordinary-only save must close without another authentication prompt.
                run_action(session, side, 'edit_bool_setting', setting=ordinary, enabled=True)
                run_action(session, side, 'save_settings_dialog')
                run_action(session, side, 'open_settings_dialog')
                run_action(session, side, 'check_bool_setting', setting=ordinary, enabled=True)
                run_action(session, side, 'check_bool_setting', setting=protected, enabled=True)
                run_action(session, side, 'edit_bool_setting', setting=ordinary, enabled=False)
                run_action(session, side, 'save_settings_dialog')

        session.restart()
        for side in session.sides:
            run_action(session, side, 'open_settings_dialog')
            for setting, enabled in ((ordinary, False), (protected, True)):
                run_action(session, side, 'check_bool_setting', setting=setting, enabled=enabled)
                run_action(session, side, 'check_setting_owner', which='receiver', setting=setting, value=enabled)
            run_action(session, side, 'close_settings_dialog')
            run_action(session, side, 'select_group_contact', which=PEERS[side])
        for sender in session.sides:
            text = f'{sender} fresh message after application settings restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
