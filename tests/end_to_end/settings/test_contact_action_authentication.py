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


class TestContactActionAuthentication(unittest.TestCase):
    """Protect account copying and both contact-blocking entry points with saved password policies."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore an isolated Alice/Bob friendship with saved message controls."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        for sender in self.session.sides:
            text = f'{sender} contact authentication control'
            run_action(self.session, sender, 'send_message', text=text)
            for viewer in self.session.sides:
                run_action(self.session, viewer, 'check_saved_message', text=text)

    def save_password_policy(self,
                             setting : str,
                             *,
                             enabled : bool,
                             ) -> None:
        """Save the selected authentication policy through application Settings."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting=setting, enabled=enabled)
        run_action(session, User.Alice, 'save_settings_changes')

    def test_require_authorization_to_copy_a_contacts_address_and_keep_clipboard_unchanged_when_denied(self) -> None:
        """Reject a wrong password and Cancel, then copy with protection enabled, disabled, and restored."""
        session = self.session
        for phase, protected in (('protected', True), ('disabled', False), ('restored', True)):
            with self.subTest(phase=phase):
                if phase != 'protected':
                    self.save_password_policy('auth_copy_contact_address', enabled=protected)
                session.restart()
                run_action(session, User.Alice, 'prepare_settings_contact')
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'check_bool_setting', setting='auth_copy_contact_address', enabled=protected)
                run_action(session, User.Alice, 'close_settings_dialog')
                run_action(session, User.Alice, 'check_address_copy_authentication', enabled=protected)

    def test_require_authorization_to_block_or_unblock_a_contact_from_settings(self) -> None:
        """Retain the contact's actual delivery policy after rejected and canceled Settings authentication."""
        self.exercise_blocking_policy('settings')

    def test_require_authorization_to_block_or_unblock_a_contact_from_the_menu(self) -> None:
        """Retain the contact's actual delivery policy after rejected and canceled menu authentication."""
        self.exercise_blocking_policy('menu')

    def exercise_blocking_policy(self, method: str) -> None:
        """Cycle the saved policy and exercise denied, canceled, and authorized transitions in both directions."""
        session = self.session
        for phase, protected in (('protected', True), ('disabled', False), ('restored', True)):
            with self.subTest(entry_point=method, phase=phase):
                if phase != 'protected':
                    self.save_password_policy('auth_block_contact', enabled=protected)
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'check_bool_setting', setting='auth_block_contact', enabled=protected)
                run_action(session, User.Alice, 'close_settings_dialog')
                for blocked in (True, False):
                    if protected:
                        run_action(session, User.Alice, 'reject_blocking_authentication', method=method, enabled=blocked)
                    else:
                        run_action(session, User.Alice, 'change_contact_blocking', method=method, enabled=blocked,
                                   value='cancel' if method == 'settings' else 'dismiss')
                    if blocked:
                        probe = f'bob message after canceled {method} block in {phase} phase'
                        run_action(session, User.Bob, 'send_message', text=probe)
                        run_action(session, User.Alice, 'check_saved_message', text=probe)
                    run_action(session, User.Alice, 'change_contact_blocking', method=method, enabled=blocked,
                               value='save' if method == 'settings' else 'apply')
                for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    probe = f'{sender} fresh message after authorized {method} unblock in {phase} phase'
                    run_action(session, sender, 'send_message', text=probe)
                    run_action(session, receiver, 'check_saved_message', text=probe)


if __name__ == '__main__':
    unittest.main()
