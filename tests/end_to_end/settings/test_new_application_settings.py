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
from tests.end_to_end.settings.application_settings_steps import BOUNDS, CHANGED_SETTINGS, PASSWORD_SETTINGS


class TestNewApplicationSettings(unittest.TestCase):
    """Save and discard the current inactivity, contact, and interface warning settings."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Open two working installations with their original application settings."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def edit_settings(self, keys: tuple[str, ...]) -> None:
        """Use the Settings controls to change the chosen values."""
        for key in keys:
            value = CHANGED_SETTINGS[key]
            if isinstance(value, bool):
                run_action(self.session, User.Alice, 'edit_bool_setting', setting=key, enabled=value)
            else:
                run_action(self.session, User.Alice, 'edit_numeric_setting', setting=key, value=value)

    def check_saved_settings(self,
                             values    : str,
                             *,
                             masked    : bool = False,
                             restarted : bool = False,
                             ) -> None:
        """Reopen Settings and check those values on the owning programs."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'exercise_application_settings', method='inspect', value=values, enabled=masked)
        run_action(session, User.Alice, 'close_settings_dialog')
        method = 'owners-after-restart' if restarted else 'owners'
        run_action(session, User.Alice, 'exercise_application_settings', method=method, value=values)

    def test_cancel_escape_and_closing_settings_discard_all_my_unsaved_changes(self) -> None:
        """Show the current labels and defaults and confirm each way of discarding a draft."""
        session = self.session
        self.check_saved_settings('defaults')
        for route in ('cancel', 'escape', 'menu-close'):
            with self.subTest(route=route):
                run_action(session, User.Alice, 'open_settings_dialog')
                self.edit_settings(tuple(CHANGED_SETTINGS))
                run_action(session, User.Alice, 'exercise_application_settings', method=route)
                self.check_saved_settings('defaults')
        session.restart()
        self.check_saved_settings('defaults', restarted=True)

    def test_correct_an_oversized_password_to_save_settings_and_keep_them_after_restart(self) -> None:
        """Keep Settings intact after oversized or wrong passwords and cancellation, then save and restart."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        self.edit_settings(tuple(CHANGED_SETTINGS))
        run_action(session, User.Alice, 'exercise_application_settings', method='save-prompt')
        run_action(session, User.Alice, 'reject_settings_password')
        run_action(session, User.Alice, 'exercise_application_settings', method='owners', value='defaults')
        run_action(session, User.Alice, 'cancel_settings_authentication')
        run_action(session, User.Alice, 'exercise_application_settings', method='inspect', value='changed')
        run_action(session, User.Alice, 'exercise_application_settings', method='save-prompt')
        run_action(session, User.Alice, 'authenticate_settings_save', method='oversized-pastes')
        self.check_saved_settings('changed')

        session.restart()
        self.check_saved_settings('changed', restarted=True)
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        run_action(session, User.Alice, 'check_address_copy_authentication', enabled=False)
        run_action(session, User.Alice, 'check_recipient_policies', whisper=True, expiry=True, deletion=True)
        for blocked in (True, False):
            run_action(session, User.Alice, 'change_contact_blocking', method='settings', enabled=blocked, value='save')
        run_action(session, User.Alice, 'change_self_destruct_timer_with_password_policy', enabled=False, value=60)
        text = 'Chat still works after saving all nine settings and restarting'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_invalid_numbers_do_not_get_into_settings_or_save_the_rest_of_my_changes(self) -> None:
        """Try both ends of each numeric range and require a failed Save to preserve the batch."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        self.edit_settings(tuple(CHANGED_SETTINGS))
        for key, (minimum, maximum) in BOUNDS.items():
            for value in (minimum, maximum, CHANGED_SETTINGS[key]):
                run_action(session, User.Alice, 'edit_numeric_setting', setting=key, value=value)
        run_action(session, User.Alice, 'exercise_application_settings', method='reject-numbers')
        run_action(session, User.Alice, 'exercise_application_settings', method='reject-batch')
        run_action(session, User.Alice, 'exercise_application_settings', method='owners', value='defaults')
        run_action(session, User.Alice, 'close_settings_dialog')
        self.check_saved_settings('defaults')

    def test_i_can_change_password_rules_while_traffic_masking_locks_other_settings(self) -> None:
        """Save the three permitted rules while masking and restore all editors afterward."""
        session = self.session
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        self.check_saved_settings('defaults', masked=True)
        run_action(session, User.Alice, 'open_settings_dialog')
        self.edit_settings(PASSWORD_SETTINGS)
        run_action(session, User.Alice, 'save_settings_changes')
        self.check_saved_settings('password-only', masked=True)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=False)
        self.check_saved_settings('password-only')


if __name__ == '__main__':
    unittest.main()
