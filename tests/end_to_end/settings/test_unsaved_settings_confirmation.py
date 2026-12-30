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


class TestUnsavedSettingsConfirmation(unittest.TestCase):
    """Keep, review, save, or discard the user's settings draft explicitly."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob with their original settings and a working conversation."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def edit_settings(self) -> None:
        """Change ordinary, protected, numeric, and GUI-only controls in the same draft."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='log_messages_by_default', enabled=True)
        run_action(session, User.Alice, 'edit_bool_setting', setting='del_msg_on_request', enabled=False)
        run_action(session, User.Alice, 'edit_numeric_setting', setting='auto_lock_timeout', value=600)
        run_action(session, User.Alice, 'edit_interface_choice', setting='double_space', value='nothing')

    def answer_confirmation(self, method: str) -> None:
        """Perform one user action on the settings draft or its discard confirmation."""
        run_action(self.session, User.Alice, 'exercise_settings_cancel', method=method)

    def check_saved_settings(self, *, changed: bool) -> None:
        """Reopen settings and check both the saved Receiver values and visible controls."""
        session = self.session
        timeout = 600 if changed else 0
        run_action(session, User.Alice, 'open_settings_dialog')
        for setting, enabled in (('log_messages_by_default', changed), ('del_msg_on_request', not changed)):
            run_action(session, User.Alice, 'check_bool_setting', setting=setting, enabled=enabled)
            run_action(session, User.Alice, 'check_setting_owner', which='receiver', setting=setting, value=enabled)
        run_action(session, User.Alice, 'check_numeric_setting', setting='auto_lock_timeout', value=timeout)
        run_action(session, User.Alice, 'check_setting_owner', which='receiver', setting='auto_lock_timeout', value=timeout)
        self.answer_confirmation('check-saved' if changed else 'check-original')
        run_action(session, User.Alice, 'close_settings_dialog')

    def check_chat_after_restart(self, *, changed: bool) -> None:
        """Retain the approved settings and deliver a new message after a clean restart."""
        self.session.restart()
        self.check_saved_settings(changed=changed)
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        text = f'We can still chat after {self._testMethodName}'
        run_action(self.session, User.Alice, 'send_message', text=text)
        run_action(self.session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_keep_editing_preserves_every_listed_change_until_i_save_with_my_password(self) -> None:
        """Review all old/new values, keep the draft, and authenticate its explicit save."""
        self.edit_settings()
        self.answer_confirmation('cancel')
        self.answer_confirmation('keep')
        run_action(self.session, User.Alice, 'save_settings_changes')
        self.check_saved_settings(changed=True)
        self.check_chat_after_restart(changed=True)

    def test_cancel_and_escape_both_ask_before_discarding_my_settings_changes(self) -> None:
        """Require the same complete summary and explicit discard for both cancellation routes."""
        for method in ('cancel', 'escape'):
            with self.subTest(method=method):
                self.edit_settings()
                self.answer_confirmation(method)
                self.answer_confirmation('discard')
                self.check_saved_settings(changed=False)
        self.check_chat_after_restart(changed=False)

    def test_closing_or_escaping_the_discard_question_keeps_my_settings_draft(self) -> None:
        """Dismiss only the question, keep every editor, and ask again before discarding."""
        self.edit_settings()
        for method in ('dismiss-escape', 'dismiss-close'):
            with self.subTest(method=method):
                self.answer_confirmation('cancel')
                self.answer_confirmation(method)
        self.answer_confirmation('escape')
        self.answer_confirmation('discard')
        self.check_chat_after_restart(changed=False)

    def test_the_discard_question_shows_invalid_input_and_lets_me_correct_it(self) -> None:
        """Show the entire invalid numeric draft as plain text, retain it, and undo it."""
        run_action(self.session, User.Alice, 'open_settings_dialog')
        self.answer_confirmation('invalid')
        self.answer_confirmation('keep-invalid')
        run_action(self.session, User.Alice, 'edit_numeric_setting', setting='serial_error_correction', value=5)
        self.answer_confirmation('unchanged')
        self.check_chat_after_restart(changed=False)

    def test_restoring_all_original_values_closes_settings_without_a_discard_question(self) -> None:
        """Treat an edited-then-restored draft like unchanged settings."""
        self.edit_settings()
        session = self.session
        run_action(session, User.Alice, 'edit_bool_setting', setting='log_messages_by_default', enabled=False)
        run_action(session, User.Alice, 'edit_bool_setting', setting='del_msg_on_request', enabled=True)
        run_action(session, User.Alice, 'edit_numeric_setting', setting='auto_lock_timeout', value=0)
        run_action(session, User.Alice, 'edit_interface_choice', setting='double_space', value='deselect_contact')
        self.answer_confirmation('unchanged')
        self.check_chat_after_restart(changed=False)


if __name__ == '__main__':
    unittest.main()
