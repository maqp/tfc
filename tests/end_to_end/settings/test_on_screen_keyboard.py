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


class TestOnScreenKeyboard(unittest.TestCase):
    """Type into the intended message or password field with Transmitter's floating keyboard."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and select the writable direct chat before opening the keyboard."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def test_type_correct_and_send_a_message_with_the_on_screen_keyboard(self) -> None:
        """Use Shift, space, punctuation, backspace, and Enter while retaining the message field's focus."""
        run_action(self.session, User.Alice, 'exercise_on_screen_keyboard', method='message')
        run_action(self.session, User.Alice, 'check_message', text='Hello Bob & friends!', direction=MsgDir.Outgoing)
        run_action(self.session, User.Bob, 'check_message', text='Hello Bob & friends!', direction=MsgDir.Incoming)

    def test_enter_a_password_with_the_on_screen_keyboard_without_changing_the_chat_draft(self) -> None:
        """Reject a wrong password, authorize contact-account copying, then return to and send the retained draft."""
        run_action(self.session, User.Alice, 'exercise_on_screen_keyboard', method='password')
        run_action(self.session, User.Alice, 'check_message', text='Keep this draft', direction=MsgDir.Outgoing)
        run_action(self.session, User.Bob, 'check_message', text='Keep this draft', direction=MsgDir.Incoming)

    def test_customize_the_on_screen_keyboard_and_keep_its_preferences_after_reopening_tfc(self) -> None:
        """Use the customized keyboard before and after a full restart and verify both messages arrive."""
        run_action(self.session, User.Alice, 'exercise_on_screen_keyboard', method='options')
        run_action(self.session, User.Bob, 'check_message', text='aa randomized keys work', direction=MsgDir.Incoming)
        self.session.restart()
        run_action(self.session, User.Alice, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'exercise_on_screen_keyboard', method='restart')
        run_action(self.session, User.Bob, 'check_message', text='kept my keyboard preferences', direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
