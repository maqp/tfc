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


class TestReceiverSystemAlerts(unittest.TestCase):
    """Notify users about real Receiver diagnostics without changing their chat."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and select their established conversation."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def check_chat_still_works(self, text: str) -> None:
        """Return to the chat and prove rejected packets did not damage its keys or route."""
        run_action(self.session, User.Alice, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'send_message', text=text)
        run_action(self.session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_a_warning_keeps_blinking_after_i_dismiss_its_preview_until_i_read_system_log(self) -> None:
        """Leave the chat selected, dismiss its caution preview, and read through Source."""
        run_action(self.session, User.Alice, 'exercise_system_alerts', method='warning')
        self.check_chat_still_works('Chat still works after reading a warning')

    def test_an_unread_error_keeps_the_red_blink_even_when_a_newer_warning_preview_expires(self) -> None:
        """Promote caution to danger and keep danger priority until the log is read."""
        run_action(self.session, User.Alice, 'exercise_system_alerts', method='danger')
        self.check_chat_still_works('Chat still works after reading an error and a newer warning')

    def test_after_i_read_an_error_and_return_to_chat_a_new_warning_blinks_orange(self) -> None:
        """Require a new warning to use its own color after the earlier error is read."""
        run_action(self.session, User.Alice, 'exercise_system_alerts', method='read-error')
        run_action(self.session, User.Alice, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'exercise_system_alerts', method='warning')
        self.check_chat_still_works('Chat still works after reading the error and returning for a new warning')

    def test_locked_receiver_hides_alerts_until_i_enter_the_correct_password(self) -> None:
        """Close a visible alert on lock and reveal queued diagnostics only after unlock."""
        run_action(self.session, User.Alice, 'exercise_system_alerts', method='locked')
        self.check_chat_still_works('Chat still works after unlocking to read private system alerts')


if __name__ == '__main__':
    unittest.main()
