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


class TestDoubleSpaceLock(unittest.TestCase):
    """Lock both endpoints through the composer and resume authenticated conversations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore an isolated Alice/Bob friendship for lock and delivery checks."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_lock_application_with_double_space_and_require_password_to_unlock(self) -> None:
        """Reject wrong unlock passwords, restore both selected chats, and deliver fresh messages."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_interface_choice', setting='double_space', value='lock')
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'check_double_space_lock')

        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} fresh message after double-space unlock'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
