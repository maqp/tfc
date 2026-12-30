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


class TestContactUnread(unittest.TestCase):
    """Count incoming messages while away from a direct chat and clear its real Receiver badge on selection."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and enable the per-contact unread preference on both endpoints."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='unread', enabled=True)
            run_action(self.session, side, 'check_unread_count', count=0)

    def test_enable_and_clear_contact_unread_counts(self) -> None:
        """Accumulate visible badges, clear them by opening the contact, and stop and resume counting via settings."""
        session = self.session
        for receiver, sender in ((User.Bob, User.Alice), (User.Alice, User.Bob)):
            with self.subTest(receiver=receiver):
                run_action(session, receiver, 'show_system_log')
                for count in range(1, 4):
                    text = f'{sender} unread message {count}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                    run_action(session, receiver, 'check_unread_count', count=count)
                run_action(session, receiver, 'select_navigation_contact', profile='main', which=sender)
                run_action(session, receiver, 'check_unread_count', count=0)
                run_action(session, receiver, 'save_contact_option', setting='unread', enabled=False)
                run_action(session, receiver, 'show_system_log')
                text = f'{sender} while unread counts are disabled'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, receiver, 'check_unread_count', count=0)
                run_action(session, receiver, 'select_navigation_contact', profile='main', which=sender)
                run_action(session, receiver, 'save_contact_option', setting='unread', enabled=True)
                run_action(session, receiver, 'show_system_log')
                text = f'{sender} after unread counts are enabled again'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, receiver, 'check_unread_count', count=1)
                run_action(session, receiver, 'select_navigation_contact', profile='main', which=sender)
                run_action(session, receiver, 'check_unread_count', count=0)


if __name__ == '__main__':
    unittest.main()
