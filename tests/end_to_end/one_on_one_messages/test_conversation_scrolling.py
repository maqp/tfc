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


class TestConversationScrolling(unittest.TestCase):
    """Retain direct-chat scroll positions and return both actual transcript panes to their latest rows."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and deliver enough real messages for both Source and Receiver to scroll."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} scrolling transcript\n' + '\n'.join(
                f'{sender} scrolling line {index:03d}: purple apples and quiet rivers' for index in range(100))
            run_action(self.session, sender, 'send_search_message', text=text)
            run_action(self.session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
            run_action(self.session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} latest scrolling message'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_scroll_conversation_and_return_to_latest_message(self) -> None:
        """Preserve the top position through System Log switches, then reveal the latest rows without sending."""
        for side in self.session.sides:
            with self.subTest(viewer=side):
                run_action(self.session, side, 'check_scroll_after_switch')
                run_action(self.session, side, 'scroll_to_latest_message',
                           text=f'{side} latest scrolling message', keep='bob latest scrolling message')


if __name__ == '__main__':
    unittest.main()
