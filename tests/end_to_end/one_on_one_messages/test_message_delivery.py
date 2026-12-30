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


class TestDirectMessageDelivery(unittest.TestCase):
    """Deliver direct messages between both original profile-owned contacts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice and Bob and select their original Main friendship on both endpoints."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)

    def test_send_and_receive_messages_in_both_directions(self) -> None:
        """Require one correctly directed Receiver copy at each end for alternating messages across restart."""
        session = self.session
        for phase in ('original session', 'after restart'):
            if phase == 'after restart':
                session.restart()
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            for index in range(2):
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    with self.subTest(sender=sender, message=index, phase=phase):
                        text = f'{sender} direct message {index:02d} {phase}'
                        run_action(session, sender, 'send_message', text=text)
                        run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
                        run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_resizing_the_message_box_keeps_a_draft_that_enter_sends_with_line_breaks(self) -> None:
        """Resize around an unsent draft, then reopen both apps and load its exact lines."""
        session = self.session
        text    = 'Plans for Saturday\n  Meet at the station\n\nSee you there 😀 😀'
        reply   = 'See you at the station'

        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Alice, 'send_multiline_draft', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Bob, 'send_message', text=reply)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=text)
            run_action(session, side, 'check_saved_message', text=reply)

        session.restart()
        for side, peer, sent in ((User.Alice, User.Bob, text), (User.Bob, User.Alice, reply)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'load_history', method='command', keep=sent, order=[text, reply])


if __name__ == '__main__':
    unittest.main()
