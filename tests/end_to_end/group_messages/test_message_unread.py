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


class TestGroupMessageUnread(unittest.TestCase):
    """Count incoming group messages without changing direct or other-group unread policy."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, their common group, and an independent Bob/Chuck group."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Chuck, 'join_control_group')
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'save_group_option', which='control', setting='unread', enabled=True)
        for side in session.sides:
            peer = User.Bob if side == User.Alice else User.Alice
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'save_contact_option', setting='unread', enabled=True)
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
            run_action(session, side, 'save_group_option', setting='unread', enabled=True)

    def test_count_unread_group_messages_and_clear_count_when_opening_group(self) -> None:
        """Count all three peers while inactive, clear on opening, and keep other unread policies independent."""
        session = self.session
        for recipient in session.sides:
            with self.subTest(inactive_member=recipient):
                for side in session.sides:
                    run_action(session, side, 'select_group')
                    run_action(session, side, 'check_group_unread', count=0)
                run_action(session, recipient, 'show_system_log')
                senders = [side for side in session.sides if side != recipient]
                for count, sender in enumerate(senders, 1):
                    text = f'{sender} unread group message for inactive {recipient}'
                    run_action(session, sender, 'send_group_message', text=text)
                    run_action(session, recipient, 'check_group_message', text=text, direction=MsgDir.Incoming)
                    run_action(session, recipient, 'check_group_unread', count=count)
                    for viewer in senders:
                        run_action(session, viewer, 'check_group_unread', count=0)
                run_action(session, recipient, 'select_group')
                run_action(session, recipient, 'check_group_unread', count=0)

        run_action(session, User.Bob, 'save_group_option', setting='unread', enabled=False)
        run_action(session, User.Bob, 'check_group_option', enabled=True)
        run_action(session, User.Bob, 'check_control_group_option')
        run_action(session, User.Bob, 'show_system_log')
        text = 'alice group message with Bob unread disabled'
        run_action(session, User.Alice, 'send_group_message', text=text)
        run_action(session, User.Bob, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Bob, 'check_group_unread', count=0)

        run_action(session, User.Bob, 'select_group_contact', which=User.Chuck)
        run_action(session, User.Bob, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Bob, 'save_contact_option', setting='unread', enabled=True)
        run_action(session, User.Bob, 'show_system_log')
        run_action(session, User.Chuck, 'select_group_contact', which=User.Bob)
        text = 'chuck direct unread control after group preference change'
        run_action(session, User.Chuck, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Bob, 'check_unread_count', count=1)
        run_action(session, User.Bob, 'select_group_contact', which=User.Chuck)
        run_action(session, User.Bob, 'check_unread_count', count=0)
        run_action(session, User.Bob, 'select_group')
        run_action(session, User.Bob, 'save_group_option', setting='unread', enabled=True)
        run_action(session, User.Bob, 'check_control_group_option')


if __name__ == '__main__':
    unittest.main()
