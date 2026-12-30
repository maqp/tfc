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

import random
import string
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupMessageDelivery(unittest.TestCase):
    """Deliver exact group messages to members while excluding other contacts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create this test's own logged four-person group."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_send_group_messages_from_each_member_to_all_other_members(self) -> None:
        """Deliver one directed copy per member and retain the complete ordered history."""
        session = self.session
        order   = [f'{side} group delivery to all three peers' for side in session.sides]
        for sender, text in zip(session.sides, order, strict=True):
            with self.subTest(sender=sender):
                run_action(session, sender, 'send_group_message', text=text, count=1)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                    run_action(session, viewer, 'check_group_saved', text=text)
        for side, text in zip(session.sides, order, strict=True):
            run_action(session, side, 'load_group_history', method='button', keep=text, order=order)

    def test_keep_group_messages_hidden_from_nonmembers(self) -> None:
        """Keep Side Room traffic from Alice and David while all four still share Friends."""
        session = self.session
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Chuck, 'join_control_group')
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
        secrets = ['bob private Side Room message', 'chuck private Side Room reply']
        for sender, text in zip((User.Bob, User.Chuck), secrets, strict=True):
            run_action(session, sender, 'send_control_group_message', text=text)
            for viewer in (User.Bob, User.Chuck):
                run_action(session, viewer, 'check_control_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                run_action(session, viewer, 'check_control_group_saved', text=text)
        for outsider in (User.Alice, User.David):
            with self.subTest(nonmember=outsider):
                probe = f'bob direct delivery probe for {outsider} after Side Room traffic'
                run_action(session, User.Bob, 'select_group_contact', which=outsider)
                run_action(session, outsider, 'select_group_contact', which=User.Bob)
                run_action(session, User.Bob, 'send_message', text=probe)
                run_action(session, outsider, 'check_message', text=probe, direction=MsgDir.Incoming)
                for text in secrets:
                    run_action(session, outsider, 'check_group_message_absent', text=text)
                    run_action(session, outsider, 'check_group_absent', which='control', text=text)
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)

    def test_send_long_group_messages_with_line_breaks_and_unicode(self) -> None:
        """Deliver exact multiline Unicode text through multipart packets to all three peers."""
        random_text = ''.join(random.Random(20261021).choices(string.ascii_letters + string.digits, k=3000))

        session = self.session

        order: list[str] = []
        for sender in session.sides:
            with self.subTest(sender=sender):
                text = (f'{sender} multipart group message\n  Indented\tcolumn\n\n' + random_text
                        + '\nLiteral <b>&amp;</b>: café e\u0301 東京 🙂 👩🏽\u200d💻 👨\u200d👩\u200d👧\u200d👦')
                run_action(session, sender, 'send_group_message', text=text, method='paste', count=2)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                    run_action(session, viewer, 'check_group_saved', text=text)
                order.append(text)
        for side, text in zip(session.sides, order, strict=True):
            run_action(session, side, 'load_group_history', method='command', keep=text, order=order)


if __name__ == '__main__':
    unittest.main()
