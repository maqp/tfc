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


class TestGroupMessageForwarding(unittest.TestCase):
    """Review group forwards before sending fresh copies without changing their sources."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, their common group, and an Alice/Bob/Chuck Side Room."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Bob, 'edit_group', which='control', name='Side Room', members=[User.Alice, User.Chuck])
        for side in (User.Alice, User.Chuck):
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'join_expanded_group', which='control', name='Side Room', members=members)
        for side in (User.Alice, User.Bob, User.Chuck):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_forward_group_message_to_contact_and_another_group(self) -> None:
        """Deliver one fresh copy to each chosen recipient and leave every spectator unchanged."""
        session = self.session
        for destination in (User.Bob, 'control'):
            with self.subTest(destination=destination):
                original = f'alice group source forwarded to {destination}'
                run_action(session, User.Alice, 'select_group')
                self.prepare_group_source(session, original)
                self.confirm_forward(session, original, destination)
                recipients = (User.Alice, User.Bob) if destination == User.Bob else (User.Alice, User.Bob, User.Chuck)
                for side in recipients:
                    peer = User.Alice if destination == User.Bob and side == User.Bob else destination
                    run_action(session, side, 'check_forwarded_delivery', profile='main', which=peer, text=original,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                    run_action(session, side, 'check_forwarding_history', count=1)
                for side in session.sides:
                    if side not in recipients:
                        run_action(session, side, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'check_forward_source')

    def test_choose_group_and_confirm_forwarding_direct_message(self) -> None:
        """Keep the reviewed direct copy unsent until Send, then deliver it to all four group members."""
        original = 'alice direct source forwarded to Friends'

        session = self.session
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(session, User.Alice, 'send_message', text=original)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=original)
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', profile='main', text=original,
                       which=User.Bob if side == User.Alice else User.Alice,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming,
                       count=1 if side in (User.Alice, User.Bob) else 0)
        self.confirm_forward(session, original, 'group')
        for side in session.sides:
            run_action(session, side, 'check_forwarded_delivery', profile='main', which='group', text=original,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
            run_action(session, side, 'check_forwarding_history', count=1)
        run_action(session, User.Alice, 'check_forward_source')

    def test_forward_long_unicode_group_message_without_changing_original(self) -> None:
        """Preserve exact multiline and emoji text through multipart forwards to another group."""
        random_text = ''.join(random.Random(20261022).choices(string.ascii_letters + string.digits, k=6000))
        payloads    = [('multiline', 'alice multiline group forward:\n  Indented\tcolumn\n\nLast line: café 東京', 1),
                       ('multipart', 'alice multipart group forward: ' + random_text + '\nLiteral <b>&amp;</b>: 雪 🌍', 2),
                       ('emoji', 'alice emoji group forward: 🙂 👩🏽\u200d💻 👨\u200d👩\u200d👧\u200d👦 🇫🇮 ❄️ e\u0301', 1)]

        session = self.session
        for kind, original, minimum_packets in payloads:
            with self.subTest(text=kind):
                run_action(session, User.Alice, 'select_group')
                self.prepare_group_source(session, original, minimum_packets=minimum_packets)
                self.confirm_forward(session, original, 'control')
                for side in (User.Alice, User.Bob, User.Chuck):
                    run_action(session, side, 'check_forwarded_delivery', profile='main', which='control', text=original,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                    run_action(session, side, 'check_forwarding_history', count=minimum_packets)
                run_action(session, User.David, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'check_forward_source')

    @staticmethod
    def prepare_group_source(session         : FunctionalitySession,
                             original        : str,
                             *,
                             minimum_packets : int = 1,
                             ) -> None:
        """Deliver the exact group source before pinning every live history and physical log."""
        run_action(session, User.Alice, 'send_group_message', text=original, method='paste', count=minimum_packets)
        for side in session.sides:
            run_action(session, side, 'check_group_saved', text=original)
        # Every multicast copy must finish before any installation takes its no-send snapshot.
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', profile='main', which='group', text=original,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)

    @staticmethod
    def confirm_forward(session     : FunctionalitySession,
                        original    : str,
                        destination : str,
                        ) -> None:
        """Review the exact destination draft and prove no send occurs before clicking Send."""
        run_action(session, User.Alice, 'open_forwarding', text=original, keep='Previous unsent group forwarding draft')
        run_action(session, User.Alice, 'choose_forwarding_destination', text=original, profile='main', which=destination)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'send_forwarded_draft', text=original, profile='main', which=destination)


if __name__ == '__main__':
    unittest.main()
