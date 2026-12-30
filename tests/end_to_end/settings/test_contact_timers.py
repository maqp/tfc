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

import json
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
OTHER = {User.Alice: User.Chuck, User.Bob: User.David, User.Chuck: User.Alice, User.David: User.Bob}


class TestContactTimers(unittest.TestCase):
    """Change a contact's timer without rewriting existing deadlines or another friendship's policy."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable saved messages on each tested route."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            for peer in (PEERS[side], OTHER[side]):
                run_action(self.session, side, 'select_group_contact', which=peer)
                run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(self.session, side, 'check_self_destruct_timer', value=0)

    def test_set_change_and_disable_self_destructing_message_timer(self) -> None:
        """Authenticate each timer choice and retain sent deadlines while future messages use the new choice."""
        session = self.session
        for sender in session.sides:
            receiver = OTHER[sender]
            text     = f'{sender} unrelated untimed contact control'
            for side, peer in ((sender, receiver), (receiver, sender)):
                run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, sender, 'send_message', text=text)
            run_action(session, sender, 'check_message_deadline', text=text, direction=MsgDir.Outgoing, count=0)
            run_action(session, receiver, 'check_message_deadline', text=text, direction=MsgDir.Incoming, value=0)

        for sender in session.sides:
            receiver = PEERS[sender]
            for side, peer in ((sender, receiver), (receiver, sender)):
                run_action(session, side, 'select_group_contact', which=peer)
            control = f'{sender} untimed before contact timer changes'
            run_action(session, sender, 'send_message', text=control)
            sent = [(control, 0)]
            for seconds in (60, 300, 0):
                with self.subTest(sender=sender, timer=seconds):
                    run_action(session, sender, 'save_self_destruct_timer', value=seconds)
                    run_action(session, sender, 'check_self_destruct_timer', value=seconds)
                    run_action(session, receiver, 'check_self_destruct_timer', value=0)
                    text = f'{sender} sent with contact timer {seconds}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, sender, 'check_message_deadline', text=text,
                               direction=MsgDir.Outgoing, count=seconds)
                    record   = json.loads((session.shared / f'{sender}.message_deadline.json').read_text(encoding='utf-8'))
                    deadline = int(record['delete_at'])
                    if seconds == 300:
                        self.assertGreater(deadline, sent[-1][1])
                    sent.append((text, deadline))
                    for previous, pinned in sent:
                        for side, direction in ((sender, MsgDir.Outgoing), (receiver, MsgDir.Incoming)):
                            run_action(session, side, 'check_message_deadline', text=previous,
                                       direction=direction, value=pinned)

            receiver = OTHER[sender]
            for side, peer, direction in ((sender, receiver, MsgDir.Outgoing), (receiver, sender, MsgDir.Incoming)):
                run_action(session, side, 'select_group_contact', which=peer)
                run_action(session, side, 'check_self_destruct_timer', value=0)
                run_action(session, side, 'check_message_deadline',
                           text=f'{sender} unrelated untimed contact control', direction=direction, value=0)


if __name__ == '__main__':
    unittest.main()
