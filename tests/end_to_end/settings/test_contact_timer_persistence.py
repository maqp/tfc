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


PEERS  = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
TIMERS = {User.Alice: 300, User.Bob: 600, User.Chuck: 300, User.David: 600}


class TestContactTimerPersistence(unittest.TestCase):
    """Reopen independent timer choices and observe their deadlines on fresh delivered messages."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable logged direct conversations on both endpoint pairs."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_self_destruct_timer', value=0)

    def test_keep_contact_message_timer_after_restart(self) -> None:
        """Persist different endpoint timers, disable one end of each pair, and retain both states after login."""
        session = self.session
        saved   = {side: 0 for side in session.sides}
        for side, seconds in TIMERS.items():
            run_action(session, side, 'save_self_destruct_timer', value=seconds)
            saved[side] = seconds
            run_action(session, PEERS[side], 'check_self_destruct_timer', value=saved[PEERS[side]])

        for phase in ('enabled', 'disabled'):
            if phase == 'disabled':
                for side in (User.Alice, User.Chuck):
                    run_action(session, side, 'save_self_destruct_timer', value=0)
                    saved[side] = 0
                    run_action(session, PEERS[side], 'check_self_destruct_timer', value=600)
            session.restart()
            for side in session.sides:
                with self.subTest(installation=side, phase=phase, timer=saved[side]):
                    run_action(session, side, 'select_group_contact', which=PEERS[side])
                    run_action(session, side, 'check_self_destruct_timer', value=saved[side])
            for sender in session.sides:
                text = f'{sender} fresh contact timer message after {phase} restart'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, sender, 'check_message_deadline', text=text,
                           direction=MsgDir.Outgoing, count=saved[sender])
                record = json.loads((session.shared / f'{sender}.message_deadline.json').read_text(encoding='utf-8'))
                run_action(session, PEERS[sender], 'check_message_deadline', text=text,
                           direction=MsgDir.Incoming, value=int(record['delete_at']))


if __name__ == '__main__':
    unittest.main()
