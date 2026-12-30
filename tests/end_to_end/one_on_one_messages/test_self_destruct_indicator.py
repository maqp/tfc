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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestSelfDestructIndicator(unittest.TestCase):
    """Show a muted hourglass beside received timed messages until their original expiry."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends with ordinary saved controls and one-minute outgoing timers."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for side in session.sides:
            text = f'{side} untimed hourglass control'
            run_action(session, side, 'send_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'save_self_destruct_timer', value=60)

    def test_show_a_muted_hourglass_on_received_timed_messages_and_remove_it_when_they_disappear(self) -> None:
        """Retain the incoming hourglass through history loading and restart, then remove it at expiry."""
        session = self.session
        texts   = [f'{side} timed hourglass message' for side in session.sides]

        deadlines: dict[str, int] = {}
        for side, text in zip(session.sides, texts, strict=True):
            run_action(session, side, 'send_message', text=text)
            run_action(session, side, 'check_message_deadline', text=text, direction=MsgDir.Outgoing, count=60)
            record = json.loads((session.shared / f'{side}.message_deadline.json').read_text(encoding='utf-8'))
            deadlines[side] = int(record['delete_at'])
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'check_self_destruct_indicator', text=f'{peer} timed hourglass message',
                       value=deadlines[peer])
            run_action(session, side, 'load_history', method='command', keep=f'{side} untimed hourglass control')
            run_action(session, side, 'check_self_destruct_indicator', text=f'{peer} timed hourglass message',
                       value=deadlines[peer])
        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'load_history', method='command', keep=f'{side} untimed hourglass control')
            run_action(session, side, 'check_self_destruct_indicator', text=f'{peer} timed hourglass message',
                       value=deadlines[peer])
        for side in session.sides:
            run_action(session, side, 'check_self_destruct_indicator', method='expired', value=max(deadlines.values()),
                       missing=texts, keep=f'{side} untimed hourglass control')
            run_action(session, side, 'load_history', method='command', keep=f'{side} untimed hourglass control', missing=texts)
            run_action(session, side, 'check_self_destruct_indicator', method='expired', value=max(deadlines.values()),
                       missing=texts, keep=f'{side} untimed hourglass control')


if __name__ == '__main__':
    unittest.main()
