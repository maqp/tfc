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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestContactNames(unittest.TestCase):
    """Rename local contacts through both interfaces without changing their friendships."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select their paired direct conversations."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])

    def test_correct_an_oversized_nickname_and_keep_the_saved_nickname_after_restart(self) -> None:
        """Rename through Settings and the command, retaining the corrected name and message route."""
        session = self.session
        for viewer in session.sides:
            peer = PEERS[viewer]
            for action in ('change_nick_gui', 'change_nick_command'):
                for nick in (f'{peer.title()}Smith', peer.title()):
                    with self.subTest(viewer=viewer, action=action, nick=nick):
                        command_id = session.send(viewer, action, nick=nick)
                        result     = session.wait_result(viewer, command_id)
                        self.assertEqual(result['nick'], nick)
                        text = f'{viewer} after {action} renamed {peer} to {nick}'
                        run_action(session, viewer, 'send_message', text=text)
                        run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            run_action(session, viewer, 'change_nick_gui', nick=f'{peer.title()}Saved', method='oversized-pastes')

        session.restart()
        for viewer in session.sides:
            peer = PEERS[viewer]
            with self.subTest(viewer=viewer, phase='restarted'):
                run_action(session, viewer, 'select_group_contact', which=peer)
                run_action(session, viewer, 'check_contact_nickname', nick=f'{peer.title()}Saved')
        for sender in session.sides:
            text = f'{sender} after saved contact nickname restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
