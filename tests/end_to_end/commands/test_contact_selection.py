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


class TestContactSelection(unittest.TestCase):
    """Select complete contact identities through the mouse, shortcut, and composer."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob/Chuck/David installations with all six friendships."""
        self.session = load_test_users(self)

    def test_select_contact_with_mouse_keyboard_and_command(self) -> None:
        """Route a fresh two-way exchange to every selected peer and exclude spectators."""
        session = self.session
        for sender in session.sides:
            for peer in session.sides:
                if peer == sender:
                    continue
                for method in ('mouse', 'keyboard', 'command'):
                    with self.subTest(sender=sender, recipient=peer, method=method):
                        if method == 'command':
                            previous = next(side for side in session.sides if side not in (sender, peer))
                            run_action(session, sender, 'select_group_contact', which=previous)
                        else:
                            run_action(session, sender, 'show_system_log')
                        if method == 'mouse':
                            run_action(session, sender, 'select_group_contact', which=peer)
                        else:
                            action = 'select_with_keyboard' if method == 'keyboard' else 'select_with_command'
                            run_action(session, sender, action, which=peer)
                        run_action(session, peer, 'select_group_contact', which=sender)
                        text  = f'{sender} to {peer} after {method} selection'
                        reply = f'{peer} reply to {sender} after {method} selection'
                        run_action(session, sender, 'send_message', text=text)
                        run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
                        run_action(session, peer, 'send_message', text=reply)
                        run_action(session, sender, 'check_message', text=reply, direction=MsgDir.Incoming)
                        for spectator in session.sides:
                            if spectator not in (sender, peer):
                                run_action(session, spectator, 'check_message_absent', text=text)
                                run_action(session, spectator, 'check_message_absent', text=reply)

    def test_choosing_the_friends_suggestion_sends_to_the_group_when_the_id_matches_a_contact_name(self) -> None:
        """Reject the shared selector and deliver to Friends via its identified suggestion."""
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        group_id = json.loads((session.shared / 'alice.group.json').read_text())['id']
        run_action(session, User.Alice, 'select_group_contact', which=User.Chuck)
        run_action(session, User.Alice, 'change_nick_gui', nick=group_id)
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)

        for command in ('msg', 'rm', 'rmlogs'):
            with self.subTest(command=command):
                run_action(session, User.Alice, 'check_rejected_command',
                           text=f'/{command} {group_id}', value='is ambiguous')

        run_action(session, User.Alice, 'select_group_with_completion')
        text = 'Delivered to Friends after choosing its suggestion'
        run_action(session, User.Alice, 'send_group_message', text=text)
        run_action(session, User.Bob, 'check_group_message', text=text, direction=MsgDir.Incoming)
        for side in (User.Chuck, User.David):
            run_action(session, side, 'check_message_absent', text=text)


if __name__ == '__main__':
    unittest.main()
