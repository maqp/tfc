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
from tests.end_to_end.common.statics import User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestGroupMessageNavigation(unittest.TestCase):
    """Switch real conversation panes without mixing messages or losing unsent text."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create two independent four-person groups."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Bob, 'edit_group', which='control', name='Side Room', members=[User.Alice, User.Chuck, User.David])
        for side in (User.Alice, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', which='control', name='Side Room', members=members)
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=members)
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_switch_between_group_and_direct_chat_without_mixing_messages(self) -> None:
        """Keep each member's group, direct, and System Log panes distinct while retaining scroll position."""
        session = self.session

        group_messages: list[str] = []
        for sender in session.sides:
            text = f'{sender} group navigation transcript\n' + '\n'.join(
                f'{sender} scroll line {index:02d}' for index in range(80))
            run_action(session, sender, 'send_group_message', text=text, method='paste')
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)
            group_messages.append(text)
        control = 'bob Side Room navigation control'
        run_action(session, User.Bob, 'select_control_group')
        run_action(session, User.Bob, 'send_control_group_message', text=control)
        for side in session.sides:
            run_action(session, side, 'check_control_group_saved', text=control)

        direct_messages = [f'{side} direct navigation control' for side in session.sides]
        for side in session.sides:
            run_action(session, side, 'select_group_contact', which=PEERS[side])
        for sender, text in zip(session.sides, direct_messages, strict=True):
            run_action(session, sender, 'send_message', text=text)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)
        for side, group_text, direct_text in zip(session.sides, group_messages, direct_messages, strict=True):
            with self.subTest(viewer=side):
                run_action(session, side, 'select_group')
                run_action(session, side, 'check_group_view', keep=group_text, missing=[*direct_messages, control])
                run_action(session, side, 'check_group_scroll')
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, side, 'check_group_view', keep=direct_text, missing=[*group_messages, control])
                run_action(session, side, 'show_system_log')
                run_action(session, side, 'check_group_system_log', missing=[*group_messages, *direct_messages, control])
                run_action(session, side, 'select_group')
                run_action(session, side, 'check_group_view', keep=group_text, missing=[*direct_messages, control])

    def test_switch_groups_without_losing_unsent_messages(self) -> None:
        """Retain each member's exact unsent Unicode draft without changing any live or saved message."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', count=0)
            run_action(session, side, 'write_group_draft', text=f'Unsent {side} group draft\n café 東京 🙂  ')
        for side in session.sides:
            with self.subTest(viewer=side):
                text = f'Unsent {side} group draft\n café 東京 🙂  '
                for _ in range(3):
                    run_action(session, side, 'select_control_group')
                    run_action(session, side, 'check_group_draft', which='control', text=text)
                    run_action(session, side, 'select_group')
                    run_action(session, side, 'check_group_draft', text=text)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')


if __name__ == '__main__':
    unittest.main()
