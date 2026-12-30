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

import os
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupInvitation(unittest.TestCase):
    """Join all three invited peers using the group announcement actually delivered to Relay."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four independent friends and have Alice create the four-person group."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        self.session = load_test_users(self)
        run_action(self.session, User.Alice, 'create_group_with_members')

    def test_join_from_an_invitation_and_show_one_notice_on_receiver(self) -> None:
        """Join from Relay invitations, show each join once, and keep delivery after reopening TFC."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_numeric_setting', setting='autoreplay_times', value=3)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Alice, 'watch_group_join_copies')
        for side in (User.Bob, User.Chuck, User.David):
            with self.subTest(invited_user=side):
                if side == User.Bob:
                    run_action(session, side, 'check_relay_group_activity', text='invited you to group',
                               value=User.Alice, members=[User.Chuck, User.David], method='whois')
                run_action(session, side, 'join_invited_group', method='validate' if side == User.Bob else '')
                if side == User.Bob:
                    run_action(session, side, 'check_relay_group_activity', text='You joined the group.',
                               members=[User.Alice, User.Chuck, User.David])
                    run_action(session, User.Alice, 'check_repeated_group_join')
                run_action(session, User.Alice, 'check_receiver_group_notice', text=f'{side.title()} joined the group.')
        run_action(session, User.Alice, 'check_receiver_group_notice', text='Bob joined the group.')
        for phase in ('after joining', 'after restart'):
            with self.subTest(phase=phase):
                if phase == 'after restart':
                    session.restart()
                for side in session.sides:
                    run_action(session, side, 'select_group')
                    run_action(session, side, 'check_group_membership', name='Friends',
                               members=[peer for peer in session.sides if peer != side])
                for sender in session.sides:
                    text = f'{sender} joined the received invitation {phase}'
                    run_action(session, sender, 'send_group_message', text=text)
                    for recipient in session.sides:
                        if recipient != sender:
                            run_action(session, recipient, 'check_group_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
