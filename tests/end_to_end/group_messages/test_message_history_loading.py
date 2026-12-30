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


class TestGroupMessageHistoryLoading(unittest.TestCase):
    """Require password approval before showing saved-only group transcripts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create a logged group with protected manual history access."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_bool_setting', setting='ask_password_for_log_access', enabled=True)
            run_action(session, side, 'edit_bool_setting', setting='load_message_log_automatically', enabled=False)
            run_action(session, side, 'save_settings_changes')

    def test_enter_password_to_load_saved_group_messages(self) -> None:
        """Reject wrong passwords and Cancel, then authenticate button and command loads on every installation."""
        unlogged = 'alice unlogged group history exclusion'
        probe    = 'bob saved group history loading probe'

        session = self.session
        saved   = [f'{side} protected group history\n café e\u0301 東京 🙂 <b>literal &amp;</b>' for side in session.sides]
        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_group_message', text=text, method='paste', count=1)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=False)
        run_action(session, User.Alice, 'send_group_message', text=unlogged)
        for side in session.sides:
            run_action(session, side, 'check_group_message', text=unlogged,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming)
            run_action(session, side, 'check_group_unsaved', text=unlogged)
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        run_action(session, User.Bob, 'send_group_message', text=probe)
        for side in session.sides:
            run_action(session, side, 'check_group_saved', text=probe)

        session.restart()
        for side, own in zip(session.sides, saved, strict=True):
            with self.subTest(viewer=side):
                run_action(session, side, 'select_group')
                run_action(session, side, 'check_group_log_access', keep=own, order=[*saved, probe], missing=[unlogged])
                run_action(session, side, 'reset_group_view')
                run_action(session, side, 'load_group_history', method='command', keep=own,
                           order=[*saved, probe], missing=[unlogged])


if __name__ == '__main__':
    unittest.main()
