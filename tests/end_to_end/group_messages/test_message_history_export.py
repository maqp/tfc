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


class TestGroupMessageHistoryExport(unittest.TestCase):
    """Export one group's ordered messages without exposing unrelated histories or unlogged text."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, their logged group, and independent Bob/Chuck group and direct controls."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Chuck, 'join_control_group')
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_export_only_selected_group_history_in_message_order(self) -> None:
        """Retain exact Unicode/multipart text once in order, with each endpoint's own allowed authors."""
        random_text = ''.join(random.Random(20261023).choices(string.ascii_letters + string.digits, k=3000))
        history     = ['alice group export first\n café e\u0301 東京 🙂 <b>literal &amp;</b>\nLast line',
                       'bob group export multipart\n' + random_text + '\n 👩🏽\u200d💻 and literal <i>&amp;</i>',
                       'chuck group export third\nLiteral <b>text &amp;</b>',
                       'david group export fourth']
        control = ['bob Side Room export first', 'chuck Side Room export reply']
        direct  = ['bob direct export control', 'chuck direct export reply']

        unlogged = 'alice unlogged group export exclusion'
        probe    = 'alice group export last'

        session = self.session
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'select_control_group')
        for sender, text in zip((User.Bob, User.Chuck), control, strict=True):
            run_action(session, sender, 'send_control_group_message', text=text)
            for side in (User.Bob, User.Chuck):
                run_action(session, side, 'check_control_group_saved', text=text)
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'select_group_contact', which=peer)
        for sender, text in zip((User.Bob, User.Chuck), direct, strict=True):
            run_action(session, sender, 'send_message', text=text)
            for side in (User.Bob, User.Chuck):
                run_action(session, side, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'select_group')
        for sender, text in zip(session.sides, history, strict=True):
            run_action(session, sender, 'send_group_message', text=text, method='paste', count=2 if sender == User.Bob else 1)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=text)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=False)
        run_action(session, User.Alice, 'send_group_message', text=unlogged)
        for side in session.sides:
            run_action(session, side, 'check_group_message', text=unlogged,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming)
            run_action(session, side, 'check_group_unsaved', text=unlogged)
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'send_group_message', text=probe)
        for side in session.sides:
            run_action(session, side, 'check_group_saved', text=probe)
        history.append(probe)

        session.restart()
        for side in session.sides:
            with self.subTest(viewer=side, group='Friends'):
                own = next(text for text in history if text.startswith(f'{side} '))
                run_action(session, side, 'select_group')
                run_action(session, side, 'load_group_history', method='button', keep=own, order=history,
                           missing=[*control, *direct, unlogged])
                run_action(session, side, 'export_group_history', method='ordered', keep=own.split('\n', 1)[0],
                           order=history, missing=[*control, *direct, unlogged])
        markers = [text.split('\n', 1)[0] for text in history]
        for side, own in zip((User.Bob, User.Chuck), control, strict=True):
            with self.subTest(viewer=side, group='Side Room'):
                run_action(session, side, 'select_control_group')
                run_action(session, side, 'export_group_history', method='ordered', keep=own, order=control,
                           missing=[*markers, *direct, unlogged])


if __name__ == '__main__':
    unittest.main()
