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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupMessageDeletion(unittest.TestCase):
    """Remove a sent group message from every member's conversation and history."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create a shared group with logging enabled."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_delete_an_edited_group_message_for_every_member_and_keep_other_authors_messages(self) -> None:
        """Remove all versions from live and saved group history, including after restart."""
        session  = self.session
        original = 'alice group deleted original'
        edited   = 'alice group deleted replacement'
        controls = [f'{side} group kept message' for side in session.sides]
        for sender, text in [(User.Alice, original)] + list(zip(session.sides, controls)):
            run_action(session, sender, 'send_group_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=text)
        run_action(session, User.Alice, 'delete_message', text=original, method='capture')
        # Authenticate Bob's attempt as Bob while naming Alice's message identity.
        run_action(session, User.Bob, 'delete_message', text=controls[1], method='unrelated_request', which=User.Alice)
        probe = 'bob group reply after rejected deletion'
        run_action(session, User.Bob, 'send_group_message', text=probe)
        controls.append(probe)
        for side in session.sides:
            run_action(session, side, 'check_group_saved', text=probe)
            run_action(session, side, 'check_group_saved', text=original)
        # A deletion with the same identity in a direct chat must leave the group alone.
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(session, User.Alice, 'send_message', text='alice direct chat control')
        run_action(session, User.Alice, 'delete_message', text='alice direct chat control',
                   method='unrelated_request', which=User.Alice)
        run_action(session, User.Alice, 'send_message', text='alice direct chat after unrelated deletion')
        run_action(session, User.Bob, 'select_group_contact', which=User.Alice)
        run_action(session, User.Bob, 'check_message', text='alice direct chat after unrelated deletion', direction=MsgDir.Incoming)
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'check_group_saved', text=original)
        run_action(session, User.Alice, 'edit_message', text=original, keep=edited)
        for side in session.sides:
            run_action(session, side, 'check_group_saved', text=edited)
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group kept message',
                       order=[edited] + controls)
        run_action(session, User.Alice, 'delete_message', text=edited)
        for side in session.sides:
            run_action(session, side, 'check_deleted_group_message', which=User.Alice,
                       missing=[original, edited], order=controls)
        session.restart()
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'load_group_history', method='button', keep=f'{side} group kept message', order=controls,
                       missing=[original, edited])
            run_action(session, side, 'check_deleted_group_message', which=User.Alice,
                       missing=[original, edited], order=controls)
            run_action(session, side, 'search_scoped_messages', profile='main', which='group', method='history',
                       text='deleted', order=[], outgoing=[], senders=[])
            run_action(session, side, 'export_group_history', method='ordered', keep=f'{side} group kept message',
                       order=controls, missing=[original, edited])


if __name__ == '__main__':
    unittest.main()
