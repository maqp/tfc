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


class TestGroupDetails(unittest.TestCase):
    """Keep local group names and membership drafts tied to their original group."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create a logged Alice/Bob/Chuck group."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck])
        for side in (User.Bob, User.Chuck):
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in (User.Alice, User.Bob, User.Chuck):
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_rename_group_from_settings_and_command(self) -> None:
        """Rename each local group twice while preserving its identity and saved messages."""
        before = 'alice group message before local renames'

        session = self.session
        run_action(session, User.Alice, 'send_group_message', text=before)
        for side in (User.Alice, User.Bob, User.Chuck):
            run_action(session, side, 'check_group_saved', text=before)
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            with self.subTest(installation=side):
                run_action(session, side, 'edit_group', name=f'{side} settings name', members=members)
                run_action(session, side, 'rename_group', name=f'{side} command name', members=members)
                run_action(session, side, 'check_group_saved', text=before)
        for sender in (User.Alice, User.Bob, User.Chuck):
            text = f'{sender} after both local group renames'
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in (User.Alice, User.Bob, User.Chuck):
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
            run_action(session, User.David, 'check_group_absent', text=text)

        session.restart()
        for side in (User.Alice, User.Bob, User.Chuck):
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'check_group_membership', name=f'{side} command name', members=members)
            run_action(session, side, 'check_group_saved', text=before)

    def test_cancel_renaming_group_and_adding_or_removing_members(self) -> None:
        """Cancel combined name, addition, and removal drafts without changing delivery."""
        session = self.session
        for side in (User.Alice, User.Bob, User.Chuck):
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            with self.subTest(installation=side):
                run_action(session, side, 'edit_group', name='Abandoned group name',
                           members=[members[0], User.David], method='cancel')
                run_action(session, side, 'check_group_membership', name='Friends', members=members)
        for sender in (User.Alice, User.Bob, User.Chuck):
            text = f'{sender} after canceled name and membership draft'
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in (User.Alice, User.Bob, User.Chuck):
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
            run_action(session, User.David, 'check_group_absent', text=text)


if __name__ == '__main__':
    unittest.main()
