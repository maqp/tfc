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
from tests.end_to_end.common.profile_migration import create_replacement_migration_group, exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestProfileOrderAfterEdits(unittest.TestCase):
    """Keep surviving profile and chat positions through profile renames and deletions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore migrated friends and create two empty profiles for rename and deletion checks."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=target)
        create_replacement_migration_group(session)
        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which=User.David, method='peer', count=0, order=[User.David, 'peer', 'friends'],
                   normal=[User.David, 'peer', 'friends'], pinned=[])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='friends', enabled=True, order=['friends', User.David, 'peer'],
                   normal=[User.David, 'peer', 'friends'], pinned=['friends'])
        for target, pinned in (('personal', ['personal']), ('migrated', ['personal', 'migrated'])):
            run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which=target, enabled=True,
                       order=['personal', 'migrated', 'work'], normal=['migrated', 'work', 'personal'], pinned=pinned)

    def test_keep_pinned_profiles_and_chat_order_after_renaming_or_deleting_profile(self) -> None:
        """Rename by original identity, cancel deletion, then delete unpinned and pinned empty profiles."""
        session = self.session
        for target, name in (('migrated', 'Friends address'), ('personal', 'Leisure'), ('work', 'Projects')):
            with self.subTest(renamed=target):
                run_action(session, User.Alice, 'rename_navigation_profile', setting='profiles', which=target, value=name)
                self.check_chat_order()
                run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                           order=['personal', 'migrated', 'work'], normal=['migrated', 'work', 'personal'],
                           pinned=['personal', 'migrated'])
        run_action(session, User.Alice, 'delete_navigation_profile', setting='profiles', which='work', method='cancel')
        run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                   order=['personal', 'migrated', 'work'], normal=['migrated', 'work', 'personal'],
                   pinned=['personal', 'migrated'])
        for target, order, normal, pinned in (
                ('work', ['personal', 'migrated'], ['migrated', 'personal'], ['personal', 'migrated']),
                ('personal', ['migrated'], ['migrated'], ['migrated'])):
            with self.subTest(deleted=target):
                run_action(session, User.Alice, 'delete_navigation_profile', setting='profiles', which=target)
                self.check_chat_order()
                run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                           order=order, normal=normal, pinned=pinned)
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        self.check_chat_order()
        run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                   order=['migrated'], normal=['migrated'], pinned=['migrated'])
        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'renamed surviving profile after restart', migrated=True)
        run_action(session, User.Alice, 'select_group')
        text = 'Replacement group after deleting empty pinned and unpinned profiles'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Chuck, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')

    def check_chat_order(self) -> None:
        """Revisit both original migrated contact UIDs and the group's exact independent order."""
        for target in ('peer', User.David):
            run_action(self.session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
        run_action(self.session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=['friends', User.David, 'peer'], normal=[User.David, 'peer', 'friends'], pinned=['friends'])


if __name__ == '__main__':
    unittest.main()
