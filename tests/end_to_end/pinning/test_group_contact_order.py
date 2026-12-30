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


class TestGroupContactOrder(unittest.TestCase):
    """Reorder two groups and contacts while retaining their independent members and routes."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated friends, migrate Alice, and create two groups with different memberships."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=target)
        create_replacement_migration_group(session)
        run_action(session, User.Alice, 'create_control_group', which=User.Bob)
        run_action(session, User.Bob, 'select_migration_contact', which=User.Alice, profile='new')
        run_action(session, User.Bob, 'join_expanded_group', which='control', name='Side Room', members=[User.Alice],
                   member_profiles={User.Alice: 'migrated'})

    def test_reorder_groups_and_contacts_without_changing_group_members(self) -> None:
        """Drag both directions in normal and pinned sections, restart, and unpin into the saved mixed order."""
        session = self.session
        normal  = ['peer', User.David, 'friends', 'control']
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=normal, normal=normal, pinned=[])
        moves: tuple[tuple[str, str, int, list[str]], ...] = (
            ('control', 'peer', 0, ['control', 'peer', User.David, 'friends']),
            ('control', 'friends', 3, normal),
            ('friends', 'peer', 0, ['friends', 'peer', User.David, 'control']),
            (User.David, 'friends', 0, [User.David, 'friends', 'peer', 'control']))
        for target, neighbor, index, order in moves:
            with self.subTest(drag=target, neighbor=neighbor):
                run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                           which=target, method=neighbor, count=index, order=order, normal=order, pinned=[])
        normal = [User.David, 'friends', 'peer', 'control']
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='control', enabled=True, order=['control', User.David, 'friends', 'peer'],
                   normal=normal, pinned=['control'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='peer', enabled=True, order=['control', 'peer', User.David, 'friends'],
                   normal=normal, pinned=['control', 'peer'])
        for target, neighbor, index, pins in (('peer', 'control', 0, ['peer', 'control']),
                                               ('peer', 'control', 1, ['control', 'peer'])):
            run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                       which=target, method=neighbor, count=index, order=pins + [User.David, 'friends'],
                       normal=normal, pinned=pins)
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='friends', method=User.David, count=0, order=['control', 'peer', 'friends', User.David],
                   normal=['friends', User.David, 'peer', 'control'], pinned=['control', 'peer'])
        self.check_group_routes('before restart')
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
        normal = ['friends', User.David, 'peer', 'control']
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=['control', 'peer', 'friends', User.David], normal=normal, pinned=['control', 'peer'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='control', enabled=False, order=['peer', 'friends', User.David, 'control'],
                   normal=normal, pinned=['peer'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='peer', enabled=False, order=normal, normal=normal, pinned=[])
        self.check_group_routes('after restart and unpinning')
        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'reordered mixed chats', migrated=True)

    def check_group_routes(self, phase: str) -> None:
        """Require exact memberships and bidirectional traffic confined to each group's original recipients."""
        session = self.session
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'check_group_membership', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for side, members in ((User.Alice, [User.Bob]), (User.Bob, [User.Alice])):
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'select_group')
            text = f'Friends from {sender} {phase}'
            run_action(session, sender, 'send_group_message', text=text)
            for side in (recipient, User.David):
                run_action(session, side, 'check_group_message', text=text, direction=MsgDir.Incoming)
            run_action(session, User.Chuck, 'check_group_message_absent', text=text)
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'select_control_group')
            text = f'Side Room from {sender} {phase}'
            run_action(session, sender, 'send_control_group_message', text=text)
            run_action(session, recipient, 'check_control_group_message', text=text, direction=MsgDir.Incoming)
            for side in (User.David, User.Chuck):
                run_action(session, side, 'check_group_message_absent', text=text)
                run_action(session, side, 'check_group_absent', which='control', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')


if __name__ == '__main__':
    unittest.main()
