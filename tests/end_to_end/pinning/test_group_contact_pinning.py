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
from tests.end_to_end.common.profile_migration import create_replacement_migration_group
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupContactPinning(unittest.TestCase):
    """Pin two independent groups alongside contacts and restore their shared normal positions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore migrated friends and create separate three-person and two-person replacement groups."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        create_replacement_migration_group(session)
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='new')
        run_action(session, User.Alice, 'create_control_group', which=User.Bob)
        run_action(session, User.Bob, 'select_migration_contact', which=User.Alice, profile='new')
        run_action(session, User.Bob, 'join_expanded_group', which='control', name='Side Room', members=[User.Alice],
                   member_profiles={User.Alice: 'migrated'})
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='control', method='peer', count=0, order=['control', 'peer', User.David, 'friends'],
                   normal=['control', 'peer', User.David, 'friends'], pinned=[])

    def test_pin_and_unpin_groups_alongside_contacts(self) -> None:
        """Exercise none, some, and all pinned rows while both groups keep their own members and message routes."""
        session = self.session
        normal = ['control', 'peer', User.David, 'friends']
        changes: tuple[tuple[str, bool, list[str], list[str]], ...] = (
            ('friends', True, ['friends', 'control', 'peer', User.David], ['friends']),
            ('peer', True, ['friends', 'peer', 'control', User.David], ['friends', 'peer']),
            ('control', True, ['friends', 'peer', 'control', User.David], ['friends', 'peer', 'control']),
            (User.David, True, ['friends', 'peer', 'control', User.David], ['friends', 'peer', 'control', User.David]))
        for target, enabled, order, pinned in changes:
            with self.subTest(pin=target):
                run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                           which=target, enabled=enabled, order=order, normal=normal, pinned=pinned)
        self.check_group_routes('all chats pinned')

        unpins: tuple[tuple[str, bool, list[str], list[str]], ...] = (
            ('peer', False, ['friends', 'control', User.David, 'peer'], ['friends', 'control', User.David]),
            ('peer', True, ['friends', 'control', User.David, 'peer'], ['friends', 'control', User.David, 'peer']),
            ('friends', False, ['control', User.David, 'peer', 'friends'], ['control', User.David, 'peer']),
            ('control', False, [User.David, 'peer', 'control', 'friends'], [User.David, 'peer']),
            (User.David, False, ['peer', 'control', User.David, 'friends'], ['peer']),
            ('peer', False, normal, []))
        for target, enabled, order, pinned in unpins:
            with self.subTest(target=target, pinned=enabled):
                run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                           which=target, enabled=enabled, order=order, normal=normal, pinned=pinned)
        self.check_group_routes('all chats unpinned')
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=normal, normal=normal, pinned=[])

    def check_group_routes(self, phase: str) -> None:
        """Require exact membership and bidirectional group traffic without cross-group or excluded-user delivery."""
        session = self.session
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'check_group_membership', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for side, members in ((User.Alice, [User.Bob]), (User.Bob, [User.Alice])):
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'select_group')
            text = f'Friends from {sender} with {phase}'
            run_action(session, sender, 'send_group_message', text=text)
            for side in (receiver, User.David):
                run_action(session, side, 'check_group_message', text=text, direction=MsgDir.Incoming)
            run_action(session, User.Chuck, 'check_group_message_absent', text=text)
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'select_control_group')
            text = f'Side Room from {sender} with {phase}'
            run_action(session, sender, 'send_control_group_message', text=text)
            run_action(session, receiver, 'check_control_group_message', text=text, direction=MsgDir.Incoming)
            for side in (User.David, User.Chuck):
                run_action(session, side, 'check_group_message_absent', text=text)
                run_action(session, side, 'check_group_absent', which='control', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')


if __name__ == '__main__':
    unittest.main()
