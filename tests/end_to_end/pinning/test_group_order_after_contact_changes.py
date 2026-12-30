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


class TestGroupOrderAfterContactChanges(unittest.TestCase):
    """Keep normal and pinned group positions while contacts are added, renamed, or removed."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore migrated friends, create two groups, and prepare a disposable Bob Work friendship."""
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
        run_action(session, User.Bob, 'create_navigation_profile', text='Work')
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='friends', method='peer', count=0, order=['friends', 'peer', User.David, 'control'],
                   normal=['friends', 'peer', User.David, 'control'], pinned=[])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='control', enabled=True, order=['control', 'friends', 'peer', User.David],
                   normal=['friends', 'peer', User.David, 'control'], pinned=['control'])

    def test_keep_group_order_after_adding_renaming_or_removing_contact(self) -> None:
        """Append a working contact, rename group members, remove the extra pinned contact, and reopen both groups."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_contact', which=User.Bob, profile='migrated', method='work')
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, profile='work', method='migrated')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        normal = ['friends', 'peer', User.David, 'control', 'bob_work']
        order  = ['control', 'friends', 'peer', User.David, 'bob_work']
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=order, normal=normal, pinned=['control'])
        for target, method, nick in (('peer', 'gui', 'Zed Bob'), (User.David, 'command', 'Aaron David')):
            with self.subTest(renamed=target, method=method):
                run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
                run_action(session, User.Alice, f'change_nick_{method}', nick=nick)
                run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                           order=order, normal=normal, pinned=['control'])
                self.check_groups()
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which=User.Bob, method='work')
        run_action(session, User.Bob, 'select_navigation_contact', profile='work', which=User.Alice, method='migrated')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} uses the extra contact alongside two ordered groups'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='bob_work', enabled=True, order=['control', 'bob_work', 'friends', 'peer', User.David],
                   normal=normal, pinned=['control', 'bob_work'])
        run_action(session, User.Alice, 'remove_contact', method='gui')
        run_action(session, User.Alice, 'check_removed_contact')
        self.check_surviving_order()
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        self.check_surviving_order()
        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'group order after contact changes', migrated=True)
        for group, select, send, check, recipients in (
                ('Friends', 'select_group', 'send_group_message', 'check_group_message', (User.Bob, User.David)),
                ('Side Room', 'select_control_group', 'send_control_group_message', 'check_control_group_message', (User.Bob,))):
            run_action(session, User.Alice, select)
            text = f'{group} keeps its original route after contact changes and restart'
            run_action(session, User.Alice, send, text=text)
            for side in recipients:
                run_action(session, side, check, text=text, direction=MsgDir.Incoming)
            run_action(session, User.Chuck, 'check_group_message_absent', text=text)
            if group == 'Side Room':
                run_action(session, User.David, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')

    def check_groups(self) -> None:
        """Require both groups' original identities and exact memberships on every member's endpoints."""
        run_action(self.session, User.Bob, 'select_migration_contact', which=User.Alice, profile='new')
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(self.session, side, 'check_group_membership', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for side, members in ((User.Alice, [User.Bob]), (User.Bob, [User.Alice])):
            run_action(self.session, side, 'check_group_membership', which='control', name='Side Room', members=members,
                       member_profiles={User.Alice: 'migrated'})

    def check_surviving_order(self) -> None:
        """Retain both groups' positions and the migrated contacts' original Receiver identities."""
        for target in ('peer', User.David):
            run_action(self.session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
        run_action(self.session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=['control', 'friends', 'peer', User.David],
                   normal=['friends', 'peer', User.David, 'control'], pinned=['control'])
        self.check_groups()


if __name__ == '__main__':
    unittest.main()
