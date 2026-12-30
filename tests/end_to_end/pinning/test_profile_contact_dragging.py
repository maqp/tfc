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
from tests.end_to_end.common.statics import User


class TestProfileContactDragging(unittest.TestCase):
    """Commit native drops in normal and pinned sections using surviving migration identities."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated friends, retire Alice's old profile, and create three surviving profiles."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=target)
        create_replacement_migration_group(session)
        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')

    def test_drag_profiles_and_contacts_into_new_orders(self) -> None:
        """Move rows in both directions while checking the drop signal, preview, stored positions, and replicas."""
        session = self.session
        profile_drops: tuple[tuple[str, str, int, list[str]], ...] = (
            ('personal', 'migrated', 0, ['personal', 'migrated', 'work']),
            ('personal', 'work', 2, ['migrated', 'work', 'personal']),
            ('work', 'migrated', 0, ['work', 'migrated', 'personal']))
        for source, neighbor, index, order in profile_drops:
            with self.subTest(profile=source, index=index):
                run_action(session, User.Alice, 'drag_navigation_row', setting='profiles', which=source,
                           method=neighbor, count=index, order=order, normal=order, pinned=[])
        normal_profiles = ['work', 'migrated', 'personal']
        for target, order, pinned in (('personal', ['personal', 'work', 'migrated'], ['personal']),
                                      ('migrated', ['personal', 'migrated', 'work'], ['personal', 'migrated'])):
            run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which=target, enabled=True,
                       order=order, normal=normal_profiles, pinned=pinned)
        for index, pinned in ((0, ['migrated', 'personal']), (1, ['personal', 'migrated'])):
            with self.subTest(pinned_profiles=pinned):
                run_action(session, User.Alice, 'drag_navigation_row', setting='profiles', which='migrated',
                           method='personal', count=index, order=pinned + ['work'],
                           normal=normal_profiles, pinned=pinned)

        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        for index, order in ((0, [User.David, 'peer', 'friends']), (1, ['peer', User.David, 'friends']),
                             (0, [User.David, 'peer', 'friends'])):
            with self.subTest(normal_chats=order):
                run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                           which=User.David, method='peer', count=index, order=order, normal=order, pinned=[])
        normal_chats = [User.David, 'peer', 'friends']
        for target, pinned in (('peer', ['peer']), (User.David, ['peer', User.David])):
            run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                       which=target, enabled=True, order=['peer', User.David, 'friends'],
                       normal=normal_chats, pinned=pinned)
        for index, pinned in ((0, [User.David, 'peer']), (1, ['peer', User.David])):
            with self.subTest(pinned_chats=pinned):
                run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                           which=User.David, method='peer', count=index, order=pinned + ['friends'],
                           normal=normal_chats, pinned=pinned)

        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'native drop kept migrated message route', migrated=True)
        run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                   order=['personal', 'migrated', 'work'], normal=normal_profiles, pinned=['personal', 'migrated'])
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=['peer', User.David, 'friends'], normal=normal_chats, pinned=['peer', User.David])
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'check_group_membership', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        run_action(session, User.Chuck, 'check_migration_unseen')


if __name__ == '__main__':
    unittest.main()
