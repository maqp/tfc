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


class TestProfileContactPinning(unittest.TestCase):
    """Pin surviving profiles and contacts without changing their saved normal positions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four users, migrate Alice, create the replacement group, and add two empty profiles."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        create_replacement_migration_group(session)
        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='new')

    def test_pin_and_unpin_profiles_and_contacts(self) -> None:
        """Use real context menus, preserve exact orders on both endpoints, and keep every surviving route usable."""
        session = self.session

        normal_profiles = ['migrated', 'work', 'personal']
        run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                   order=normal_profiles, normal=normal_profiles, pinned=[])
        profile_changes: tuple[tuple[str, bool, list[str], list[str]], ...] = (
            ('personal', True, ['personal', 'migrated', 'work'], ['personal']),
            ('migrated', True, ['personal', 'migrated', 'work'], ['personal', 'migrated']),
            ('work', True, ['personal', 'migrated', 'work'], ['personal', 'migrated', 'work']),
            ('migrated', False, ['personal', 'work', 'migrated'], ['personal', 'work']),
            ('personal', False, ['work', 'migrated', 'personal'], ['work']),
            ('work', False, normal_profiles, []))
        for target, enabled, order, pinned in profile_changes:
            with self.subTest(profile=target, pinned=enabled):
                run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which=target,
                           enabled=enabled, order=order, normal=normal_profiles, pinned=pinned)

        normal_chats = ['peer', User.David, 'friends']
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=normal_chats, normal=normal_chats, pinned=[])
        contact_changes: tuple[tuple[str, bool, list[str], list[str]], ...] = (
            (User.David, True, [User.David, 'peer', 'friends'], [User.David]),
            ('peer', True, [User.David, 'peer', 'friends'], [User.David, 'peer']),
            (User.David, False, normal_chats, ['peer']),
            ('peer', False, normal_chats, []))
        for target, enabled, order, pinned in contact_changes:
            with self.subTest(contact=target, pinned=enabled):
                run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                           which=target, enabled=enabled, order=order, normal=normal_chats, pinned=pinned)
                run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                           order=normal_profiles, normal=normal_profiles, pinned=[])

        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'pin and unpin preserved migrated route', migrated=True)
        run_action(session, User.Alice, 'select_group')
        text = 'Pinning profiles and contacts preserved the replacement group'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=normal_chats, normal=normal_chats, pinned=[])
        run_action(session, User.Chuck, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')


if __name__ == '__main__':
    unittest.main()
