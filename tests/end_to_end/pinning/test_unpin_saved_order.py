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

import json
import os
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import create_replacement_migration_group, exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestUnpinSavedOrder(unittest.TestCase):
    """Restore saved normal positions without changing another populated profile's order."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore migrated friendships and add Bob and David separately under Alice's Work profile."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=target)
        create_replacement_migration_group(session)
        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        for peer in (User.Bob, User.David):
            alice_id = session.send(User.Alice, 'add_peer_contact', which=peer, profile='work')
            peer_id  = session.send(peer, 'add_peer_contact', which=User.Alice, profile='main', method='work')
            session.wait_result(User.Alice, alice_id)
            session.wait_result(peer, peer_id)
        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='work', which=User.David,
                   enabled=True, order=[User.David, User.Bob], normal=[User.Bob, User.David], pinned=[User.David])
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        migrated = json.loads((session.shared / 'alice.navigation_migrated_peer_address.json').read_text(encoding='utf-8'))
        work     = json.loads((session.shared / 'alice.navigation_work_bob_address.json').read_text(encoding='utf-8'))
        self.assertNotEqual(migrated['uid'], work['uid'])

    def test_unpin_into_saved_order_without_reordering_other_profiles(self) -> None:
        """Unpin from changed pinned orders while preserving distinct normal positions and other profile stores."""
        session = self.session
        normal_profiles = ['work', 'migrated', 'personal']
        run_action(session, User.Alice, 'drag_navigation_row', setting='profiles', which='work', method='migrated',
                   count=0, order=normal_profiles, normal=normal_profiles, pinned=[])
        for target, order, pinned in (('personal', ['personal', 'work', 'migrated'], ['personal']),
                                      ('migrated', ['personal', 'migrated', 'work'], ['personal', 'migrated'])):
            run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which=target, enabled=True,
                       order=order, normal=normal_profiles, pinned=pinned)
        run_action(session, User.Alice, 'drag_navigation_row', setting='profiles', which='migrated', method='personal',
                   count=0, order=['migrated', 'personal', 'work'], normal=normal_profiles,
                   pinned=['migrated', 'personal'])
        for target, order, pinned in (('personal', ['migrated', 'work', 'personal'], ['migrated']),
                                      ('migrated', normal_profiles, [])):
            with self.subTest(unpin_profile=target):
                run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which=target,
                           enabled=False, order=order, normal=normal_profiles, pinned=pinned)
                self.check_work_order()

        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        normal_chats = [User.David, 'peer', 'friends']
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which=User.David, method='peer', count=0, order=normal_chats, normal=normal_chats, pinned=[])
        changes: tuple[tuple[str, bool, list[str], list[str]], ...] = (
            ('peer', True, ['peer', User.David, 'friends'], ['peer']),
            (User.David, True, ['peer', User.David, 'friends'], ['peer', User.David]),
            ('peer', False, normal_chats, [User.David]),
            ('peer', True, normal_chats, [User.David, 'peer']),
            (User.David, False, ['peer', User.David, 'friends'], ['peer']),
            ('peer', False, normal_chats, []))
        for target, enabled, order, pinned in changes:
            with self.subTest(contact=target, pinned=enabled):
                run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
                run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                           which=target, enabled=enabled, order=order, normal=normal_chats, pinned=pinned)
                self.check_work_order()
                run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                           order=normal_profiles, normal=normal_profiles, pinned=[])

        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'unpinned migrated contact route', migrated=True)
            run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=peer)
            run_action(session, peer, 'select_navigation_contact', profile='old', which=User.Alice, method='work')
            text = f'Alice Work to {peer} after unpinning migrated chats'
            run_action(session, User.Alice, 'send_message', text=text)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            reply = f'{peer} reply only to Alice Work'
            run_action(session, peer, 'send_message', text=reply)
            run_action(session, User.Alice, 'check_message', text=reply, direction=MsgDir.Incoming)
        self.check_work_order()
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=normal_chats, normal=normal_chats, pinned=[])
        run_action(session, User.Chuck, 'check_migration_unseen')

    def check_work_order(self) -> None:
        """Require Work's complete normal order and pin section after switching back to its original Bob identity."""
        run_action(self.session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
        run_action(self.session, User.Alice, 'check_navigation_order', setting='conversations', profile='work',
                   order=[User.David, User.Bob], normal=[User.Bob, User.David], pinned=[User.David])


if __name__ == '__main__':
    unittest.main()
