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


class TestPinningPersistence(unittest.TestCase):
    """Restore independent profile/chat normal and pinned orders from the original installations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, capture original identities, and create migrated contacts and a replacement group."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=target)
        create_replacement_migration_group(session)
        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')

    def test_keep_profile_and_chat_pins_and_order_after_restart(self) -> None:
        """Reopen with reordered pins, then unpin and reopen again to verify saved normal positions and routes."""
        session = self.session
        run_action(session, User.Alice, 'drag_navigation_row', setting='profiles', which='work', method='migrated',
                   count=0, order=['work', 'migrated', 'personal'], normal=['work', 'migrated', 'personal'], pinned=[])
        for target, order, pinned in (('personal', ['personal', 'work', 'migrated'], ['personal']),
                                      ('migrated', ['personal', 'migrated', 'work'], ['personal', 'migrated'])):
            run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which=target, enabled=True,
                       order=order, normal=['work', 'migrated', 'personal'], pinned=pinned)
        run_action(session, User.Alice, 'drag_navigation_row', setting='profiles', which='migrated', method='personal',
                   count=0, order=['migrated', 'personal', 'work'], normal=['work', 'migrated', 'personal'],
                   pinned=['migrated', 'personal'])
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which=User.David, method='peer', count=0, order=[User.David, 'peer', 'friends'],
                   normal=[User.David, 'peer', 'friends'], pinned=[])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='friends', enabled=True, order=['friends', User.David, 'peer'],
                   normal=[User.David, 'peer', 'friends'], pinned=['friends'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='peer', enabled=True, order=['friends', 'peer', User.David],
                   normal=[User.David, 'peer', 'friends'], pinned=['friends', 'peer'])
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='peer', method='friends', count=0, order=['peer', 'friends', User.David],
                   normal=[User.David, 'peer', 'friends'], pinned=['peer', 'friends'])
        self.restart_and_check(pinned=True)

        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='friends', enabled=False, order=['peer', User.David, 'friends'],
                   normal=[User.David, 'peer', 'friends'], pinned=['peer'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='peer', enabled=False, order=[User.David, 'peer', 'friends'],
                   normal=[User.David, 'peer', 'friends'], pinned=[])
        run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which='personal', enabled=False,
                   order=['migrated', 'work', 'personal'], normal=['work', 'migrated', 'personal'], pinned=['migrated'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which='migrated', enabled=False,
                   order=['work', 'migrated', 'personal'], normal=['work', 'migrated', 'personal'], pinned=[])
        self.restart_and_check(pinned=False)

    def restart_and_check(self, *, pinned: bool) -> None:
        """Require original profile/contact identities, exact replicated lists, and real traffic after restart."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
        profile_order = ['migrated', 'personal', 'work'] if pinned else ['work', 'migrated', 'personal']
        chat_order    = ['peer', 'friends', User.David] if pinned else [User.David, 'peer', 'friends']
        with self.subTest(restarted_with_pins=pinned):
            run_action(session, User.Alice, 'check_navigation_order', setting='profiles', order=profile_order,
                       normal=['work', 'migrated', 'personal'], pinned=['migrated', 'personal'] if pinned else [])
            run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                       order=chat_order, normal=[User.David, 'peer', 'friends'], pinned=['peer', 'friends'] if pinned else [])
            for peer in (User.Bob, User.David):
                exchange_messages(session, User.Alice, peer, f'restored pins={pinned}', migrated=True)
            run_action(session, User.Alice, 'select_group')
            text = f'Restored replacement group with pins={pinned}'
            run_action(session, User.Alice, 'send_group_message', text=text)
            for peer in (User.Bob, User.David):
                run_action(session, peer, 'check_group_message', text=text, direction=MsgDir.Incoming)
            run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                       order=chat_order, normal=[User.David, 'peer', 'friends'], pinned=['peer', 'friends'] if pinned else [])
            run_action(session, User.Chuck, 'check_group_message_absent', text=text)
            run_action(session, User.Chuck, 'check_migration_unseen')
            run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)


if __name__ == '__main__':
    unittest.main()
