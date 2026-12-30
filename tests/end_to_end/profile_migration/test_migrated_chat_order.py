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
from tests.end_to_end.common.profile_migration import exchange_messages, migrate_contacts
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestMigratedChatOrder(unittest.TestCase):
    """Retain custom mixed chat order and pins while Bob moves to a new owning profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and keep a shared group with Chuck in Alice's source profile."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Chuck])
        run_action(session, User.Chuck, 'join_expanded_group', name='Friends', members=[User.Alice])
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', which='friends', method='peer',
                   count=0, order=['friends', 'peer', User.Chuck, User.David],
                   normal=['friends', 'peer', User.Chuck, User.David], pinned=[])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', which=User.Chuck, enabled=True,
                   order=[User.Chuck, 'friends', 'peer', User.David],
                   normal=['friends', 'peer', User.Chuck, User.David], pinned=[User.Chuck])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', which='friends', enabled=True,
                   order=[User.Chuck, 'friends', 'peer', User.David],
                   normal=['friends', 'peer', User.Chuck, User.David], pinned=[User.Chuck, 'friends'])
        for peer in ('peer', User.Chuck, User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=peer)

    def test_keep_chat_order_after_moving_contact_to_another_profile(self) -> None:
        """Keep both independent orderings and surviving routes through migration, restart, and unpinning."""
        session = self.session
        migrate_contacts(session, User.Alice, (User.Bob,))
        self.check_orders()
        for peer in (User.Bob, User.Chuck, User.David):
            with self.subTest(route=peer):
                exchange_messages(session, User.Alice, peer, 'custom chat order after migration', migrated=peer == User.Bob)
        for side in (User.Alice, User.Chuck):
            run_action(session, side, 'select_group')
        text = 'Friends retained by the source profile after migration'
        run_action(session, User.Alice, 'send_group_message', text=text)
        run_action(session, User.Chuck, 'check_group_message', text=text, direction=MsgDir.Incoming)
        self.check_orders()

        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        self.check_orders()
        run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=User.Chuck)
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', which=User.Chuck, enabled=False,
                   order=['friends', User.Chuck, User.David], normal=['friends', User.Chuck, User.David], pinned=['friends'])
        exchange_messages(session, User.Alice, User.Bob, 'migrated route after chat-order restart', migrated=True)
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=['peer'], normal=['peer'], pinned=[])

    def check_orders(self) -> None:
        """Check saved positions, visible sections, and which profile owns each Receiver identity."""
        session = self.session
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=['peer'], normal=['peer'], pinned=[])
        run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=User.Chuck)
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='old',
                   order=[User.Chuck, 'friends', User.David], normal=['friends', User.Chuck, User.David], pinned=[User.Chuck, 'friends'])


if __name__ == '__main__':
    unittest.main()
