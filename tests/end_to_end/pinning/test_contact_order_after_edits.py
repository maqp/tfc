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


class TestContactOrderAfterEdits(unittest.TestCase):
    """Append new contacts and retain surviving mixed chat positions when contacts are renamed or removed."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore independent migrated friends and give Bob an extra account for a disposable contact."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        for target in ('peer', User.David):
            run_action(session, User.Alice, 'select_navigation_contact', profile='old', which=target)
        create_replacement_migration_group(session)
        run_action(session, User.Bob, 'create_navigation_profile', text='Work')
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which='peer')
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='friends', method='peer', count=0, order=['friends', 'peer', User.David],
                   normal=['friends', 'peer', User.David], pinned=[])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which=User.David, enabled=True, order=[User.David, 'friends', 'peer'],
                   normal=['friends', 'peer', User.David], pinned=[User.David])

    def test_keep_chat_order_after_adding_renaming_or_removing_contact(self) -> None:
        """Keep saved positions across an actual key exchange, both rename controls, and pinned-contact removal."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_contact', which=User.Bob, profile='migrated', method='work')
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, profile='work', method='migrated')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=[User.David, 'friends', 'peer', 'bob_work'],
                   normal=['friends', 'peer', User.David, 'bob_work'], pinned=[User.David])
        for target, method, nick in (('peer', 'gui', 'Zed Bob'), (User.David, 'command', 'Aaron David')):
            with self.subTest(renamed=target, method=method):
                run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
                run_action(session, User.Alice, f'change_nick_{method}', nick=nick)
                run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                           order=[User.David, 'friends', 'peer', 'bob_work'],
                           normal=['friends', 'peer', User.David, 'bob_work'], pinned=[User.David])
        run_action(session, User.Alice, 'select_navigation_contact', profile='migrated', which=User.Bob, method='work')
        run_action(session, User.Alice, 'change_nick_gui', nick='Aaron Work Bob')
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='bob_work', enabled=True, order=[User.David, 'bob_work', 'friends', 'peer'],
                   normal=['friends', 'peer', User.David, 'bob_work'], pinned=[User.David, 'bob_work'])
        run_action(session, User.Bob, 'select_navigation_contact', profile='work', which=User.Alice, method='migrated')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} uses the new Bob Work friendship'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'remove_contact', method='gui')
        run_action(session, User.Alice, 'check_removed_contact')
        self.check_surviving_order()
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        self.check_surviving_order()
        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'surviving contact order after restart', migrated=True)
        run_action(session, User.Alice, 'select_group')
        text = 'Original replacement group after adding renaming and removing Bob Work'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Chuck, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')

    def check_surviving_order(self) -> None:
        """Keep both migrated UIDs, the remaining pin, and the group's exact original membership."""
        for target in ('peer', User.David):
            run_action(self.session, User.Alice, 'select_navigation_contact', profile='migrated', which=target)
        run_action(self.session, User.Alice, 'check_navigation_order', setting='conversations', profile='migrated',
                   order=[User.David, 'friends', 'peer'], normal=['friends', 'peer', User.David], pinned=[User.David])
        run_action(self.session, User.Alice, 'check_group_membership', name='Friends', members=[User.Bob, User.David])


if __name__ == '__main__':
    unittest.main()
