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

import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import migrate_contacts
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestReplacementMigrationGroup(unittest.TestCase):
    """Create a new group under Alice's migrated account without adding Chuck."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore the six friendships, move Bob/David, and delete Alice's old profile after removing Chuck."""
        self.session = load_test_users(self)
        session = self.session
        migrate_contacts(session, User.Alice, (User.Bob, User.David))
        run_action(session, User.Alice, 'select_migration_contact', which=User.Chuck, profile='old')
        run_action(session, User.Alice, 'remove_contact', method='gui')
        run_action(session, User.Alice, 'delete_migration_source')
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='new')

    def test_create_group_for_alice_bob_and_david_without_chuck(self) -> None:
        """Create and join through the visible forms, then require exact migrated membership on all programs."""
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.David])
        for side, members in ((User.Bob, [User.Alice, User.David]), (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'select_migration_contact', which=User.Alice, profile='new')
            run_action(session, side, 'join_expanded_group', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            with self.subTest(member=side):
                run_action(session, side, 'check_group_membership', name='Friends', members=members,
                           member_profiles={User.Alice: 'migrated'})
                run_action(session, side, 'check_migration_group_membership', members=members)

        run_action(session, User.Alice, 'select_group')
        text = 'New Alice Bob David group excludes Chuck'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Chuck, 'check_group_absent', text=text)
        run_action(session, User.Chuck, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)


if __name__ == '__main__':
    unittest.main()
