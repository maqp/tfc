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
from tests.end_to_end.common.profile_migration import (
    create_shared_migration_group,
    refresh_migration_group,
    retire_alice_group_profile,
)
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestMigrationGroupRemoval(unittest.TestCase):
    """Prevent shared-group discovery by removing Alice or the excluded contact before migration."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four friends and verify Chuck can fetch Alice's original group account."""
        self.session = load_test_users(self)
        create_shared_migration_group(self.session, excluded=User.Chuck)

    def test_remove_contact_from_shared_groups_before_moving_to_new_profile(self) -> None:
        """Remove Alice from Bob/David's groups and deny Chuck her new account after real HTTP 200 fetches."""
        session = self.session
        for side, members in ((User.Bob, [User.Chuck, User.David]), (User.David, [User.Bob, User.Chuck])):
            run_action(session, side, 'select_group')
            run_action(session, side, 'edit_group', members=members)
        retire_alice_group_profile(session, excluded=User.Chuck)
        for side, members in ((User.Bob, [User.Chuck, User.David]), (User.David, [User.Bob, User.Chuck])):
            run_action(session, side, 'check_migration_group_membership', members=members)
        refresh_migration_group(session, observer=User.Chuck, revealed=False)

    def test_remove_excluded_contact_from_shared_groups_before_profile_move(self) -> None:
        """Remove Chuck instead and deny both membership fetches and subsequent group announcements."""
        session = self.session
        run_action(session, User.Chuck, 'watch_migration_group_notices')
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob, [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'select_group')
            run_action(session, side, 'edit_group', members=members)
        retire_alice_group_profile(session, excluded=User.Chuck)
        for side, members in ((User.Bob, [User.Alice, User.David]), (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'check_migration_group_membership', members=members)
        refresh_migration_group(session, observer=User.Chuck, revealed=False, status=403)
        run_action(session, User.Chuck, 'check_migration_group_notices')


if __name__ == '__main__':
    unittest.main()
