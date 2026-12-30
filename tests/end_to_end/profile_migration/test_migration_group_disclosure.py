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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.profile_migration import (
    create_shared_migration_group,
    refresh_migration_group,
    retire_alice_group_profile,
)
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


class TestMigrationGroupDisclosure(unittest.TestCase):
    """Read the migration warning and demonstrate the disclosed account through real member lists."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four friends and establish their shared group independently."""
        self.session = load_test_users(self)
        create_shared_migration_group(self.session, excluded=User.Chuck)

    def test_warn_when_group_members_can_reveal_new_account_after_profile_move(self) -> None:
        """Show the prevention advice and prove that an excluded contact can still learn the new account."""
        session = self.session
        run_action(session, User.Alice, 'check_migration_warning')
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=True)
        retire_alice_group_profile(session, excluded=User.Chuck)
        for side, members in ((User.Bob, [User.Alice, User.Chuck, User.David]),
                              (User.David, [User.Alice, User.Bob, User.Chuck])):
            run_action(session, side, 'check_migration_group_membership', members=members)
        refresh_migration_group(session, observer=User.Chuck, revealed=True)
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, profile='new', online=True)
        run_action(session, User.Chuck, 'check_migration_unseen', owner=User.Alice)


if __name__ == '__main__':
    unittest.main()
