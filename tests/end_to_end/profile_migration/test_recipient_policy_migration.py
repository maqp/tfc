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
from tests.end_to_end.common.profile_migration import exchange_messages, migrate_contacts
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


class TestRecipientPolicyMigration(unittest.TestCase):
    """Retain contact choices when local profiles move and peers accept a new account."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore three friends with different policy choices on the moving friendship."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_migration_contact', which=peer, profile='old')
            run_action(self.session, side, 'edit_recipient_policies', method='save',
                       whisper=side == User.Bob, expiry=side == User.Alice, deletion=side == User.Bob)

    def test_keep_recipient_choices_when_i_move_profiles_and_my_friend_accepts_my_new_address(self) -> None:
        """Preserve both endpoints' independent policies through migration, account change, and restart."""
        session = self.session
        migrate_contacts(session, User.Alice, (User.Bob,))
        for phase in ('after migration', 'after restart'):
            if phase == 'after restart':
                for side in session.sides:
                    run_action(session, side, 'capture_migration_restart')
                session.restart()
            for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                run_action(session, side, 'select_migration_contact', which=peer, profile='new')
                run_action(session, side, 'check_recipient_policies',
                           whisper=side == User.Bob, expiry=side == User.Alice, deletion=side == User.Bob)
            for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
                run_action(session, side, 'select_migration_contact', which=peer, profile='old')
                run_action(session, side, 'check_recipient_policies', whisper=True, expiry=True, deletion=True)
            exchange_messages(session, User.Alice, User.Bob, f'recipient policies {phase}', migrated=True)


if __name__ == '__main__':
    unittest.main()
