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

from tests.end_to_end.common.blocking_checks import deliver_file
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import create_replacement_migration_group, exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestRetainedChuckFriendships(unittest.TestCase):
    """Keep Bob and David's original friendships usable without disclosing Alice's new account."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four users and prove both retained routes before retiring Alice's original profile."""
        self.session = load_test_users(self)

        session = self.session
        for peer in (User.Bob, User.David):
            exchange_messages(session, peer, User.Chuck, 'original friendship before Alice migrates')
            for side, target in ((peer, User.Chuck), (User.Chuck, peer)):
                run_action(session, side, 'select_migration_contact', which=target, profile='old')
                run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
        create_replacement_migration_group(session)

    def test_keep_bob_and_david_in_contact_with_chuck_after_alices_profile_migration(self) -> None:
        """Exchange messages and files on both friendships before and after restarting every installation."""
        self.check_friendships('after migration')
        for side in self.session.sides:
            run_action(self.session, side, 'capture_migration_restart')
        self.session.restart()
        self.check_friendships('after restart')

    def check_friendships(self, phase: str) -> None:
        """Use original Chuck routes alongside migrated Alice routes and the private replacement group."""
        session = self.session
        for peer in (User.Bob, User.David):
            with self.subTest(peer=peer, phase=phase):
                exchange_messages(session, peer, User.Chuck, phase)
                for sender, recipient in ((peer, User.Chuck), (User.Chuck, peer)):
                    name = f'{sender}-{recipient}-{phase.replace(" ", "-")}.bin'
                    deliver_file(session, sender, recipient, name)
                exchange_messages(session, User.Alice, peer, phase, migrated=True)

        run_action(session, User.Alice, 'select_group')
        text = f'Private replacement group still works {phase}'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Chuck, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_group_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)
        for peer in (User.Bob, User.David):
            run_action(session, User.Chuck, 'probe_address_root', which=peer, online=True)


if __name__ == '__main__':
    unittest.main()
