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
import unittest

from tests.end_to_end.common.blocking_checks import deliver_file, wait_for_profile_route
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import (
    create_shared_migration_group,
    exchange_messages,
    refresh_migration_group,
    retire_alice_group_profile,
)
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestRetiredProfilePrivacy(unittest.TestCase):
    """Keep Alice's retired account offline while Bob and David use her new profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, remove Alice from shared groups, and retire her original account."""
        self.session = load_test_users(self)
        session = self.session
        create_shared_migration_group(session, excluded=User.Chuck)
        for side, members in ((User.Bob, [User.Chuck, User.David]), (User.David, [User.Bob, User.Chuck])):
            run_action(session, side, 'select_group')
            run_action(session, side, 'edit_group', members=members)
        for peer in (User.Bob, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, side, 'select_migration_contact', which=target, profile='old')
                run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
        retire_alice_group_profile(session, excluded=User.Chuck)

    def test_keep_alices_old_profile_unreachable_to_chuck_while_new_profile_is_online(self) -> None:
        """Check the retired address during traffic, an online state change, and restart."""
        session = self.session
        self.check_privacy('before taking the new profile offline')
        address = json.loads((session.shared / 'alice.migration_address.json').read_text(encoding='utf-8'))['address']
        run_action(session, User.Alice, 'set_profile_online', profile='migrated', online=False)
        wait_for_profile_route(session, address, online=False)
        run_action(session, User.Bob, 'check_peer_presence', online=False)
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)
        run_action(session, User.Alice, 'set_profile_online', profile='migrated', online=True)
        wait_for_profile_route(session, address, online=True)
        self.check_privacy('after bringing new profile online')

        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        self.check_privacy('after restarting installations')

    def check_privacy(self, phase: str) -> None:
        """Observe both public roots and real migrated traffic before checking Chuck's refreshed group graph."""
        session = self.session
        with self.subTest(phase=phase):
            run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)
            run_action(session, User.Bob, 'probe_address_root', which=User.Alice, profile='new', online=True)
            for peer in (User.Bob, User.David):
                exchange_messages(session, User.Alice, peer, phase, migrated=True)
                run_action(session, peer, 'check_peer_presence', online=True)
                for sender, recipient in ((User.Alice, peer), (peer, User.Alice)):
                    file_name = f'{sender}-{recipient}-{phase.replace(" ", "-")}.bin'
                    deliver_file(session, sender, recipient, file_name)
            refresh_migration_group(session, observer=User.Chuck, revealed=False)
            run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)
            run_action(session, User.Chuck, 'probe_address_root', which=User.Bob, online=True)
            run_action(session, User.Chuck, 'check_migration_unseen')


if __name__ == '__main__':
    unittest.main()
