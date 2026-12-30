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
from tests.end_to_end.common.profile_migration import exchange_messages, migrate_contacts
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestMigrationSourceDeletion(unittest.TestCase):
    """Retire the old profile only after its remaining contact is removed, retaining both migrated routes."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable files on Alice's future Bob/David routes."""
        self.session = load_test_users(self)
        for peer in (User.Bob, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(self.session, side, 'select_migration_contact', which=target, profile='old')
                run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)
            exchange_messages(self.session, User.Alice, peer, 'before source profile deletion')
        exchange_messages(self.session, User.Alice, User.Chuck, 'Chuck before selective migration')

    def test_remove_chuck_and_delete_alices_old_profile(self) -> None:
        """Keep the old public root reachable after contact removal, then withdraw it on profile deletion."""
        session = self.session
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=True)
        run_action(session, User.Chuck, 'probe_address_root', which=User.Bob, online=True)
        migrate_contacts(session, User.Alice, (User.Bob, User.David))
        run_action(session, User.Alice, 'check_migration_contacts', peers=[User.Bob, User.David], members=[User.Chuck])
        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'selected peer before source deletion', migrated=True)
        exchange_messages(session, User.Alice, User.Chuck, 'Chuck stayed in the old profile')
        run_action(session, User.Chuck, 'check_migration_unseen')

        run_action(session, User.Alice, 'remove_contact', method='gui')
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=True)
        run_action(session, User.Alice, 'delete_migration_source')
        old_address = json.loads((session.shared / 'alice.address.json').read_text(encoding='utf-8'))['address']
        wait_for_profile_route(session, old_address, online=False)
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)
        run_action(session, User.Chuck, 'probe_address_root', which=User.Bob, online=True)
        run_action(session, User.Chuck, 'check_migration_unseen')
        for peer in (User.Bob, User.David):
            with self.subTest(surviving_route=peer):
                exchange_messages(session, User.Alice, peer, 'after source profile deletion', migrated=True)
                for sender, recipient in ((User.Alice, peer), (peer, User.Alice)):
                    deliver_file(session, sender, recipient, f'{sender}-{recipient}-after-source-profile-deletion.bin')


if __name__ == '__main__':
    unittest.main()
