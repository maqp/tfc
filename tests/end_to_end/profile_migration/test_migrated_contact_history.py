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

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestMigratedContactHistory(unittest.TestCase):
    """Keep exact encrypted history and exports for hybrid/PSK contacts through migration and retirement."""

    session: FunctionalitySession
    orders: dict[str, list[str]]

    def setUp(self) -> None:
        """Prepare multipart histories and migration notices before either confirmation."""
        self.session = load_test_users(self)
        self.orders  = {}
        session = self.session
        body = '😀 👋🏽 日本語 e\u0301 ' + ' '.join(f'{index:04x}' for index in range(1000))
        for peer in (User.Bob, User.Chuck, User.David):
            for viewer, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, viewer, 'select_migration_contact', which=target, profile='old')
                run_action(session, viewer, 'save_contact_option', setting='logging', enabled=True)
            order: list[str] = []
            for viewer, target in ((User.Alice, peer), (peer, User.Alice)):
                text = f'migration-history {viewer} {target} before\n{body}'
                order.append(text)
                run_action(session, viewer, 'send_forwarding_source', text=text)
                run_action(session, target, 'check_message', text=text, direction=MsgDir.Incoming)
            self.orders[peer] = order

        run_action(session, User.Alice, 'request_profile_migration', peers=[User.Bob, User.David], owner=User.Alice)
        address = json.loads((session.shared / 'alice.migration_address.json').read_text(encoding='utf-8'))['address']
        notice  = ("This is an automated message. I'm migrating you to a new TFC address that starts with: "
                   f'{address[:28]}. See the Migration Request on Relay Program for the full address.')

        # Snapshot all packets after the automatic notice, before either migration confirmation.
        for peer in (User.Bob, User.Chuck, User.David):
            for viewer, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, viewer, 'select_migration_contact', which=target, profile='old')
                if peer != User.Chuck:
                    run_action(session, viewer, 'check_saved_message', text=notice)
                run_action(session, viewer, 'capture_migration_history', which=target, order=self.orders[peer])
        run_action(session, User.Chuck, 'check_message_absent', text=notice)

    def test_load_and_export_moved_contacts_history_after_restart_and_deleting_old_profile(self) -> None:
        """Retain packet bodies and message identities once under their new owners, with isolated loaded exports."""
        session = self.session
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'select_migration_contact', which=User.Alice, profile='old')
            run_action(session, peer, 'accept_migration_address', owner=User.Alice)
            run_action(session, User.Alice, 'select_migration_contact', which=peer, profile='old')
            run_action(session, User.Alice, 'complete_profile_migration', owner=User.Alice)
        self.check_histories('confirmed migration', loaded=False)
        self.restart_installations()
        self.check_histories('first restart', loaded=True)

        run_action(session, User.Alice, 'select_migration_contact', which=User.Chuck, profile='old')
        run_action(session, User.Alice, 'remove_contact', method='gui')
        run_action(session, User.Alice, 'delete_migration_source')
        self.check_histories('retired source profile', loaded=True, retired=True)
        self.restart_installations()
        self.check_histories('restart after retirement', loaded=True, retired=True)
        for peer in (User.Bob, User.David):
            exchange_messages(session, User.Alice, peer, 'after history profile retirement', migrated=True)

    def restart_installations(self) -> None:
        """Reopen the same saved installations with their exact surviving profile identities."""
        for side in self.session.sides:
            run_action(self.session, side, 'capture_migration_restart')
        self.session.restart()

    def check_histories(
            self,
            phase   : str,
            *,
            loaded  : bool,
            retired : bool = False,
            ) -> None:
        """Check both moved friendships and Chuck's unmigrated history at each migration step."""
        session = self.session
        for contact in (User.Bob, User.Chuck, User.David):
            viewers = (contact,) if retired and contact == User.Chuck else (User.Alice, contact)
            for viewer in viewers:
                peer    = contact if viewer == User.Alice else User.Alice
                profile = 'old' if contact == User.Chuck else 'new'
                order   = self.orders[contact]
                with self.subTest(phase=phase, viewer=viewer, peer=peer):
                    run_action(session, viewer, 'select_migration_contact', which=peer, profile=profile)
                    if loaded:
                        keep = next(text for text in order if text.startswith(f'migration-history {viewer} '))
                        run_action(session, viewer, 'load_history', method='command', keep=keep, order=order)
                    run_action(session, viewer, 'check_migration_history', which=peer, order=order,
                               method='loaded' if loaded else 'live')
                    if loaded:
                        missing: list[str] = []
                        for other, messages in self.orders.items():
                            if other != contact:
                                missing.extend(text.split('\n', 1)[0] for text in messages)
                        run_action(session, viewer, 'export_migration_history', order=order, missing=missing)


if __name__ == '__main__':
    unittest.main()
