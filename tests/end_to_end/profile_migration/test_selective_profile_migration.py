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

from tests.end_to_end.common.blocking_checks import deliver_file
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import exchange_messages, migrate_contacts
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestSelectiveProfileMigration(unittest.TestCase):
    """Move Bob and David with existing hybrid/PSK keys while Chuck retains only the original friendship."""

    session: FunctionalitySession
    original_keys: dict[tuple[str, str], dict[str, str]]

    def setUp(self) -> None:
        """Restore all six friendships and capture each Alice friendship's keys before migration."""
        self.session       = load_test_users(self)
        self.original_keys = {}
        for peer in (User.Bob, User.Chuck, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(self.session, side, 'select_migration_contact', which=target, profile='old')
                run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)
                run_action(self.session, side, 'capture_contact_keys')
                record = self.session.shared / f'{side}.contact_keys.json'
                self.original_keys[(side, target)] = json.loads(record.read_text(encoding='utf-8'))
            exchange_messages(self.session, User.Alice, peer, 'before selective profile migration')

    def test_move_selected_contacts_to_new_profile(self) -> None:
        """Move only Bob/David, preserve every key and fingerprint, and deliver on both profile routes."""
        session = self.session
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=True)
        migrate_contacts(session, User.Alice, (User.Bob, User.David))
        run_action(session, User.Alice, 'check_migration_contacts', peers=[User.Bob, User.David], members=[User.Chuck])
        for peer in (User.Bob, User.Chuck, User.David):
            migrated = peer != User.Chuck
            with self.subTest(peer=peer, migrated=migrated):
                exchange_messages(session, User.Alice, peer, 'after selective profile migration', migrated=migrated)
                for side, target in ((User.Alice, peer), (peer, User.Alice)):
                    run_action(session, side, 'capture_contact_keys')
                    record = session.shared / f'{side}.contact_keys.json'
                    after  = json.loads(record.read_text(encoding='utf-8'))
                    before = dict(self.original_keys[(side, target)])
                    old_uid = before.pop('uid')
                    new_uid = after.pop('uid')
                    if migrated:
                        self.assertNotEqual(old_uid, new_uid, 'Migration kept the retired conversation identity')
                    else:
                        self.assertEqual(old_uid, new_uid, 'The excluded contact moved profiles')
                    self.assertEqual(before, after, 'Migration changed contact keys, fingerprints, or exchange status')
                    deliver_file(session, side, target, f'{side}-{target}-after-selective-profile-migration.bin')

        run_action(session, User.Chuck, 'check_migration_unseen', owner=User.Alice)
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=True)
        for peer in (User.Bob, User.David):
            for side, target in ((peer, User.Chuck), (User.Chuck, peer)):
                run_action(session, side, 'select_group_contact', which=target)
            for sender, recipient in ((peer, User.Chuck), (User.Chuck, peer)):
                text = f'{sender} to {recipient} after Alice selectively migrated'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Chuck, 'check_migration_unseen', owner=User.Alice)

    def test_moving_a_contact_to_another_profile_obeys_my_saved_password_rule(self) -> None:
        """Reject unauthorized migration actions and chat through the completed profile move."""
        session = self.session
        for phase, enabled, mover, peer in (('protected', True, User.Alice, User.Bob),
                                           ('relaxed', False, User.Chuck, User.David),
                                           ('restored', True, User.David, User.Bob)):
            with self.subTest(phase=phase, profile_owner=mover):
                if phase == 'restored':
                    run_action(session, mover, 'open_settings_dialog')
                    run_action(session, mover, 'edit_bool_setting', setting='auth_migrate_profile', enabled=False)
                    run_action(session, mover, 'save_settings_changes')
                    session.restart()

                run_action(session, mover, 'open_settings_dialog')
                run_action(session, mover, 'edit_bool_setting', setting='auth_migrate_profile', enabled=enabled)
                run_action(session, mover, 'save_settings_changes')
                for side in session.sides:
                    run_action(session, side, 'capture_migration_restart')
                session.restart()
                migrate_contacts(session, mover, (peer,), password_required=enabled)
                exchange_messages(session, mover, peer, f'after {phase} profile migration', migrated=True)
                for side in session.sides:
                    run_action(session, side, 'capture_migration_restart')


if __name__ == '__main__':
    unittest.main()
