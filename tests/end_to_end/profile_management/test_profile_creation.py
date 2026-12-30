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
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestProfileCreation(unittest.TestCase):
    """Create and rename independent profiles while preserving each original messaging route."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select Main chats before testing empty-profile selection."""
        self.session = load_test_users(self)
        for side, peer in PEERS.items():
            run_action(self.session, side, 'select_group_contact', which=peer)

    def test_create_and_rename_profile(self) -> None:
        """Reject duplicate names, preserve the renamed account, and keep Main contacts separate."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_create_profile', enabled=True)
        run_action(session, User.Alice, 'save_settings_changes')
        for side in session.sides:
            with self.subTest(installation=side):
                run_action(session, side, 'create_extra_profile')
                run_action(session, side, 'rename_and_select_profile')
                run_action(session, side, 'select_group_contact', which=PEERS[side])

        for sender, receiver in PEERS.items():
            with self.subTest(sender=sender, original_route=receiver):
                text = f'{sender} Main message after creating and renaming Projects'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_correct_an_oversized_name_to_create_a_profile(self) -> None:
        """Keep the draft and create only Work on Transmitter, Receiver, and Relay after correction."""
        run_action(self.session, User.Alice, 'create_extra_profile', method='oversized-pastes')

    def test_profile_changes_obey_my_saved_password_rules(self) -> None:
        """Keep profiles through rejection and apply approved changes on all three programs."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                for key in ('auth_create_profile', 'auth_profile_settings', 'auth_delete_profile',
                            'auth_profile_online'):
                    run_action(session, User.Alice, 'edit_bool_setting', setting=key, enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                for side in (User.Alice, User.Bob):
                    run_action(session, side, 'prepare_settings_contact')

                policy = {'method': 'check_password_policy', 'enabled': enabled}
                run_action(session, User.Alice, 'create_extra_profile', **policy)
                run_action(session, User.Alice, 'rename_and_select_profile', **policy)
                run_action(session, User.Alice, 'delete_extra_profile', **policy)
                run_action(session, User.Alice, 'set_profile_online', profile='main', online=False, **policy)
                run_action(session, User.Alice, 'set_profile_online', profile='main', online=True, **policy)
                run_action(session, User.Alice, 'prepare_settings_contact')
                text = f'Main can chat after {phase} profile changes'
                run_action(session, User.Alice, 'send_message', text=text)
                run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
