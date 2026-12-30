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
DEFAULT_SETTINGS = ('log_messages_by_default', 'show_notifications_by_default')


class TestContactDefaults(unittest.TestCase):
    """Apply saved defaults to new contacts without rewriting their confirmed policies later."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create two Work friendships under opposite saved defaults."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'open_settings_dialog')
            for setting in DEFAULT_SETTINGS:
                run_action(session, side, 'edit_bool_setting', setting=setting, enabled=side in (User.Alice, User.Chuck))
            run_action(session, side, 'edit_numeric_setting', setting='accept_files_by_default',
                       value=2 if side in (User.Alice, User.Chuck) else 0)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'create_navigation_profile', text='Work')
        for first, second in ((User.Alice, User.Bob), (User.Chuck, User.David)):
            first_id  = session.send(first, 'add_peer_contact', which=second, profile='work', method='work')
            second_id = session.send(second, 'add_peer_contact', which=first, profile='work', method='work')
            session.wait_result(first, first_id)
            session.wait_result(second, second_id)

    def test_apply_default_settings_to_new_contacts(self) -> None:
        """Observe logging, unread badges, and exact accepted/refused files before and after changing defaults."""
        session = self.session
        for phase in ('original defaults', 'changed defaults'):
            if phase == 'changed defaults':
                for side in session.sides:
                    run_action(session, side, 'open_settings_dialog')
                    for setting in DEFAULT_SETTINGS:
                        run_action(session, side, 'edit_bool_setting', setting=setting,
                                   enabled=side not in (User.Alice, User.Chuck))
                    run_action(session, side, 'edit_numeric_setting', setting='accept_files_by_default',
                               value=0 if side in (User.Alice, User.Chuck) else 2)
                    run_action(session, side, 'save_settings_changes')
            for receiver, sender in PEERS.items():
                enabled = receiver in (User.Alice, User.Chuck)
                with self.subTest(receiver=receiver, phase=phase, enabled=enabled):
                    for side, peer in ((receiver, sender), (sender, receiver)):
                        run_action(session, side, 'select_navigation_contact', profile='work', which=peer, method='work')
                    run_action(session, receiver, 'check_new_contact_defaults', enabled=enabled)
                    run_action(session, receiver, 'show_system_log')
                    text = f'{sender} new-contact policy for {receiver}: {phase}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                    run_action(session, receiver, 'check_unread_count', count=int(enabled))
                    for side in (sender, receiver):
                        action = 'check_saved_message' if side in (User.Alice, User.Chuck) else 'check_unsaved_message'
                        run_action(session, side, action, text=text)

                    run_action(session, receiver, 'select_navigation_contact', profile='work', which=sender, method='work')
                    run_action(session, receiver, 'check_unread_count', count=0)
                    file_name = f'{sender}-defaults-for-{receiver}-{phase.replace(" ", "-")}.bin'
                    run_action(session, receiver, 'watch_incoming_file' if enabled else 'watch_blocked_file')
                    run_action(session, sender, 'send_file', file_name=file_name)
                    run_action(session, receiver, 'check_file' if enabled else 'check_file_blocked', file_name=file_name)

        for side in session.sides:
            run_action(session, side, 'select_navigation_contact', profile='main', which=PEERS[side])
            peers = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_profile_contacts', profile='main', peers=peers)
        for sender, receiver in PEERS.items():
            text = f'{sender} original Main friendship after new-contact defaults'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
