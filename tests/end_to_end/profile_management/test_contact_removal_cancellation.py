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


class TestContactRemovalCancellation(unittest.TestCase):
    """Cancel protected removal from Contact Settings and the composer command."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and enable persisted messages and received files."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_cancel_contact_removal_and_continue_messaging(self) -> None:
        """Retain keys and histories on Cancel, then use the same friendship for messages and exact files."""
        session = self.session
        for method in ('gui', 'command'):
            with self.subTest(method=method):
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    original = f'{sender} original before canceled {method} contact removal'
                    run_action(session, sender, 'send_message', text=original)
                    run_action(session, recipient, 'check_message', text=original, direction=MsgDir.Incoming)
                    for side in session.sides:
                        run_action(session, side, 'check_saved_message', text=original)
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'capture_contact_keys')
                    run_action(session, side, 'capture_forwarding_baseline', profile='main', which=peer,
                               text=original, direction=MsgDir.Outgoing if side == User.Bob else MsgDir.Incoming, count=1)
                for side in session.sides:
                    run_action(session, side, 'cancel_contact_removal', method=method)
                    run_action(session, side, 'check_contact_keys', method='unchanged')
                    run_action(session, side, 'check_forwarding_unsent')
                    run_action(session, side, 'check_nonempty_profile')
                    run_action(session, side, 'check_peer_presence', online=True)

                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} message after canceled {method} contact removal'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
                    for side in session.sides:
                        run_action(session, side, 'check_saved_message', text=text)
                    file_name = f'{sender}-after-canceled-{method}-removal.bin'
                    run_action(session, recipient, 'watch_incoming_file')
                    run_action(session, sender, 'send_file', file_name=file_name)
                    run_action(session, recipient, 'check_file', file_name=file_name)
                for side in session.sides:
                    run_action(session, side, 'check_contact_keys', method='unchanged')
                    keep = f'{side} original before canceled {method} contact removal'
                    run_action(session, side, 'load_history', method='command', keep=keep)


class TestDeleteContactFromConversationMenu(unittest.TestCase):
    """Delete a contact only from the profile whose conversation menu was used."""

    def test_confirm_delete_contact_when_its_password_rule_is_off(self) -> None:
        """Keep Bob on Cancel and remove him only after clicking Delete contact."""
        session = load_test_users(self, sides=(User.Alice,))
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_remove_contact', enabled=False)
        run_action(session, User.Alice, 'save_settings_changes')

        for method in ('cancel_confirmation', 'confirm'):
            run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Chuck)
            run_action(session, User.Alice, 'delete_from_conversation_menu', which=User.Bob, method=method)

    def test_delete_contact_from_its_menu_and_keep_the_same_contact_in_work(self) -> None:
        """Delete Bob from Main and keep messaging Bob from Work and Chuck from Main."""
        session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        for method in ('wrong_password', 'switch_profiles'):
            run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Chuck)
            run_action(session, User.Alice, 'delete_from_conversation_menu', which=User.Bob, method=method)
        run_action(session, User.Alice, 'check_conversation_presence', profile='work', which=User.Bob, enabled=True)

        run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Chuck)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Alice, 'delete_from_conversation_menu', which=User.Bob, method='masked')
        run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Chuck)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=False)
        run_action(session, User.Alice, 'delete_from_conversation_menu', which=User.Bob, method='authenticate')

        for phase in ('after deletion', 'after reopening TFC'):
            if phase == 'after reopening TFC':
                session.restart()
            for profile, peer in (('main', User.Chuck), ('work', User.Bob)):
                run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=peer)
                if profile == 'main':
                    run_action(session, User.Alice, 'check_conversation_presence', profile='main', which=User.Bob,
                               enabled=False)
                run_action(session, peer, 'select_navigation_contact', profile='main', which=User.Alice,
                           method='work' if profile == 'work' else '')
                text = f'Alice to {peer} from {profile} {phase}'
                run_action(session, User.Alice, 'send_message', text=text)
                run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
                reply = f'{peer} to Alice in {profile} {phase}'
                run_action(session, peer, 'send_message', text=reply)
                run_action(session, User.Alice, 'check_message', text=reply, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
