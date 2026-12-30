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
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


DEFAULTS = ('respect_whisper_msg_by_default', 'respect_self_destruct_msg_by_default', 'del_msg_on_request')


class TestRecipientPolicyDefaults(unittest.TestCase):
    """Initialize contact choices from defaults and save changes through Contact Settings."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob with their established Main friendship."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_new_contacts_use_my_defaults_while_existing_contacts_keep_their_choices(self) -> None:
        """Save opposite defaults, add Work contacts, and retain canceled and saved overrides after restart."""
        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'check_recipient_policies', whisper=True, expiry=True, deletion=True)
            run_action(session, side, 'open_settings_dialog')
            for setting, enabled in zip(DEFAULTS, (side == User.Bob, side == User.Alice, side == User.Bob), strict=True):
                run_action(session, side, 'edit_bool_setting', setting=setting, enabled=enabled)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'check_recipient_policies', whisper=True, expiry=True, deletion=True)
            run_action(session, side, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', which=User.Bob, profile='work', method='work')
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, profile='work', method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='work', which=peer, method='work')
            run_action(session, side, 'check_recipient_policies',
                       whisper=side == User.Bob, expiry=side == User.Alice, deletion=side == User.Bob)
            run_action(session, side, 'open_settings_dialog')
            for setting in DEFAULTS:
                run_action(session, side, 'edit_bool_setting', setting=setting, enabled=True)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'check_recipient_policies',
                       whisper=side == User.Bob, expiry=side == User.Alice, deletion=side == User.Bob)
            for method in ('cancel', 'save'):
                run_action(session, side, 'edit_recipient_policies', method=method,
                           whisper=side == User.Alice, expiry=side == User.Bob, deletion=side == User.Alice)
        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for profile in ('work', 'main'):
                run_action(session, side, 'select_navigation_contact', profile=profile, which=peer,
                           method='work' if profile == 'work' else '')
                run_action(session, side, 'check_recipient_policies',
                           whisper=profile == 'main' or side == User.Alice,
                           expiry=profile == 'main' or side == User.Bob,
                           deletion=profile == 'main' or side == User.Alice)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='work', which=peer, method='work')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} Work message after recipient policy restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_each_recipient_choice_asks_for_my_password_only_when_logging_changes_are_protected(self) -> None:
        """Save each Work choice with and without protection and verify isolation after restart."""
        session  = self.session
        defaults = {'whisper': True, 'expiry': True, 'deletion': True}
        choices  = defaults.copy()

        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
        run_action(session, User.Alice, 'check_recipient_policies', **defaults)
        for protected in (True, False):
            run_action(session, User.Alice, 'open_settings_dialog')
            if protected:
                run_action(session, User.Alice, 'check_bool_setting', setting='auth_contact_message_logging', enabled=True)
                run_action(session, User.Alice, 'close_settings_dialog')
            else:
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_contact_message_logging', enabled=False)
                run_action(session, User.Alice, 'save_settings_changes')

            for choice in choices:
                with self.subTest(choice=choice, password_required=protected):
                    choices[choice] = not protected
                    run_action(session, User.Alice, 'edit_recipient_policies', method='save',
                               expect_password=protected, **choices)

            session.restart()
            run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
            run_action(session, User.Alice, 'check_recipient_policies', **choices)
            run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob)
            run_action(session, User.Alice, 'check_recipient_policies', **defaults)
            run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)


if __name__ == '__main__':
    unittest.main()
