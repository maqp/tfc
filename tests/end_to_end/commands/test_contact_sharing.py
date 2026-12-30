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


class TestContactSharing(unittest.TestCase):
    """Share David's full account only after Alice's direct recipient becomes eligible."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select Alice and Bob's original profile/contact identities."""
        self.session = load_test_users(self)

        for side in (User.Alice, User.Bob):
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_share_contact_card_without_sending_it_to_blocked_contacts(self) -> None:
        """Reject a blocked backend recipient and picker choice, then share after unblocking."""
        session = self.session
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} saved direct control before contact sharing'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, recipient):
                run_action(session, viewer, 'check_saved_message', text=text)

        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        with self.subTest(blocked=True):
            for side in session.sides:
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='direct contact sharing snapshot')
            run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck,
                       enabled=True, method='direct', value='cancel')
            for side in session.sides:
                run_action(session, side, 'check_forwarding_unsent')
                run_action(session, side, 'check_shared_contact_card', count=0)

        run_action(session, User.Alice, 'check_restored_blocking')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} fresh direct probe after sharing refusal'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

        with self.subTest(blocked=False):
            run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck,
                       enabled=False, method='direct')
            run_action(session, User.Bob, 'check_shared_contact_card', count=1)
            for side in (User.Alice, User.Chuck, User.David):
                run_action(session, side, 'check_shared_contact_card', count=0)

        # A confirmed share must preserve the saved friendship and the source contact.
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'load_history', method='command',
                       keep=f'{side} saved direct control before contact sharing')
        run_action(session, User.David, 'select_group_contact', which=User.Alice)
        run_action(session, User.Alice, 'select_group_contact', which=User.David)
        run_action(session, User.David, 'send_message', text='david source contact remains usable after sharing')
        run_action(session, User.Alice, 'check_message', text='david source contact remains usable after sharing',
                   direction=MsgDir.Incoming)

    def test_sharing_a_contact_card_obeys_my_saved_password_rule(self) -> None:
        """Send a contact card to Bob only after approval when sharing is protected."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_share_contact', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                # Use a different card to distinguish rejection from shares kept in Relay's log.
                shared = User.Chuck if phase == 'restored' else User.David
                if enabled:
                    for side in (User.Alice, User.Bob):
                        run_action(session, side, 'prepare_settings_contact')
                    run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck,
                               method='reject_share_password', keep=shared)
                    run_action(session, User.Alice, 'prepare_settings_contact')
                    text = f'Bob can chat after {phase} sharing was canceled'
                    run_action(session, User.Alice, 'send_message', text=text)
                    run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
                    run_action(session, User.Bob, 'check_shared_contact_card', count=0, keep=shared)
                method = 'approve_share_password' if enabled else 'share_without_password'
                run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck, method=method, keep=shared)
                run_action(session, User.Bob, 'check_shared_contact_card', count=1, keep=shared)


if __name__ == '__main__':
    unittest.main()
