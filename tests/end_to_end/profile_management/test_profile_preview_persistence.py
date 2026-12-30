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
from tests.end_to_end.common.statics import User


RECIPIENTS: tuple[tuple[str, str, str], ...] = (('main', 'contact', User.Bob), ('main', 'contact', User.David),
                                            ('work', 'contact', User.Bob), ('main', 'group', 'Friends'),
                                            ('work', 'group', 'Friends'))


class TestProfilePreviewPersistence(unittest.TestCase):
    """Keep the same peer's preview settings separate across profiles and restarts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create Main/Work groups plus a second route to Bob."""
        self.session = load_test_users(self)
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        for peer in (User.Bob, User.David):
            run_action(session, User.Alice, 'message_preview_settings', setting='contact', which=peer,
                       value='prepare', enabled=False)
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='new_message_notify_preview', enabled=False)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        run_action(session, User.Alice, 'create_preview_group', profile='work', which=User.Bob, text='Friends')

    def test_keep_different_contact_preview_settings_across_profiles_after_restart(self) -> None:
        """Change one recipient at a time and preserve distinct contacts and same-named group policies."""
        session  = self.session
        policies = {recipient: False for recipient in RECIPIENTS}
        self.check_policies(policies)
        for enabled in (True, False):
            for recipient in RECIPIENTS:
                with self.subTest(changed=recipient, enabled=enabled):
                    profile, kind, target = recipient
                    run_action(session, User.Alice, 'message_preview_settings', profile=profile, setting=kind,
                               which=target, value='save', enabled=enabled)
                    policies[recipient] = enabled
                    self.check_policies(policies)

        for recipient in (RECIPIENTS[0], RECIPIENTS[4]):
            profile, kind, target = recipient
            run_action(session, User.Alice, 'message_preview_settings', profile=profile, setting=kind,
                       which=target, value='save', enabled=True)
            policies[recipient] = True
        session.restart()
        self.check_policies(policies)

        # Reverse the same peer's two flags without changing the other recipients.
        for recipient, enabled in ((RECIPIENTS[0], False), (RECIPIENTS[2], True)):
            profile, kind, target = recipient
            run_action(session, User.Alice, 'message_preview_settings', profile=profile, setting=kind,
                       which=target, value='save', enabled=enabled)
            policies[recipient] = enabled
            self.check_policies(policies)
        session.restart()
        self.check_policies(policies)

    def check_policies(self, policies: dict[tuple[str, str, str], bool]) -> None:
        """Read every saved policy and its Source/Receiver display under its exact owner."""
        for (profile, kind, target), enabled in policies.items():
            run_action(self.session, User.Alice, 'message_preview_settings', profile=profile, setting=kind,
                       which=target, value='check', enabled=enabled)


if __name__ == '__main__':
    unittest.main()
