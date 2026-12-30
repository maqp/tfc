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


class TestDefaultContactPreviews(unittest.TestCase):
    """Apply Show message previews by default when establishing new contacts."""

    def test_turn_off_previews_by_default_for_new_contacts_and_keep_existing_choices(self) -> None:
        """Start with previews on and preserve different contact choices after changing the default."""
        session = self.enterContext(FunctionalitySession(group=True, settings=True))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                       value='check', enabled=True)
        run_action(session, User.Bob, 'message_preview_settings', setting='contact', which=User.Alice,
                   value='save', enabled=False)
        for side in session.sides:
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'check_bool_setting', setting='new_message_notify_preview', enabled=True)
            run_action(session, side, 'edit_bool_setting', setting='new_message_notify_preview', enabled=False)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'check_setting_owner', setting='new_message_notify_preview',
                       which='receiver', value=False)

        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        for phase in ('saved', 'reopened'):
            with self.subTest(phase=phase):
                if phase == 'reopened':
                    session.restart()
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'open_settings_dialog')
                    run_action(session, side, 'check_bool_setting', setting='new_message_notify_preview', enabled=False)
                    run_action(session, side, 'close_settings_dialog')
                    run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                               value='check', enabled=side == User.Alice)
                run_action(session, User.Alice, 'message_preview_settings', profile='work', setting='contact',
                           which=User.Bob, value='check', enabled=False)
                run_action(session, User.Bob, 'message_preview_settings', setting='contact',
                           which=User.Alice, method='work', value='check', enabled=False)


class TestContactPreviewCancellation(unittest.TestCase):
    """Keep canceled preview drafts local and default new contact routes to Off."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and switch off previews on their existing contacts."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'message_preview_settings', setting='contact', which=peer,
                       value='prepare', enabled=False)

    def test_cancel_preview_changes_and_keep_previews_off_for_new_contacts(self) -> None:
        """Cancel both toggle directions and retain saved policies when new profile contacts are added."""
        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                       value='check', enabled=False)
            for requested, decision, saved in ((True, 'cancel', False), (True, 'save', True),
                                                (False, 'cancel', True), (False, 'save', False)):
                with self.subTest(viewer=side, enabled=requested, decision=decision):
                    run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                               value=decision, enabled=requested)
                    run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                               value='check', enabled=saved)
        run_action(session, User.Alice, 'message_preview_settings', setting='contact', which=User.Bob,
                   value='save', enabled=True)
        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                       value='check', enabled=side == User.Alice)
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_bool_setting', setting='new_message_notify_preview', enabled=False)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'create_navigation_profile', text='Work')

        for owner, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(new_contact_owner=owner):
                owner_id = session.send(owner, 'add_peer_contact', profile='work', which=peer)
                peer_id  = session.send(peer, 'add_peer_contact', which=owner, method='work')
                session.wait_result(owner, owner_id)
                session.wait_result(peer, peer_id)
                run_action(session, owner, 'message_preview_settings', profile='work', setting='contact',
                           which=peer, value='check', enabled=False)
                run_action(session, peer, 'message_preview_settings', profile='main', setting='contact',
                           which=owner, method='work', value='check', enabled=False)
                for side, original_peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'message_preview_settings', setting='contact', which=original_peer,
                               value='check', enabled=side == User.Alice)
        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(restarted=side):
                run_action(session, side, 'message_preview_settings', profile='main', setting='contact',
                           which=peer, value='check', enabled=side == User.Alice)
                run_action(session, side, 'message_preview_settings', profile='work', setting='contact',
                           which=peer, value='check', enabled=False)
                run_action(session, side, 'message_preview_settings', profile='main', setting='contact',
                           which=peer, method='work', value='check', enabled=False)


if __name__ == '__main__':
    unittest.main()
