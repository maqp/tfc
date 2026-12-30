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


class TestDirectChatEmojiMenuDismissal(unittest.TestCase):
    """Retire direct-chat emoji choices when switching chats or blocking a peer."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore both users and create the alternate chat for switching checks."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'capture_forwarding_baseline', count=0)

    def test_close_emoji_menu_when_switching_or_blocking_contact(self) -> None:
        """Close browser and suggestions on chat/log switches and contact blocking."""
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for chooser in ('browser', 'suggestions'):
                for destination in ('conversation', 'system_log', 'block'):
                    with self.subTest(viewer=viewer, chooser=chooser, destination=destination):
                        run_action(session, viewer, 'check_emoji_menu_dismissal', which=peer,
                                   setting='contact', method=chooser, value=destination)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

    def test_ignore_old_emoji_choices_after_contact_is_blocked(self) -> None:
        """Reject delayed browser/suggestion choices while blocked and recover on unblock."""
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for chooser in ('browser', 'suggestions'):
                with self.subTest(viewer=viewer, chooser=chooser):
                    run_action(session, viewer, 'check_emoji_menu_dismissal', which=peer,
                               setting='contact', method=chooser, value='block')
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

    def test_escape_from_emoji_search_returns_to_the_direct_chat_draft(self) -> None:
        """Dismiss a focused search and continue typing at the same draft caret."""
        run_action(self.session, User.Alice, 'exercise_emoji_browser', which=User.Bob,
                   setting='contact', method='escape_search')
        for side in self.session.sides:
            run_action(self.session, side, 'check_forwarding_unsent')


if __name__ == '__main__':
    unittest.main()
