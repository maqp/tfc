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


class TestGroupEmojiSuggestions(unittest.TestCase):
    """Choose and dismiss suggestions in each member's four-person group composer."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four users and create their shared group within this test."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            peer = User.Bob if side == User.Alice else User.Alice
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', count=0)

    def exercise_suggestions(self, methods: tuple[str, ...]) -> None:
        """Exercise every member and retain all four users' complete message stores."""
        session = self.session
        for viewer in session.sides:
            peer = User.Bob if viewer == User.Alice else User.Alice
            for method in methods:
                with self.subTest(viewer=viewer, method=method):
                    run_action(session, viewer, 'exercise_emoji_suggestions', which=peer,
                               setting='group', method=method)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

    def test_type_colon_in_group_chat_and_choose_emoji_without_sending_message(self) -> None:
        """Choose with six gestures on all four users while preserving drafts and undo."""
        self.exercise_suggestions(('return', 'enter', 'tab', 'alt_return', 'row', 'button'))

    def test_type_urls_and_times_in_group_chat_without_opening_emoji_suggestions(self) -> None:
        """Reject URLs, times, incomplete queries, and selections on every member."""
        self.exercise_suggestions(('queries',))

    def test_press_escape_to_close_group_emoji_suggestions_until_search_word_changes(self) -> None:
        """Dismiss unchanged queries and reopen edited queries on every member."""
        self.exercise_suggestions(('escape',))


if __name__ == '__main__':
    unittest.main()
