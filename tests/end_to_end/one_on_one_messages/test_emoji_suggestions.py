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


class TestEmojiSuggestions(unittest.TestCase):
    """Choose and dismiss colon suggestions in isolated direct chats."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore both users and snapshot their live and encrypted histories."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        for side in (User.Alice, User.Bob):
            run_action(self.session, side, 'capture_forwarding_baseline', count=0)

    def exercise_suggestions(self, methods: tuple[str, ...]) -> None:
        """Exercise both composers and require all message stores to stay unchanged."""
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for method in methods:
                with self.subTest(viewer=viewer, method=method):
                    run_action(session, viewer, 'exercise_emoji_suggestions', which=peer,
                               setting='contact', method=method)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

    def test_type_colon_and_choose_emoji_without_sending_message(self) -> None:
        """Choose with six keyboard/mouse gestures and preserve text, focus, and undo."""
        self.exercise_suggestions(('return', 'enter', 'tab', 'alt_return', 'row', 'button'))

    def test_type_urls_and_times_without_opening_emoji_suggestions(self) -> None:
        """Reject ineligible queries and selections, including after non-BMP text."""
        self.exercise_suggestions(('queries',))

    def test_press_escape_to_close_emoji_suggestions_until_search_word_changes(self) -> None:
        """Keep the dismissed query intact and reopen after typing another letter."""
        self.exercise_suggestions(('escape',))


if __name__ == '__main__':
    unittest.main()
