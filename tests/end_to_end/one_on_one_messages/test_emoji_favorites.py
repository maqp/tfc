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

from src.common.emoji_data import emoji_dict
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestEmojiFavorites(unittest.TestCase):
    """Edit and reorder encrypted favorites from direct chats without sending text."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore both users and snapshot their logged contact conversations."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        for side in (User.Alice, User.Bob):
            run_action(self.session, side, 'capture_forwarding_baseline', count=0)

    def exercise_favorites(self, changes: tuple[tuple[str, str, bool], ...]) -> None:
        """Check every saved change for both users and keep all histories unchanged."""
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            wanted: list[str] = []
            for gesture, emoji, enabled in changes:
                with self.subTest(viewer=viewer, gesture=gesture, emoji=emoji, enabled=enabled):
                    if gesture != 'highlights':
                        if enabled:
                            wanted.append(emoji)
                        else:
                            wanted.remove(emoji)
                    run_action(session, viewer, 'exercise_emoji_favorites', which=peer, setting='contact',
                               method=gesture, value=emoji, enabled=enabled, order=wanted.copy())
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

    def test_add_and_remove_emoji_favorites_and_skin_tone_variants(self) -> None:
        """Save and remove generic and exact tones without changing sibling choices."""
        changes = (('star', '😀', True), ('star', '👍🏽', True), ('star', '👍🏿', True), ('star', '👍', True),
                   ('star', '👍', False), ('star', '👍🏽', False), ('star', '😀', False), ('star', '👍🏿', False))
        self.exercise_favorites(changes)

    def test_hold_shift_to_highlight_favorite_emoji_and_toggle_favorites(self) -> None:
        """Toggle catalog, popover, and favorite entries and verify exact highlights."""
        changes = (('star', '😀', True), ('star', '👍🏽', True), ('highlights', '', False),
                   ('shift_catalog', '👍', True), ('highlights', '', False),
                   ('shift_variant', '👍🏽', False), ('highlights', '', False),
                   ('shift_catalog', '👍', False), ('highlights', '', False), ('shift_catalog', '😀', False),
                   ('shift_variant', '👍🏿', True), ('highlights', '', False),
                   ('shift_favorite', '👍🏿', False), ('highlights', '', False))
        self.exercise_favorites(changes)

    def test_reorder_emoji_favorites_and_keep_order_after_restart(self) -> None:
        """Drag mixed favorites across rows and retain each user's order after login."""
        samples = ['😀', '👍🏽', '❤️', '🇫🇮', '👩‍💻', '🐱', '🍕', '🚀', '⚽', '👍🏿']
        orders: dict[User, list[str]] = {User.Alice: [], User.Bob: []}

        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for emoji in samples if viewer == User.Alice else reversed(samples):
                orders[viewer].append(emoji)
                run_action(session, viewer, 'exercise_emoji_favorites', which=peer, setting='contact',
                           method='star', value=emoji, enabled=True, order=orders[viewer].copy())
            order = orders[viewer]
            for method in ('click', 'cancel'):
                with self.subTest(viewer=viewer, gesture=method):
                    run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='contact',
                               method=method, value=order[0], order=order.copy())
            for source_index, method in ((0, 'after'), (-1, 'before'), (4, 'before'), (2, 'after')):
                with self.subTest(viewer=viewer, source_index=source_index, gesture=method):
                    source = order[source_index]
                    target = order[-1] if method == 'after' else order[0]
                    wanted = order.copy()
                    wanted.remove(source)
                    wanted.insert(wanted.index(target) + int(method == 'after'), source)
                    run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='contact',
                               method=method, value=source, keep=target, order=wanted)
                    order[:] = wanted
            run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='contact',
                       method='check', order=order.copy())
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

        session.restart()
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'capture_forwarding_baseline', count=0)
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(viewer=viewer, phase='restarted'):
                run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='contact',
                           method='check', order=orders[viewer].copy())
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

    def test_shift_enter_adds_and_removes_an_emoji_favorite_in_a_direct_chat(self) -> None:
        """Toggle a search result in Favorites while keeping the draft unchanged."""
        session = self.session
        for enabled, order in ((True, ['😀']), (False, [])):
            with self.subTest(favorite=enabled):
                run_action(session, User.Alice, 'exercise_emoji_favorites', which=User.Bob, setting='contact',
                           method='shift_enter', value='😀', enabled=enabled, order=order)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

    def test_dragging_past_visible_favorites_saves_the_direct_chat_order_after_restart(self) -> None:
        """Scroll a long Favorites list while dragging and reopen it after login."""
        session = self.session
        initial = list(emoji_dict['Smileys & Emotion'])[:96]
        order   = initial[1:] + initial[:1]
        run_action(session, User.Alice, 'sort_emoji_favorites', which=User.Bob, setting='contact',
                   method='scroll_after', value=initial[0], keep=initial[-1], order=order)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

        session.restart()
        run_action(session, User.Alice, 'sort_emoji_favorites', which=User.Bob, setting='contact',
                   method='check', order=order)


if __name__ == '__main__':
    unittest.main()
