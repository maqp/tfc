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
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupEmojiFavorites(unittest.TestCase):
    """Edit, sort, and send exact saved favorites in a four-person group."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four users and create their logged group in isolated copies."""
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

    def test_send_favorite_emoji_to_group(self) -> None:
        """Send saved generic, toned, and joined choices from each member to all peers."""
        samples = ['😀', '👍🏽', '❤️', '🇫🇮', '👩‍💻']
        session = self.session
        for sender in session.sides:
            peer = User.Bob if sender == User.Alice else User.Alice
            wanted: list[str] = []
            for emoji in samples:
                with self.subTest(sender=sender, emoji=emoji):
                    wanted.append(emoji)
                    run_action(session, sender, 'exercise_emoji_favorites', which=peer, setting='group',
                               method='star', value=emoji, enabled=True, order=wanted.copy())
                    prefix = f'favorite-group {sender}: '
                    text   = prefix + emoji + ' done'
                    run_action(session, sender, 'send_browser_emoji', which=peer, setting='group',
                               method='favorite', value=emoji, keep=prefix, text=text, direction=MsgDir.Outgoing)
                    for receiver in session.sides:
                        if receiver != sender:
                            with self.subTest(receiver=receiver):
                                run_action(session, receiver, 'check_emoji_delivery', which=sender, setting='group',
                                           text=text, direction=MsgDir.Incoming)
            run_action(session, sender, 'sort_emoji_favorites', which=peer, setting='group',
                       method='check', order=wanted.copy())

    def test_add_and_remove_favorite_emoji_from_group_chat(self) -> None:
        """Star and Shift-toggle exact choices while preserving drafts and all histories."""
        stars = (('star', '😀', True), ('star', '👍🏽', True), ('star', '👍🏿', True), ('star', '👍', True),
                 ('star', '👍', False), ('star', '👍🏽', False), ('star', '😀', False), ('star', '👍🏿', False))
        shift = (('star', '😀', True), ('star', '👍🏽', True), ('highlights', '', False),
                 ('shift_catalog', '👍', True), ('highlights', '', False),
                 ('shift_variant', '👍🏽', False), ('highlights', '', False),
                 ('shift_catalog', '👍', False), ('highlights', '', False), ('shift_catalog', '😀', False),
                 ('shift_variant', '👍🏿', True), ('highlights', '', False),
                 ('shift_favorite', '👍🏿', False), ('highlights', '', False))
        session = self.session
        for viewer in session.sides:
            peer = User.Bob if viewer == User.Alice else User.Alice
            for changes in (stars, shift):
                wanted: list[str] = []
                for gesture, emoji, enabled in changes:
                    with self.subTest(viewer=viewer, gesture=gesture, emoji=emoji, enabled=enabled):
                        if gesture != 'highlights':
                            if enabled:
                                wanted.append(emoji)
                            else:
                                wanted.remove(emoji)
                        run_action(session, viewer, 'exercise_emoji_favorites', which=peer, setting='group',
                                   method=gesture, value=emoji, enabled=enabled, order=wanted.copy())
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

    def test_sort_favorite_emoji_from_group_chat_without_sending_message(self) -> None:
        """Drag and cancel across rows, retaining distinct orders through reopen and restart."""
        samples = ['😀', '👍🏽', '❤️', '🇫🇮', '👩‍💻', '🐱', '🍕', '🚀', '⚽', '👍🏿']
        session = self.session

        orders: dict[User, list[str]] = {side: [] for side in session.sides}
        for index, viewer in enumerate(session.sides):
            peer = User.Bob if viewer == User.Alice else User.Alice
            for emoji in samples[index:] + samples[:index]:
                orders[viewer].append(emoji)
                run_action(session, viewer, 'exercise_emoji_favorites', which=peer, setting='group',
                           method='star', value=emoji, enabled=True, order=orders[viewer].copy())
            order = orders[viewer]
            for method in ('click', 'cancel'):
                with self.subTest(viewer=viewer, gesture=method):
                    run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='group',
                               method=method, value=order[0], order=order.copy())
            for source_index, method in ((0, 'after'), (-1, 'before'), (4, 'before'), (2, 'after')):
                with self.subTest(viewer=viewer, source_index=source_index, gesture=method):
                    source = order[source_index]
                    target = order[-1] if method == 'after' else order[0]
                    wanted = order.copy()
                    wanted.remove(source)
                    wanted.insert(wanted.index(target) + int(method == 'after'), source)
                    run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='group',
                               method=method, value=source, keep=target, order=wanted)
                    order[:] = wanted
            run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='group',
                       method='check', order=order.copy())
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

        session.restart()
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', count=0)
        for viewer in session.sides:
            peer = User.Bob if viewer == User.Alice else User.Alice
            with self.subTest(viewer=viewer, phase='restarted'):
                run_action(session, viewer, 'sort_emoji_favorites', which=peer, setting='group',
                           method='check', order=orders[viewer].copy())
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

    def test_shift_enter_adds_and_removes_an_emoji_favorite_in_a_group(self) -> None:
        """Toggle a search result in Favorites while keeping the draft unchanged."""
        session = self.session
        for enabled, order in ((True, ['😀']), (False, [])):
            with self.subTest(favorite=enabled):
                run_action(session, User.Alice, 'exercise_emoji_favorites', which=User.Bob, setting='group',
                           method='shift_enter', value='😀', enabled=enabled, order=order)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

    def test_dragging_past_visible_favorites_saves_the_group_order_after_restart(self) -> None:
        """Scroll a long Favorites list while dragging and reopen it after login."""
        session = self.session
        initial = list(emoji_dict['Smileys & Emotion'])[:96]
        order   = initial[1:] + initial[:1]
        run_action(session, User.Alice, 'sort_emoji_favorites', which=User.Bob, setting='group',
                   method='scroll_after', value=initial[0], keep=initial[-1], order=order)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

        session.restart()
        run_action(session, User.Alice, 'sort_emoji_favorites', which=User.Bob, setting='group',
                   method='check', order=order)


if __name__ == '__main__':
    unittest.main()
