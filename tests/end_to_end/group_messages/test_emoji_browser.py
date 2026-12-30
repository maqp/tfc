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


class TestGroupEmojiBrowser(unittest.TestCase):
    """Insert and deliver exact emoji sequences in a four-person group."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four users and create a logged group owned by this test."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group_with_members')
        for side in session.sides[1:]:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

        for index, side in enumerate(session.sides):
            run_action(session, side, 'select_group')
            # Later joins add Receiver history rows that must arrive before testing emoji drafts.
            for peer in session.sides[index + 1:]:
                run_action(session, side, 'check_receiver_group_notice', text=f'{peer.title()} joined the group.')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_choose_emoji_skin_tone_and_send_emoji_to_group(self) -> None:
        """Deliver every Unicode shape from each member to all peers and reload history."""
        samples = (('generic', 'click', '😀'),
                   ('held-tone', 'hold', '👋🏽'),
                   ('right-tone', 'right', '👍🏿'),
                   ('variation-selector', 'click', '❤️'),
                   ('flag', 'click', '🇫🇮'),
                   ('joined', 'click', '👩‍💻'),
                   ('family', 'click', '👨‍👩‍👧‍👦'))
        session = self.session

        order: list[str] = []
        for sender in session.sides:
            peer = User.Bob if sender == User.Alice else User.Alice
            for name, method, emoji in samples:
                prefix = f'emoji-group {sender} {name}: '
                text   = prefix + emoji + ' done'
                try:
                    run_action(session, sender, 'send_browser_emoji', which=peer, setting='group',
                               method=method, value=emoji, keep=prefix, text=text, direction=MsgDir.Outgoing)
                    for receiver in session.sides:
                        if receiver != sender:
                            run_action(session, receiver, 'check_emoji_delivery', which=sender, setting='group',
                                       text=text, direction=MsgDir.Incoming)
                except AssertionError as error:
                    error.add_note(f'While delivering the {name} group emoji from {sender}.')
                    raise
                order.append(text)

        for side in session.sides:
            peer = User.Bob if side == User.Alice else User.Alice
            try:
                run_action(session, side, 'reset_group_view')
                own_message = next(text for text in order if text.startswith(f'emoji-group {side} '))
                run_action(session, side, 'load_group_history', method='button', keep=own_message, order=order)
                run_action(session, side, 'check_emoji_history', which=peer, setting='group', order=order)
            except AssertionError as error:
                error.add_note(f'While reloading the group emoji history for {side}.')
                raise

    def test_choose_multiple_group_message_emoji_without_closing_menu(self) -> None:
        """Keep each member's picker open for Ctrl-clicks and close on a normal click."""
        for viewer in self.session.sides:
            peer = User.Bob if viewer == User.Alice else User.Alice
            with self.subTest(viewer=viewer):
                run_action(self.session, viewer, 'exercise_emoji_browser', which=peer,
                           setting='group', method='control')

    def test_replace_selected_group_message_text_with_emoji_and_undo_insertion(self) -> None:
        """Replace a selection and undo/redo it with exact text, caret, and focus."""
        for viewer in self.session.sides:
            peer = User.Bob if viewer == User.Alice else User.Alice
            try:
                run_action(self.session, viewer, 'exercise_emoji_browser', which=peer,
                           setting='group', method='selection')
            except AssertionError as error:
                error.add_note(f'While replacing selected group draft text for {viewer}.')
                raise

    def test_search_and_choose_emoji_with_arrow_keys_in_a_group(self) -> None:
        """Filter categories, clear an empty search, and insert two matching emoji."""
        run_action(self.session, User.Alice, 'exercise_emoji_browser', which=User.Bob,
                   setting='group', method='search')

    def test_choose_an_emoji_skin_tone_with_the_keyboard_in_a_group(self) -> None:
        """Open skin tones with Alt+Enter and insert the tone selected with arrow keys."""
        run_action(self.session, User.Alice, 'exercise_emoji_browser', which=User.Bob,
                   setting='group', method='keyboard_tone')


if __name__ == '__main__':
    unittest.main()
