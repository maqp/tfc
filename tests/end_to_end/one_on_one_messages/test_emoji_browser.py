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


class TestEmojiBrowser(unittest.TestCase):
    """Choose emoji in direct chats and preserve their exact delivered Unicode."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob's keys into installations owned by this test."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_choose_emoji_category_and_insert_emoji_at_cursor(self) -> None:
        """Browse, scroll, replace a selection, and dismiss while retaining focus."""
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(viewer=viewer):
                run_action(self.session, viewer, 'exercise_emoji_browser', which=peer,
                           setting='contact', method='insert')

    def test_hold_ctrl_and_choose_multiple_emoji_without_closing_menu(self) -> None:
        """Insert repeated Ctrl-click choices and close on an ordinary click."""
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(viewer=viewer):
                run_action(self.session, viewer, 'exercise_emoji_browser', which=peer,
                           setting='contact', method='control')

    def test_replace_selected_message_text_with_emoji_and_undo_insertion(self) -> None:
        """Restore selected text with Undo and retain exact emoji text/caret after Redo."""
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            try:
                run_action(self.session, viewer, 'exercise_emoji_browser', which=peer,
                           setting='contact', method='selection')
            except AssertionError as error:
                error.add_note(f'While replacing selected direct draft text for {viewer}.')
                raise

    def test_send_skin_tone_flag_and_family_emoji(self) -> None:
        """Deliver exact sequences both ways and reload their encrypted histories."""
        samples = (('generic', 'click', '😀'),
                   ('held-tone', 'hold', '👋🏽'),
                   ('right-tone', 'right', '👍🏿'),
                   ('variation-selector', 'click', '❤️'),
                   ('flag', 'click', '🇫🇮'),
                   ('joined', 'click', '👩‍💻'),
                   ('family', 'click', '👨‍👩‍👧‍👦'))
        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)

        order: list[str] = []
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for name, method, emoji in samples:
                with self.subTest(sender=sender, sequence=name):
                    prefix = f'emoji-contact {sender} {name}: '
                    text   = prefix + emoji + ' done'
                    run_action(session, sender, 'send_browser_emoji', which=receiver, setting='contact',
                               method=method, value=emoji, keep=prefix, text=text, direction=MsgDir.Outgoing)
                    run_action(session, receiver, 'check_emoji_delivery', which=sender, setting='contact',
                               text=text, direction=MsgDir.Incoming)
                    order.append(text)

        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(viewer=side, history='loaded'):
                run_action(session, side, 'reset_history_view')
                own_message = next(text for text in order if text.startswith(f'emoji-contact {side} '))
                run_action(session, side, 'load_history', method='button', keep=own_message, order=order)
                run_action(session, side, 'check_emoji_history', which=peer, setting='contact', order=order)

    def test_search_and_choose_emoji_with_arrow_keys_in_a_direct_chat(self) -> None:
        """Filter categories, clear an empty search, and insert two matching emoji."""
        run_action(self.session, User.Alice, 'exercise_emoji_browser', which=User.Bob,
                   setting='contact', method='search')

    def test_choose_an_emoji_skin_tone_with_the_keyboard_in_a_direct_chat(self) -> None:
        """Open skin tones with Alt+Enter and insert the tone selected with arrow keys."""
        run_action(self.session, User.Alice, 'exercise_emoji_browser', which=User.Bob,
                   setting='contact', method='keyboard_tone')


if __name__ == '__main__':
    unittest.main()
