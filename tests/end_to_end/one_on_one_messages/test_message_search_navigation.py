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


NAVIGATION_MESSAGE = 'Navigation orchard identical body <b>café 東京 🙂</b>'
ALICE_SPACER       = 'Alice navigation spacer\n' + '\n'.join(f'Alice spacer line {index:02d}' for index in range(80))
BOB_SPACER         = 'Bob navigation spacer\n' + '\n'.join(f'Bob spacer line {index:02d}' for index in range(80))


class TestMessageSearchNavigation(unittest.TestCase):
    """Navigate exact search sources and discard stale result widgets without losing drafts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated users and deliver distinct source IDs with identical message text."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        session      = self.session

        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        for sender, peer, source, count, spacer in ((User.Alice, User.Bob, 'first', 1, ALICE_SPACER),
                                                   (User.Bob, User.Alice, 'incoming', 2, BOB_SPACER),
                                                   (User.Alice, User.Bob, 'second', 3, '')):
            run_action(session, sender, 'send_search_message', text=NAVIGATION_MESSAGE)
            for side in session.sides:
                run_action(session, side, 'capture_search_message', text=NAVIGATION_MESSAGE, method=source,
                           count=count, direction=MsgDir.Outgoing if side == sender else MsgDir.Incoming)
            if spacer:
                run_action(session, sender, 'send_search_message', text=spacer)
                run_action(session, sender, 'check_message', text=spacer, direction=MsgDir.Outgoing)
                run_action(session, peer, 'check_message', text=spacer, direction=MsgDir.Incoming)
        for side in session.sides:
            run_action(session, side, 'prepare_search_navigation', keep=f'Unsent {side} navigation draft café 東京 🙂')

    def test_select_search_result_and_jump_to_correct_message(self) -> None:
        """Highlight and reveal the pinned source ID among identical incoming/outgoing bodies."""
        session = self.session
        choices = ((User.Alice, 'transmitter', 'first'), (User.Alice, 'transmitter', 'second'),
                   (User.Alice, 'receiver', 'first'), (User.Alice, 'receiver', 'incoming'), (User.Alice, 'receiver', 'second'),
                   (User.Bob, 'transmitter', 'incoming'), (User.Bob, 'receiver', 'first'),
                   (User.Bob, 'receiver', 'incoming'), (User.Bob, 'receiver', 'second'))
        for side, endpoint, source in choices:
            with self.subTest(viewer=side, endpoint=endpoint, source=source):
                outgoing = [NAVIGATION_MESSAGE] * (2 if side == User.Alice else 1)
                run_action(session, side, 'search_direct_messages', text='Navigation orchard',
                           outgoing=outgoing, order=[NAVIGATION_MESSAGE] * 3)
                run_action(session, side, 'select_search_result', which=endpoint,
                           method=source, text=NAVIGATION_MESSAGE)

    def test_clear_old_search_results_when_search_box_is_empty_or_finds_nothing(self) -> None:
        """Replace positive results and clear both endpoints for unmatched and empty queries."""
        session = self.session
        for side in session.sides:
            outgoing = [NAVIGATION_MESSAGE] * (2 if side == User.Alice else 1)
            run_action(session, side, 'search_direct_messages', text='Navigation orchard',
                       outgoing=outgoing, order=[NAVIGATION_MESSAGE] * 3)
            run_action(session, side, 'search_direct_messages', text='Alice navigation spacer',
                       outgoing=[ALICE_SPACER] if side == User.Alice else [], order=[ALICE_SPACER])
            for query in ('Missing navigation query', '<i>café 東京 🙂</i>', '^Navigation.*orchard$', ''):
                with self.subTest(viewer=side, query=query):
                    run_action(session, side, 'search_direct_messages', text='Navigation orchard',
                               outgoing=outgoing, order=[NAVIGATION_MESSAGE] * 3)
                    run_action(session, side, 'search_direct_messages', text=query, outgoing=[], order=[])

    def test_close_and_reopen_message_search_without_old_results(self) -> None:
        """Destroy both result views through each dismissal gesture and reopen an empty form."""
        session = self.session
        for side in session.sides:
            outgoing = [NAVIGATION_MESSAGE] * (2 if side == User.Alice else 1)
            for gesture in ('buttons', 'escape', 'header', 'conversation'):
                with self.subTest(viewer=side, dismissal=gesture):
                    run_action(session, side, 'search_direct_messages', text='Navigation orchard',
                               outgoing=outgoing, order=[NAVIGATION_MESSAGE] * 3)
                    run_action(session, side, 'dismiss_search_views', method=gesture)
                    if gesture == 'conversation':
                        run_action(session, side, 'prepare_settings_contact')
                    run_action(session, side, 'check_fresh_search_form')


if __name__ == '__main__':
    unittest.main()
