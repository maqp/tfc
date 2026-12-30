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


ALICE_MESSAGE = 'Search Orchard outgoing café Straße 東京 🙂 <b>literal &amp;</b>'
BOB_MESSAGE   = 'search orchard incoming CAFÉ STRASSE 東京 🙂 <b>literal &amp;</b>'


class TestMessageSearch(unittest.TestCase):
    """Search exact direct-message sources and exclude superseded revisions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob installations and select their direct chat."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def test_search_incoming_and_outgoing_messages(self) -> None:
        """Show outgoing sources on Transmitter and both directions on Receiver."""
        session = self.session
        self.prepare_messages()
        for side, own_text in ((User.Alice, ALICE_MESSAGE), (User.Bob, BOB_MESSAGE)):
            with self.subTest(viewer=side):
                run_action(session, side, 'search_direct_messages', text='sEaRcH oRcHaRd',
                           outgoing=[own_text], order=[ALICE_MESSAGE, BOB_MESSAGE])
                for query, text in (('outgoing', ALICE_MESSAGE), ('incoming', BOB_MESSAGE)):
                    run_action(session, side, 'search_direct_messages', text=query,
                               outgoing=[text] if text == own_text else [], order=[text])

    def test_search_unicode_and_angle_brackets_ignoring_letter_case(self) -> None:
        """Match Unicode case folds and literal markup while excluding unrelated rows."""
        session = self.session
        self.prepare_messages()
        for side, own_text in ((User.Alice, ALICE_MESSAGE), (User.Bob, BOB_MESSAGE)):
            for query in ('sEaRcH oRcHaRd', 'CaFÉ', 'STRASSE', '東京 🙂', '<b>literal &amp;</b>'):
                with self.subTest(viewer=side, query=query):
                    run_action(session, side, 'search_direct_messages', text=query,
                               outgoing=[own_text], order=[ALICE_MESSAGE, BOB_MESSAGE])

    def test_search_edited_messages_without_finding_replaced_text(self) -> None:
        """Search merged live/saved sources without matching text retained only in revisions."""
        originals = ['alice Original orchard message', 'bob Original orchard message']
        order     = list(originals)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for side, original in zip(session.sides, originals, strict=True):
            run_action(session, side, 'send_message', text=original)
            for viewer in session.sides:
                run_action(session, viewer, 'check_saved_message', text=original)
        for side, original in zip(session.sides, originals, strict=True):
            run_action(session, side, 'load_history', method='command', keep=original, order=order)
            run_action(session, side, 'capture_direct_edit', text=original, order=order)
            run_action(session, side, 'search_history_messages', text='Original orchard',
                       outgoing=[original], order=order)

        for index, side in enumerate(session.sides):
            revisions = [originals[index], f'{side} Superseded orchard revision café 東京 🙂',
                         f'{side} Current orchard revision <b>café 東京 🙂 &amp;</b>']
            for revision in (1, 2):
                run_action(session, side, 'edit_message', text=revisions[revision - 1], keep=revisions[revision])
                order[index] = revisions[revision]
                for viewer in session.sides:
                    direction = MsgDir.Outgoing if viewer == side else MsgDir.Incoming
                    run_action(session, viewer, 'check_direct_edit', which=side, text=revisions[revision],
                               direction=direction, order=order, revisions=revisions[:revision + 1])

        for side, current in zip(session.sides, order, strict=True):
            for query in ('Original orchard', 'Superseded orchard', 'Current orchard', '<b>café 東京 🙂 &amp;</b>'):
                with self.subTest(viewer=side, query=query):
                    matches = query not in ('Original orchard', 'Superseded orchard')
                    run_action(session, side, 'search_history_messages', text=query,
                               outgoing=[current] if matches else [], order=order if matches else [])

    def prepare_messages(self) -> None:
        """Deliver matching messages in both directions plus unrelated control messages."""
        session = self.session
        for sender, peer, text in ((User.Alice, User.Bob, ALICE_MESSAGE), (User.Bob, User.Alice, BOB_MESSAGE),
                                   (User.Alice, User.Bob, 'Alice unrelated control'), (User.Bob, User.Alice, 'Bob unrelated control')):
            run_action(session, sender, 'send_search_message', text=text)
            run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
