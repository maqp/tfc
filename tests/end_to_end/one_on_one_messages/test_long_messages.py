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


class TestLongDirectMessages(unittest.TestCase):
    """Retain exact long, multiline, and Unicode content through the real encrypted message route."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and select their original profiles and contacts."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)

    def test_send_long_messages_with_line_breaks_and_unicode(self) -> None:
        """Paste full messages and require one exact sent and received copy without line or character changes."""
        session = self.session

        bodies = {'long ASCII': 'purple apples and quiet rivers. ' * 180,
                  'multiline Unicode': 'First line: café, cafe\u0301, 東京, Ελληνικά, Привет, مرحبا 🌍\n\n'
                                       'Second paragraph: 👨‍👩‍👧‍👦 👍🏽 <b>literal markup</b> & symbols',
                  'long multiline Unicode': '\n'.join(
                      f'Line {index:03d}: café 東京 🙂 Ελληνικά Привет <i>literal {index * 7919}</i> & symbols'
                      for index in range(120))}
        for kind, body in bodies.items():
            for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                with self.subTest(sender=sender, kind=kind):
                    text = f'{sender} {kind}\n{body}'
                    run_action(session, sender, 'send_search_message', text=text)
                    run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
