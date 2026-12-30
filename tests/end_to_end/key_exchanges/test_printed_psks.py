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

import json
import unittest

from pathlib import Path

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestPrintedPSKs(unittest.TestCase):
    """Exchange actual printed PSK PDFs through Alice's and David's Receiver forms."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore the paper-PSK pair and remove their saved contact keys through the GUI."""
        self.session = load_test_users(self, sides=(User.Alice, User.David))
        for side, peer in ((User.Alice, User.David), (User.David, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'remove_contact', method='gui')

    def test_exporting_printed_psks_opens_the_pdfs_and_the_printouts_unlock_messaging(self) -> None:
        """Open the PDFs through the desktop handler, import both printouts, then chat after reopening."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_psk', which=User.David, method='paper', value='desktop-pdf')
        david_id = session.send(User.David, 'add_peer_psk', which=User.Alice, method='paper', value='desktop-pdf')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.David, david_id)
        exports = {side: json.loads((session.shared / f'{side}.psk.json').read_text(encoding='utf-8'))
                   for side in session.sides}
        self.assertEqual(exports[User.Alice]['address'], exports[User.David]['peer'])
        self.assertEqual(exports[User.David]['address'], exports[User.Alice]['peer'])
        self.assertNotEqual(exports[User.Alice]['file'], exports[User.David]['file'])
        for side in session.sides:
            self.assertTrue(Path(exports[side]['file']).read_bytes().startswith(b'%PDF-'))
        for phase in ('after paper import', 'after restart'):
            with self.subTest(phase=phase):
                if phase == 'after restart':
                    session.restart()
                for side, peer in ((User.Alice, User.David), (User.David, User.Alice)):
                    run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                for sender, recipient in ((User.Alice, User.David), (User.David, User.Alice)):
                    text = f'{sender} printed PSK {phase}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
