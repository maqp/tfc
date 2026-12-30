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


class TestPSKFiles(unittest.TestCase):
    """Exchange newly exported encrypted PSK files between isolated Alice and Chuck."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore the file-PSK pair and remove their saved contact keys through the GUI."""
        self.session = load_test_users(self, sides=(User.Alice, User.Chuck))
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'remove_contact', method='gui')

    def test_exchange_pre_shared_key_files(self) -> None:
        """Export, transfer, import, confirm, authenticate trust, and retain bidirectional PSK messaging."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_psk', which=User.Chuck, method='file')
        chuck_id = session.send(User.Chuck, 'add_peer_psk', which=User.Alice, method='file')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Chuck, chuck_id)
        exports = {side: json.loads((session.shared / f'{side}.psk.json').read_text(encoding='utf-8'))
                   for side in session.sides}
        self.assertEqual(exports[User.Alice]['address'], exports[User.Chuck]['peer'])
        self.assertEqual(exports[User.Chuck]['address'], exports[User.Alice]['peer'])
        self.assertNotEqual(exports[User.Alice]['file'], exports[User.Chuck]['file'])
        for side in session.sides:
            self.assertFalse(Path(exports[side]['file']).exists(), 'Receiver must erase imported PSK media')
        for phase in ('after import', 'after restart'):
            with self.subTest(phase=phase):
                if phase == 'after restart':
                    session.restart()
                for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
                    run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                for sender, recipient in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
                    text = f'{sender} PSK files {phase}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
