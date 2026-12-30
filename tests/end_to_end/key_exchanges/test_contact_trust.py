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
import shutil
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestContactTrust(unittest.TestCase):
    """Protect trust changes with authentication and retain the original fingerprints across restart."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and retain each original displayed fingerprint and trust level."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'inspect_contact_fingerprints', method='button')
            shutil.copyfile(self.session.shared / f'{side}.contact_fingerprints_{peer}.json',
                            self.session.shared / f'{side}.fingerprint.json')

    def test_change_contact_trust_level(self) -> None:
        """Cancel authentication without saving, then authenticate the new level and reopen the same keys."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'change_trust_level')
        for phase in ('after change', 'after restart'):
            if phase == 'after restart':
                session.restart()
            for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                with self.subTest(participant=side, phase=phase):
                    original = json.loads((session.shared / f'{side}.fingerprint.json').read_text(encoding='utf-8'))
                    run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                    run_action(session, side, 'inspect_contact_fingerprints', method='command',
                               value=str(int(original['trust']) + 1))
                    actual = json.loads((session.shared / f'{side}.contact_fingerprints_{peer}.json')
                                        .read_text(encoding='utf-8'))
                    self.assertEqual(actual['tx'], original['tx'])
                    self.assertEqual(actual['rx'], original['rx'])
            for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                text = f'{sender} trust change {phase}'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
