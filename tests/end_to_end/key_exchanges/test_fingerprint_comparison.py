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


class TestFingerprintComparison(unittest.TestCase):
    """Classify a real wrong-contact comparison as compromised, then verify the correct pair."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Read actual Alice/Bob and Bob/Chuck fingerprints from isolated saved users."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Bob, User.Chuck)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'inspect_contact_fingerprints', method='button')
        run_action(self.session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice)

    def test_verify_matching_fingerprints_and_reject_mismatches(self) -> None:
        """Persist compromised trust for a mismatched reference, then authenticate matching values on both users."""
        session = self.session
        run_action(session, User.Alice, 'compare_contact_fingerprints', method='mismatch', which=User.Chuck)
        run_action(session, User.Alice, 'inspect_contact_fingerprints', method='button', value='-1')
        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
        run_action(session, User.Alice, 'inspect_contact_fingerprints', method='command', value='-1')
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'compare_contact_fingerprints', method='match', which=side)
            run_action(session, side, 'inspect_contact_fingerprints', method='button', value='1')
        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'inspect_contact_fingerprints', method='command', value='1')
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} matched fingerprints after restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
