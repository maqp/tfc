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

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestFingerprintPopover(unittest.TestCase):
    """Open exact public-key fingerprints through the header and /verify controls."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four users with their original public-key and PSK contacts."""
        self.session = load_test_users(self)

    def test_open_fingerprint_popover(self) -> None:
        """Show the stored fingerprints for each hybrid pair without changing trust or selection."""
        session = self.session
        for first, second in ((User.Alice, User.Bob), (User.Bob, User.Chuck), (User.Bob, User.David), (User.Chuck, User.David)):
            for side, peer in ((first, second), (second, first)):
                run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                for entry in ('button', 'command'):
                    with self.subTest(participant=side, peer=peer, entry=entry):
                        run_action(session, side, 'inspect_contact_fingerprints', method=entry)
            first_pair = json.loads((session.shared / f'{first}.contact_fingerprints_{second}.json')
                                    .read_text(encoding='utf-8'))
            second_pair = json.loads((session.shared / f'{second}.contact_fingerprints_{first}.json')
                                     .read_text(encoding='utf-8'))
            self.assertEqual(first_pair['address'], second_pair['peer'])
            self.assertEqual(second_pair['address'], first_pair['peer'])
            self.assertEqual(first_pair['tx'], second_pair['rx'])
            self.assertEqual(first_pair['rx'], second_pair['tx'])


if __name__ == '__main__':
    unittest.main()
