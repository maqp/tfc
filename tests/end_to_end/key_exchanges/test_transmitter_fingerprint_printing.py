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

import shutil
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestTransmitterFingerprintPrinting(unittest.TestCase):
    """Print stored fingerprints locally with short account labels and check the Close button."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and capture actual GUI fingerprints and unchanged-message baselines."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'inspect_contact_fingerprints', method='button')
            shutil.copyfile(self.session.shared / f'{side}.contact_fingerprints_{peer}.json',
                            self.session.shared / f'{side}.fingerprint.json')
            run_action(self.session, side, 'capture_forwarding_baseline', text='local print sentinel', count=0)

    def test_print_fingerprints_from_transmitter_without_export_reminder(self) -> None:
        """Inspect both actual PDFs and require preserved drafts, trust, histories, and no Relay-export reminder."""
        for side in self.session.sides:
            with self.subTest(printing_user=side):
                run_action(self.session, side, 'print_fingerprints', method='local', enabled=True)
        for side in self.session.sides:
            run_action(self.session, side, 'check_forwarding_unsent')


if __name__ == '__main__':
    unittest.main()
