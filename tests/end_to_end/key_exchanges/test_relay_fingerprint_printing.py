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

from pathlib import Path

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


class TestRelayFingerprintPrinting(unittest.TestCase):
    """Print real Relay exports with handwriting spaces in place of account addresses."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and export their actual GUI fingerprint pairs through the real queues."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'inspect_contact_fingerprints', method='button')
            shutil.copyfile(self.session.shared / f'{side}.contact_fingerprints_{peer}.json',
                            self.session.shared / f'{side}.fingerprint.json')
            run_action(self.session, side, 'export_fingerprints')
            run_action(self.session, side, 'capture_forwarding_baseline', text='Relay print sentinel', count=0)

    def test_print_fingerprints_from_relay_without_full_addresses(self) -> None:
        """Inspect each exported card's A4 PDF, exact numeric order, account-free labels, and unchanged chat state."""
        for side in self.session.sides:
            with self.subTest(printing_user=side):
                run_action(self.session, side, 'print_fingerprints', method='relay', enabled=True)
        for side in self.session.sides:
            run_action(self.session, side, 'check_forwarding_unsent')

    def test_printing_twice_keeps_both_pdfs_until_i_delete_the_fingerprint_export(self) -> None:
        """Read both PDFs before deleting the card and check both paths disappear."""
        run_action(self.session, User.Alice, 'print_relay_fingerprints_for_cleanup', method='delete')

    def test_closing_relay_removes_fingerprint_pdfs_and_retries_a_failed_cleanup(self) -> None:
        """Close the app with one open card and one PDF left by a failed card cleanup."""
        session = self.session
        run_action(session, User.Alice, 'print_relay_fingerprints_for_cleanup', method='shutdown')
        run_action(session, User.Bob, 'print_relay_fingerprints_for_cleanup', method='retry')

        paths: list[Path] = []
        for side in session.sides:
            record = read_record(session.shared / f'{side}.relay_prints.json')
            if record is None:
                raise AssertionError(f'Missing {side} Relay print paths')
            paths.extend(Path(path) for path in record.values())
        self.assertEqual([path.exists() for path in paths], [True, True, True, False])

        session.close(check_exit=True)
        for path in paths:
            self.assertFalse(path.exists(), path)


if __name__ == '__main__':
    unittest.main()
