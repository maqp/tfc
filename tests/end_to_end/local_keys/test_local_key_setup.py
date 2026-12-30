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
from tests.end_to_end.common.statics import User


class TestLocalKeySetup(unittest.TestCase):
    """Complete the contrast, checksum, and confirmation steps of one user's first local-key exchange."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Register an independent fresh Alice without creating contacts or using saved installations."""
        self.session = self.enterContext(FunctionalitySession((User.Alice,), initial_setup=True, settings=True))
        run_action(self.session, User.Alice, 'create_master_passwords')

    def test_local_key_setup(self) -> None:
        """Import the authentic local key after rejecting a bad checksum and an incorrect confirmation code."""
        run_action(self.session, User.Alice, 'complete_initial_setup')
        run_action(self.session, User.Alice, 'check_initial_setup')
        self.assertTrue((self.session.shared / 'alice.initial_setup.json').is_file())


if __name__ == '__main__':
    unittest.main()
