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
from tests.end_to_end.common.statics import User


class TestOwnAddress(unittest.TestCase):
    """Copy each user's own profile accounts from Relay's real clipboard control."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four isolated friends, add a second account each, and retain their original chat selections."""
        self.session = load_test_users(self)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck)):
            run_action(self.session, side, 'create_navigation_profile', text='Work')
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)

    def test_reveal_copy_and_hide_my_relay_address(self) -> None:
        """Cancel or approve the reveal, copy the current account, and mask it again after switching profiles."""
        for side in self.session.sides:
            for profile in ('main', 'work', 'main'):
                with self.subTest(participant=side, relay_profile=profile):
                    run_action(self.session, side, 'copy_own_address', profile=profile)


if __name__ == '__main__':
    unittest.main()
