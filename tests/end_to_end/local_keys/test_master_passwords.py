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


class TestMasterPasswords(unittest.TestCase):
    """Create real Transmitter and Receiver master passwords for all four fresh users."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Start empty Alice, Bob, Chuck, and David installations at their registration screens."""
        self.session = self.enterContext(FunctionalitySession((User.Alice, User.Bob, User.Chuck, User.David),
                                                            initial_setup=True, settings=True))

    def test_create_master_passwords_only_after_correcting_oversized_or_mismatched_drafts(self) -> None:
        """Keep complete oversized drafts and require matching valid passwords before registration."""
        session = self.session
        self.assertIsNone(session.prepared_users)
        self.assertEqual(len(set(session.working_dirs.values())), 4)
        for side in session.sides:
            with self.subTest(participant=side):
                run_action(session, side, 'create_master_passwords', method='oversized-pastes')
                self.assertFalse((session.shared / f'{side}.initial_setup.json').exists())
                self.assertFalse((session.shared / f'{side}.address.json').exists())


class TestGeneratedMasterPassword(unittest.TestCase):
    """Register fresh Transmitter and Receiver accounts with generated passwords."""

    def test_accepting_a_new_generated_password_creates_an_address_i_can_reopen(self) -> None:
        """Cancel, regenerate, and reopen using Argon2 at its minimum cost."""
        session = self.enterContext(FunctionalitySession((User.Alice,),
                                                         initial_setup         = True,
                                                         minimum_argon2_memory = True))
        run_action(session, User.Alice, 'register_with_generated_password')
        session.restart()


if __name__ == '__main__':
    unittest.main()
