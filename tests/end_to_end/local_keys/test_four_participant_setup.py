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
from tests.end_to_end.common.statics import User


class TestFourParticipantSetup(unittest.TestCase):
    """Keep four separately registered accounts and local keys distinct through an installation restart."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Register all four participants in their own new temporary installations."""
        self.session = self.enterContext(FunctionalitySession((User.Alice, User.Bob, User.Chuck, User.David),
                                                            initial_setup=True, settings=True))
        for side in self.session.sides:
            run_action(self.session, side, 'create_master_passwords')

    def test_set_up_local_keys_for_all_four_participants(self) -> None:
        """Complete four independent local-key exchanges and reopen the same accounts and persisted keysets."""
        session = self.session
        for side in session.sides:
            with self.subTest(participant=side, phase='setup'):
                run_action(session, side, 'complete_initial_setup')
                run_action(session, side, 'check_initial_setup')
        identities = {side: json.loads((session.shared / f'{side}.initial_setup.json').read_text(encoding='utf-8'))
                      for side in session.sides}
        self.assertEqual(len({identity['address'] for identity in identities.values()}), 4)
        self.assertEqual(len({identity['lkpk_hash'] for identity in identities.values()}), 4)
        self.assertEqual(len(set(session.working_dirs.values())), 4)

        original_dirs = dict(session.working_dirs)
        session.restart()
        self.assertEqual(session.working_dirs, original_dirs)
        for side in session.sides:
            with self.subTest(participant=side, phase='restart'):
                run_action(session, side, 'check_initial_setup')
                identity = json.loads((session.shared / f'{side}.initial_setup.json').read_text(encoding='utf-8'))
                self.assertEqual(identity, identities[side])


if __name__ == '__main__':
    unittest.main()
