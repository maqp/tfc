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


class TestHybridKeyExchange(unittest.TestCase):
    """Exchange new hybrid keys through real profile-owned Relay cards."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends and create a fresh Bob account for this exchange."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        run_action(self.session, User.Bob, 'create_navigation_profile', text='Work')

    def test_exchange_hybrid_keys(self) -> None:
        """Correct key typos using Relay feedback, match fingerprints, and deliver both ways after restart."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='main', which=User.Bob, method='work', value='manual-feedback')
        bob_id   = session.send(User.Bob, 'add_peer_contact', profile='work', which=User.Alice, value='manual-feedback')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for phase in ('after exchange', 'after restart'):
            with self.subTest(phase=phase):
                if phase == 'after restart':
                    session.restart()
                run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob, method='work')
                run_action(session, User.Bob, 'select_navigation_contact', profile='work', which=User.Alice)
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} hybrid keys {phase}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
