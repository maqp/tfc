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


PAIRS = ((User.Bob, User.Chuck), (User.Bob, User.David), (User.Chuck, User.David))


class TestGroupParticipantKeys(unittest.TestCase):
    """Repeat the three public-key exchanges between Alice's future group peers."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore all four people with their original independent friendships."""
        self.session = load_test_users(self)
        for side in self.session.sides:
            run_action(self.session, side, 'check_contact_profiles', method='before')

    def test_exchange_contact_keys_between_group_participants(self) -> None:
        """Replace each peer pair's keys, compare fingerprints, and deliver both ways before and after restart."""
        session = self.session
        for first, second in PAIRS:
            with self.subTest(exchange=(first, second)):
                for side, peer in ((first, second), (second, first)):
                    run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                    run_action(session, side, 'remove_contact', method='gui')
                first_id  = session.send(first, 'add_peer_contact', profile='main', which=second)
                second_id = session.send(second, 'add_peer_contact', profile='main', which=first)
                session.wait_result(first, first_id)
                session.wait_result(second, second_id)
                self.check_messages(first, second, 'after exchange')
        session.restart()
        for first, second in PAIRS:
            with self.subTest(restored_pair=(first, second)):
                self.check_messages(first, second, 'after restart')
        for side in session.sides:
            run_action(session, side, 'check_contact_profiles', method='after')
            peer = User.Bob if side == User.Alice else User.Alice
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'check_profile_contacts', profile='main',
                       peers=[other for other in session.sides if other != side])

    def check_messages(self,
                       first  : User,
                       second : User,
                       phase  : str,
                       ) -> None:
        """Require both pair-owned Receiver conversations to receive a fresh encrypted message."""
        session = self.session
        for side, peer in ((first, second), (second, first)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
        for sender, recipient in ((first, second), (second, first)):
            text = f'{sender} to {recipient} group participant keys {phase}'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
