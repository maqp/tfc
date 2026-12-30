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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestProfileDeletion(unittest.TestCase):
    """Refuse deletion of occupied profiles and confirm deletion of empty ones."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select their original Main contacts."""
        self.session = load_test_users(self)
        for side, peer in PEERS.items():
            run_action(self.session, side, 'select_group_contact', which=peer)
        for side in self.session.sides:
            run_action(self.session, side, 'create_extra_profile')
            run_action(self.session, side, 'rename_and_select_profile')

    def test_refuse_nonempty_profile_deletion_and_delete_empty_profile(self) -> None:
        """Keep Main's contacts, cancel empty-profile deletion, then remove it from all programs."""
        session = self.session
        for side in session.sides:
            with self.subTest(installation=side):
                run_action(session, side, 'check_nonempty_profile')
                run_action(session, side, 'delete_extra_profile')
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                peers = [peer for peer in session.sides if peer != side]
                run_action(session, side, 'check_profile_contacts', profile='main', peers=peers)
        for sender, receiver in PEERS.items():
            with self.subTest(sender=sender, surviving_route=receiver):
                text = f'{sender} Main message after refused and confirmed profile deletion'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
