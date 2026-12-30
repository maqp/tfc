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


class TestGroupMemberViews(unittest.TestCase):
    """Keep the same four-person membership visible in the three actual program views."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Create and explicitly join a new Friends group in this test's saved-user copies."""
        self.session = load_test_users(self)
        run_action(self.session, User.Alice, 'create_group_with_members')
        for side in (User.Bob, User.Chuck, User.David):
            run_action(self.session, side, 'join_invited_group')

    def test_view_group_members_in_transmitter_receiver_and_relay(self) -> None:
        """Compare exact member cards, Receiver metadata, and refreshed Relay claims and graph across restart."""
        session = self.session
        for phase in ('after joining', 'after restart'):
            if phase == 'after restart':
                session.restart()
            for side in session.sides:
                with self.subTest(participant=side, phase=phase):
                    peers = [peer for peer in session.sides if peer != side]
                    run_action(session, side, 'select_group')
                    run_action(session, side, 'check_group_membership', name='Friends', members=peers)
                    run_action(session, side, 'refresh_group_members', members=peers)
                    run_action(session, side, 'inspect_group_members')


if __name__ == '__main__':
    unittest.main()
