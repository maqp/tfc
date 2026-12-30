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


class TestGroupMessageForwardingPolicy(unittest.TestCase):
    """Keep group forwarding subject to the active traffic-masking destination lock."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own logged four-person group."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)

    def test_refuse_forwarding_to_group_while_traffic_masking_is_enabled(self) -> None:
        """Reject group copies without moving the direct lock, then forward after disabling masking."""
        original = 'alice original before masked group forwarding rejection'
        control  = 'alice logged direct probe after group forwarding rejection'

        session = self.session
        run_action(session, User.Alice, 'send_message', text=original)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=original)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Alice, 'prepare_settings_contact')
        self.capture_source_baseline(session, original)
        run_action(session, User.Alice, 'open_forwarding', text=original, keep='Prior unavailable-group draft')
        run_action(session, User.Alice, 'check_unavailable_forwarding', text=original, profile='main', which='group',
                   setting='masking')
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Alice, 'prepare_settings_contact')
        run_action(session, User.Alice, 'send_message', text=control)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=control)
        for side in session.sides:
            run_action(session, side, 'check_canceled_forward_copy_absent', text=original)
        run_action(session, User.Alice, 'check_forward_source')

        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=False)
        run_action(session, User.Alice, 'prepare_settings_contact')
        self.capture_source_baseline(session, original)
        run_action(session, User.Alice, 'open_forwarding', text=original, keep='Recovered group forwarding draft')
        run_action(session, User.Alice, 'choose_forwarding_destination', text=original, profile='main', which='group')
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'send_forwarded_draft', text=original, profile='main', which='group')
        for side in session.sides:
            run_action(session, side, 'check_forwarded_delivery', profile='main', which='group', text=original,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
            run_action(session, side, 'check_forwarding_history', count=1)
        run_action(session, User.Alice, 'check_forward_source')

    @staticmethod
    def capture_source_baseline(
            session  : FunctionalitySession,
            original : str,
            ) -> None:
        """Pin every installation after source delivery and the destination-policy change."""
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', profile='main', text=original,
                       which=User.Bob if side == User.Alice else User.Alice,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming,
                       count=1 if side in (User.Alice, User.Bob) else 0)


if __name__ == '__main__':
    unittest.main()
