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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestRelayGroupRefresh(unittest.TestCase):
    """Fetch complete peer membership claims without changing local group routing."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create Friends plus an independent Bob/David Side Room."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.David)
        run_action(session, User.David, 'join_expanded_group', which='control', name='Side Room', members=[User.Bob])
        for side in session.sides:
            run_action(session, side, 'select_group')

    def test_refresh_group_members_from_relay(self) -> None:
        """Require real successful member-list fetches, exact claims, and the four-person graph."""
        session  = self.session
        group_id = json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8'))['id']

        addresses: dict[str, str] = {}
        for side in session.sides:
            addresses[side] = json.loads((session.shared / f'{side}.address.json')
                                       .read_text(encoding='utf-8'))['address']

        for side in session.sides:
            with self.subTest(viewer=side):
                members     = [peer for peer in session.sides if peer != side]
                trace_path  = session.root / 'router.log'
                trace_start = trace_path.stat().st_size
                run_action(session, side, 'refresh_group_members', members=members)
                with trace_path.open(encoding='utf-8') as trace:
                    trace.seek(trace_start)
                    requests = trace.read().splitlines()
                for peer in members:
                    prefix = f'get {addresses[peer][:8]} '
                    path   = f'/group_member_list/{group_id} 200 '
                    self.assertTrue(any(request.startswith(prefix) and path in request for request in requests),
                                    f'{side} did not fetch {peer} membership with HTTP 200')
                run_action(session, side, 'check_group_membership', name='Friends', members=members)
                run_action(session, side, 'inspect_relay_group_views', members=members, which=members[0])

        for side, peer in ((User.Bob, User.David), (User.David, User.Bob)):
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=[peer])
            run_action(session, side, 'select_control_group')
        for sender, viewer in ((User.Bob, User.David), (User.David, User.Bob)):
            text = f'{sender} Side Room control after Relay group refresh'
            run_action(session, sender, 'send_control_group_message', text=text)
            run_action(session, viewer, 'check_control_group_message', text=text, direction=MsgDir.Incoming)
            for spectator in (User.Alice, User.Chuck):
                run_action(session, spectator, 'check_message_absent', text=text)

        for side in session.sides:
            run_action(session, side, 'select_group')
        for sender in session.sides:
            text = f'{sender} Friends message after Relay member refresh'
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)

    def test_large_membership_claims_show_the_full_list_instead_of_a_partial_map(self) -> None:
        """Fetch real peer claims at and above the 32-account map limit without changing local group routing."""
        for count in (32, 33):
            with self.subTest(addresses=count):
                run_action(self.session, User.Bob, 'inspect_relay_group_views', method='publish-large', count=count)
                run_action(self.session, User.Alice, 'inspect_relay_group_views', method='large', count=count)
                run_action(self.session, User.Alice, 'check_group_membership', name='Friends', members=[User.Bob, User.Chuck, User.David])

    def test_switching_relay_groups_and_profiles_shows_only_the_selected_groups_log_and_members(self) -> None:
        """Keep Friends, Side Room, and Work separate while reading activity and browsing membership."""
        run_action(self.session, User.Bob, 'create_navigation_profile', text='Work')
        run_action(self.session, User.Bob, 'inspect_relay_group_views', method='switch')


if __name__ == '__main__':
    unittest.main()
