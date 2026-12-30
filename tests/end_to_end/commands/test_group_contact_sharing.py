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


MEMBERS = (User.Alice, User.Bob, User.Chuck)


class TestGroupContactSharing(unittest.TestCase):
    """Exclude blocked recipients from group cards without changing the group's members."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create Friends with Alice, Bob, and Chuck."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', name='Friends', members=[User.Bob, User.Chuck])
        for side in (User.Bob, User.Chuck):
            members = [peer for peer in MEMBERS if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

        # Include the asynchronous join notices in the Receiver history baseline.
        for index, side in enumerate(MEMBERS[:-1]):
            run_action(session, side, 'select_group')
            for peer in MEMBERS[index + 1:]:
                run_action(session, side, 'check_receiver_group_notice', text=f'{peer.title()} joined the group.')

        for side in (User.Alice, User.Bob):
            run_action(session, side, 'prepare_settings_contact')

    def test_share_contact_card_without_sending_it_to_blocked_group_members(self) -> None:
        """Filter both a picked group and stale backend recipients, then restore the full eligible group."""
        session = self.session
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        for count, method in enumerate(('group', 'backend'), start=1):
            with self.subTest(blocked=True, method=method):
                for side in session.sides:
                    run_action(session, side, 'capture_forwarding_baseline', count=0, text='group sharing snapshot')
                run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck,
                           enabled=True, method=method)
                run_action(session, User.Chuck, 'check_shared_contact_card', count=count)
                for side in (User.Alice, User.Bob, User.David):
                    run_action(session, side, 'check_shared_contact_card', count=0)
                for side in session.sides:
                    run_action(session, side, 'check_forwarding_unsent')

        for side in MEMBERS:
            members = [peer for peer in MEMBERS if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
        run_action(session, User.Alice, 'check_restored_blocking')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        with self.subTest(blocked=False, method='group'):
            run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck,
                       enabled=False, method='group')
            run_action(session, User.Bob, 'check_shared_contact_card', count=1)
            run_action(session, User.Chuck, 'check_shared_contact_card', count=3)
            for side in (User.Alice, User.David):
                run_action(session, side, 'check_shared_contact_card', count=0)

        for side in MEMBERS:
            run_action(session, side, 'select_group')
        for sender in MEMBERS:
            text = f'{sender} Friends probe after blocked group contact sharing'
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in MEMBERS:
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
            run_action(session, User.David, 'check_message_absent', text=text)


if __name__ == '__main__':
    unittest.main()
