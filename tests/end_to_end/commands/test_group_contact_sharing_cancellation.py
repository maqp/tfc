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


class TestGroupContactSharingCancellation(unittest.TestCase):
    """Cancel eligible group selections without sending cards or changing any chat history."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create the three-person group used by each cancellation."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', name='Friends', members=[User.Bob, User.Chuck])
        for side in (User.Bob, User.Chuck):
            members = [peer for peer in MEMBERS if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

        # Wait for join notices to reach Receiver history before taking the cancellation baseline.
        for index, side in enumerate(MEMBERS[:-1]):
            run_action(session, side, 'select_group')
            for peer in MEMBERS[index + 1:]:
                run_action(session, side, 'check_receiver_group_notice', text=f'{peer.title()} joined the group.')

        for side in (User.Alice, User.Bob):
            run_action(session, side, 'prepare_settings_contact')

    def test_cancel_group_contact_sharing_without_sending_contact_cards(self) -> None:
        """Reject Escape and Cancel-button choices before and after blocking a group member."""
        session = self.session
        for blocked in (False, True):
            if blocked:
                run_action(session, User.Alice, 'prepare_settings_contact')
                run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
            for method in ('cancel', 'cancel_button'):
                with self.subTest(blocked=blocked, method=method):
                    for side in session.sides:
                        run_action(session, side, 'capture_forwarding_baseline', count=0, text='sharing cancel snapshot')
                    run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck,
                               enabled=blocked, method='group', value=method)
                    for side in session.sides:
                        run_action(session, side, 'check_forwarding_unsent')
                        run_action(session, side, 'check_shared_contact_card', count=0)

        # Confirm a fresh selection so delayed or accidentally queued canceled shares also fail the exact counts.
        run_action(session, User.Alice, 'check_restored_blocking')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        run_action(session, User.Alice, 'share_with_blocked_destinations', which=User.Chuck, enabled=False, method='group')
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'check_shared_contact_card', count=1)
        for side in (User.Alice, User.David):
            run_action(session, side, 'check_shared_contact_card', count=0)

        for side in MEMBERS:
            members = [peer for peer in MEMBERS if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
            run_action(session, side, 'select_group')
        probe = 'alice fresh group probe after canceling contact sharing'
        run_action(session, User.Alice, 'send_group_message', text=probe)
        for viewer in MEMBERS:
            run_action(session, viewer, 'check_group_message', text=probe,
                       direction=MsgDir.Outgoing if viewer == User.Alice else MsgDir.Incoming)
        run_action(session, User.David, 'check_message_absent', text=probe)


if __name__ == '__main__':
    unittest.main()
