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


class TestGroupMessageForwardingCancellation(unittest.TestCase):
    """Dismiss group forwarding without copying the source over an existing draft."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, their common group, and an Alice/Bob/Chuck Side Room."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Bob, 'edit_group', which='control', name='Side Room', members=[User.Alice, User.Chuck])
        for side in (User.Alice, User.Chuck):
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'join_expanded_group', which='control', name='Side Room', members=members)
        for side in (User.Alice, User.Bob, User.Chuck):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_cancel_forwarding_to_group_without_losing_unsent_messages(self) -> None:
        """Preserve drafts through Cancel, Escape, group navigation, and profile navigation."""
        session = self.session
        run_action(session, User.Alice, 'create_extra_profile')
        run_action(session, User.Alice, 'prepare_settings_contact')
        for method in ('button', 'escape', 'contact', 'profile'):
            with self.subTest(cancel=method):
                original = f'alice canceled group forwarding source via {method}'
                draft    = f'Previous unsent group {method} draft:\n café 東京 🙂  '
                run_action(session, User.Alice, 'select_group')
                run_action(session, User.Alice, 'send_group_message', text=original)
                for side in session.sides:
                    run_action(session, side, 'check_group_saved', text=original)
                for side in session.sides:
                    run_action(session, side, 'capture_forwarding_baseline', profile='main', which='group', text=original,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                run_action(session, User.Alice, 'open_forwarding', text=original, keep=draft)
                run_action(session, User.Alice, 'cancel_forwarding', text=original, profile='main', which='control',
                           method=method)
                for side in session.sides:
                    run_action(session, side, 'check_forwarding_unsent')

                # Deliver only the preserved draft before checking for late copies of the canceled source.
                run_action(session, User.Alice, 'prepare_settings_contact')
                run_action(session, User.Alice, 'select_group')
                run_action(session, User.Alice, 'send_preserved_forwarding_draft', profile='main', which='group', keep=draft)
                for side in session.sides:
                    run_action(session, side, 'check_group_message', text=draft,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming)
                    run_action(session, side, 'check_group_saved', text=draft)
                    run_action(session, side, 'check_canceled_forward_copy_absent', text=original)
                run_action(session, User.Alice, 'check_forward_source')


if __name__ == '__main__':
    unittest.main()
