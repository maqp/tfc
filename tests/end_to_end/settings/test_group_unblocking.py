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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.Alice, User.David: User.Alice}


class TestGroupUnblocking(unittest.TestCase):
    """Restore real multicast delivery after explicitly unblocking a retained member."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own logged group."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for side in session.sides:
            for peer in session.sides:
                if peer != side:
                    run_action(session, side, 'select_group_contact', which=peer)
                    run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
            run_action(session, side, 'select_group')

    def test_unblock_group_member_and_send_group_messages_again(self) -> None:
        """Restore all recipients' messages and exact files without releasing refused drafts or changing membership."""
        session = self.session
        for sender, blocked in PEERS.items():
            with self.subTest(sender=sender, blocked=blocked):
                original = f'{sender} original before group unblocking'
                refused  = f'{sender} refused draft before group unblocking'
                edit     = f'{sender} refused edit before group unblocking'
                probe    = f'{sender} fresh multicast after explicit unblocking'

                refused_file = f'{sender}-before-group-unblocking.bin'
                restored     = f'{sender}-after-group-unblocking.bin'
                members      = [peer for peer in session.sides if peer != sender]
                run_action(session, sender, 'send_group_message', text=original)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_saved', text=original)
                run_action(session, sender, 'prepare_settings_contact')
                run_action(session, sender, 'change_contact_blocking', method='menu', enabled=True, value='apply')
                run_action(session, sender, 'select_group')
                run_action(session, sender, 'reject_blocked_group_delivery', text=original, keep=edit,
                           missing=refused, file_name=refused_file, members=members)
                run_action(session, sender, 'check_restored_blocking')
                run_action(session, sender, 'change_contact_blocking', method='menu', enabled=False, value='apply')
                for viewer in session.sides:
                    run_action(session, viewer, 'select_group')
                run_action(session, sender, 'send_group_message', text=probe, count=1)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_rejected_group_delivery', text=original, keep=probe,
                               missing=[refused, edit], file_name=refused_file)

                for receiver in members:
                    run_action(session, receiver, 'select_group_contact', which=sender)
                    run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'send_file', which='group', file_name=restored)
                for receiver in members:
                    run_action(session, receiver, 'check_file', file_name=restored)
                run_action(session, sender, 'check_file_cancelled', file_name=restored)

                for viewer in session.sides:
                    run_action(session, viewer, 'select_group')
                reply = f'{blocked} group reply after {sender} unblocks the member'
                run_action(session, blocked, 'send_group_message', text=reply, count=1)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_message', text=reply,
                               direction=MsgDir.Outgoing if viewer == blocked else MsgDir.Incoming)
                    run_action(session, viewer, 'check_group_saved', text=reply)
                    expected = [peer for peer in session.sides if peer != viewer]
                    run_action(session, viewer, 'check_group_membership', name='Friends', members=expected)


if __name__ == '__main__':
    unittest.main()
