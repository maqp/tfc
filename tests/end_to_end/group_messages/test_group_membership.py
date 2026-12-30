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

from src.common.statics import FieldLength
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupMembership(unittest.TestCase):
    """Route messages using each group's saved members without changing other groups."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, three-person Friends, and Bob/David Side Room."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck])
        for side in (User.Bob, User.Chuck):
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.David)
        run_action(session, User.David, 'join_expanded_group', which='control', name='Side Room', members=[User.Bob])
        for side in (User.Bob, User.David):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'save_group_option', which='control', setting='unread', enabled=True)
        run_action(session, User.Bob, 'select_group')

    def test_add_group_member_and_send_them_new_messages(self) -> None:
        """Exclude David before joining, then exchange new messages among all four members."""
        before = 'alice group message before David joined'

        session = self.session
        run_action(session, User.Alice, 'send_group_message', text=before)
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'check_group_message', text=before, direction=MsgDir.Incoming)
        run_action(session, User.David, 'check_group_absent', text=before)
        self.add_david()
        run_action(session, User.Bob, 'check_receiver_group_notice', text='Alice added David to the group.')
        run_action(session, User.David, 'check_group_message_absent', text=before)
        for sender in session.sides:
            with self.subTest(sender=sender):
                text = f'{sender} group message after David joined'
                run_action(session, sender, 'send_group_message', text=text)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)

    def test_remove_member_and_stop_sending_them_group_messages(self) -> None:
        """Remove David from each sender while retaining his contact and separate group."""
        before = 'david group message before membership removal'

        session = self.session
        self.add_david()
        run_action(session, User.David, 'send_group_message', text=before)
        for side in (User.Alice, User.Bob, User.Chuck):
            run_action(session, side, 'check_group_message', text=before, direction=MsgDir.Incoming)
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'edit_group', name='Friends', members=members)
        run_action(session, User.Bob, 'check_relay_group_activity', text='removed contacts from group',
                   value=User.Alice, members=[User.David])
        run_action(session, User.Alice, 'check_relay_group_activity', text='&lt;you&gt; removed contacts from group',
                   members=[User.David])
        run_action(session, User.Bob, 'check_receiver_group_notice', text='Alice removed David from their group.')
        for sender in (User.Alice, User.Bob, User.Chuck):
            text = f'{sender} group message after David removed'
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in (User.Alice, User.Bob, User.Chuck):
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
            run_action(session, User.David, 'check_group_message_absent', text=text)
        run_action(session, User.David, 'check_group_membership', name='Friends', members=[User.Alice, User.Bob, User.Chuck])
        self.check_side_room('after removal')
        run_action(session, User.Bob, 'select_group_contact', which=User.David)
        run_action(session, User.Bob, 'send_message', text='bob direct after removing David from Friends')
        run_action(session, User.David, 'select_group_contact', which=User.Bob)
        run_action(session, User.David, 'check_message', text='bob direct after removing David from Friends',
                   direction=MsgDir.Incoming)

        session.restart()
        for side in (User.Alice, User.Bob, User.Chuck):
            run_action(session, side, 'select_group')
            members = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
        run_action(session, User.David, 'check_group_membership', name='Friends', members=[User.Alice, User.Bob, User.Chuck])
        text = 'Friends message after reopening TFC with David removed'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.David, 'check_group_message_absent', text=text)

    def test_add_and_remove_members_without_changing_other_groups(self) -> None:
        """Change Bob's local Friends routing and preserve both Side Room replicas."""
        session = self.session
        for phase, members in (('after addition', [User.Alice, User.Chuck, User.David]), ('after removal', [User.Alice])):
            with self.subTest(members=members):
                run_action(session, User.Bob, 'select_group')
                run_action(session, User.Bob, 'edit_group', name='Friends', members=members)
                for side in (User.Alice, User.Chuck):
                    unchanged = [peer for peer in (User.Alice, User.Bob, User.Chuck) if peer != side]
                    run_action(session, side, 'check_group_membership', name='Friends', members=unchanged)
                self.check_side_room(phase)

    def test_read_membership_changes_in_work_when_the_same_group_is_open_in_main(self) -> None:
        """Use Work's nickname and the short address of someone known only in Main."""
        session = self.session
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_id   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
        run_action(session, User.Alice, 'change_nick_gui', nick='Bobby')
        run_action(session, User.Alice, 'join_expanded_group', name='Friends', members=[User.Bob])

        chuck = read_record(session.shared / 'chuck.address.json')
        david = read_record(session.shared / 'david.address.json')
        assert chuck is not None and david is not None
        chuck_short = chuck['address'][:FieldLength.ONION_ADDRESS_TRUNC]
        david_short = david['address'][:FieldLength.ONION_ADDRESS_TRUNC]

        run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob)
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Bob, 'select_group')
        run_action(session, User.Bob, 'edit_group', name='Friends', members=[User.Alice, User.Chuck],
                   member_profiles={User.Alice: 'work'})
        run_action(session, User.Bob, 'edit_group', name='Friends', members=[User.Alice, User.Chuck, User.David],
                   member_profiles={User.Alice: 'work'})
        run_action(session, User.Bob, 'edit_group', name='Friends', members=[User.Alice, User.David],
                   member_profiles={User.Alice: 'work'})

        run_action(session, User.Alice, 'select_navigation_contact', profile='work', which=User.Bob)
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Alice, 'check_receiver_group_notice', text=f'Bobby added {david_short} to the group.')
        run_action(session, User.Alice, 'check_receiver_group_notice',
                   text=f'Bobby removed {chuck_short} from their group.')
        run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob)
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Alice, 'check_receiver_group_notice',
                   text='Bob added David to the group.', method='absent')
        run_action(session, User.Alice, 'check_receiver_group_notice',
                   text='Bob removed Chuck from their group.', method='absent')

    def add_david(self) -> None:
        """Add David on the three existing installations and join his local group."""
        session = self.session
        for side in (User.Alice, User.Bob, User.Chuck):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'edit_group', name='Friends', members=members)
        run_action(session, User.Bob, 'check_relay_group_activity', text='added contacts to group',
                   value=User.Alice, members=[User.David])
        run_action(session, User.David, 'join_expanded_group', name='Friends', members=[User.Alice, User.Bob, User.Chuck])

    def check_side_room(self, phase: str) -> None:
        """Keep Side Room names, members, flags, and two-way delivery unchanged."""
        session = self.session
        for side, peer in ((User.Bob, User.David), (User.David, User.Bob)):
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=[peer])
            run_action(session, side, 'check_control_group_option')
            run_action(session, side, 'select_control_group')
        for sender, viewer in ((User.Bob, User.David), (User.David, User.Bob)):
            text = f'{sender} unchanged Side Room {phase}'
            run_action(session, sender, 'send_control_group_message', text=text)
            run_action(session, viewer, 'check_control_group_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
