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


class TestGroupLeaving(unittest.TestCase):
    """Remove only the local group while preserving independent friendships and groups."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, their common group, and Bob/David Side Room."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.David)
        run_action(session, User.David, 'join_expanded_group', which='control', name='Side Room', members=[User.Bob])
        for side in (User.Bob, User.David):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'save_group_option', which='control', setting='unread', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_group')

    def test_cancel_leaving_group_and_continue_group_messaging(self) -> None:
        """Cancel leaving and retain incoming and outgoing messages on every installation."""
        session = self.session
        run_action(session, User.Bob, 'cancel_group_removal')
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
        for sender in session.sides:
            with self.subTest(sender=sender):
                text = f'{sender} group message after Bob canceled leaving'
                run_action(session, sender, 'send_group_message', text=text)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)

    def test_leave_group_without_removing_contacts_or_other_groups(self) -> None:
        """Leave Friends and retain all three direct chats and both Side Room members."""
        session = self.session
        run_action(session, User.Bob, 'confirm_group_removal')
        run_action(session, User.Bob, 'check_removed_group')
        run_action(session, User.Alice, 'check_relay_group_activity', value=User.Bob,
                   text='has left the group. Warning! Unless you remove them from your side of the group '
                        'they can still see the messages you send the group.')
        run_action(session, User.Alice, 'check_receiver_group_notice',
                   text='Bob has left the group. Warning: Until you remove Bob from the group '
                        'your messages to this group will still be sent to them.')
        for side in (User.Alice, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
            run_action(session, side, 'select_group_contact', which=User.Bob)
            run_action(session, User.Bob, 'select_group_contact', which=side)
            with self.subTest(contact=side):
                incoming = f'{side} direct after Bob left Friends'
                outgoing = f'bob direct to {side} after leaving Friends'
                run_action(session, side, 'send_message', text=incoming)
                run_action(session, User.Bob, 'check_message', text=incoming, direction=MsgDir.Incoming)
                run_action(session, User.Bob, 'send_message', text=outgoing)
                run_action(session, side, 'check_message', text=outgoing, direction=MsgDir.Incoming)
        self.check_side_room('after leaving Friends')
        run_action(session, User.Bob, 'check_removed_group')

    def test_stop_receiving_messages_after_leaving_group(self) -> None:
        """Drop new group copies after leaving, including after an application restart."""
        before = 'alice group message before Bob left'

        session = self.session
        run_action(session, User.Alice, 'send_group_message', text=before)
        for side in (User.Bob, User.Chuck, User.David):
            run_action(session, side, 'check_group_message', text=before, direction=MsgDir.Incoming)
        run_action(session, User.Bob, 'confirm_group_removal')
        for phase in ('after leaving', 'after restart'):
            if phase == 'after restart':
                session.restart()
            run_action(session, User.Bob, 'check_removed_group')
            for sender in (User.Alice, User.Chuck, User.David):
                members = [peer for peer in session.sides if peer != sender]
                run_action(session, sender, 'check_group_membership', name='Friends', members=members)
                run_action(session, sender, 'select_group')
                text = f'{sender} group message {phase} without Bob'
                run_action(session, sender, 'send_group_message', text=text)
                for viewer in (User.Alice, User.Chuck, User.David):
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                run_action(session, User.Bob, 'check_group_message_absent', text=text)
            self.check_side_room(phase)

    def test_delete_group_from_its_menu_and_keep_other_chats_after_reopening(self) -> None:
        """Confirm Delete Group with the password rule off and retain direct and group delivery."""
        session = self.session
        run_action(session, User.Bob, 'create_navigation_profile', text='Work')
        for method in ('wrong_password', 'switch_profiles'):
            run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
            run_action(session, User.Bob, 'delete_from_conversation_menu', which='friends', method=method)
        run_action(session, User.Bob, 'check_conversation_presence', profile='work', which='friends', enabled=False)

        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
        run_action(session, User.Bob, 'set_traffic_masking', enabled=True)
        run_action(session, User.Bob, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Bob, 'delete_from_conversation_menu', which='friends', method='masked')
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
        run_action(session, User.Bob, 'set_traffic_masking', enabled=False)
        run_action(session, User.Bob, 'check_settings_masking_state', enabled=False)

        run_action(session, User.Bob, 'open_settings_dialog')
        run_action(session, User.Bob, 'edit_bool_setting', setting='auth_remove_group', enabled=False)
        run_action(session, User.Bob, 'save_settings_changes')
        run_action(session, User.Bob, 'delete_from_conversation_menu', which='friends', method='cancel_confirmation')
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
        run_action(session, User.Bob, 'delete_from_conversation_menu', which='friends', method='confirm')
        run_action(session, User.Alice, 'check_relay_group_activity', value=User.Bob,
                   text='has left the group. Warning! Unless you remove them from your side of the group '
                        'they can still see the messages you send the group.')

        for phase in ('after deletion', 'after reopening TFC'):
            if phase == 'after reopening TFC':
                session.restart()
            run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
            run_action(session, User.David, 'select_group_contact', which=User.Bob)
            text = f'Bob to David in their direct chat {phase}'
            run_action(session, User.Bob, 'send_message', text=text)
            run_action(session, User.David, 'check_message', text=text, direction=MsgDir.Incoming)
            self.check_side_room(phase)

            run_action(session, User.Alice, 'select_group')
            text = f'Alice to Friends {phase}'
            run_action(session, User.Alice, 'send_group_message', text=text)
            run_action(session, User.Chuck, 'check_group_message', text=text, direction=MsgDir.Incoming)
            run_action(session, User.Bob, 'check_group_message_absent', text=text)
            run_action(session, User.Bob, 'check_conversation_presence', which='friends', enabled=False)

    def test_enter_master_password_to_delete_group_from_its_menu(self) -> None:
        """Approve Delete Group from another chat and keep sending there."""
        session = self.session
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
        run_action(session, User.Bob, 'delete_from_conversation_menu', which='friends', method='authenticate')

        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.David)
        run_action(session, User.David, 'select_group_contact', which=User.Bob)
        text = 'Bob to David after entering the password to delete Friends'
        run_action(session, User.Bob, 'send_message', text=text)
        run_action(session, User.David, 'check_message', text=text, direction=MsgDir.Incoming)

    def check_side_room(self, phase: str) -> None:
        """Keep the other group available with exact members, flags, and delivery."""
        session = self.session
        for side, peer in ((User.Bob, User.David), (User.David, User.Bob)):
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=[peer])
            run_action(session, side, 'check_control_group_option')
            run_action(session, side, 'select_control_group')
        for sender, viewer in ((User.Bob, User.David), (User.David, User.Bob)):
            text = f'{sender} Side Room {phase}'
            run_action(session, sender, 'send_control_group_message', text=text)
            run_action(session, viewer, 'check_control_group_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
