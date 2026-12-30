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


class TestGroupFileDelivery(unittest.TestCase):
    """Multicast attachments to each saved member through the group's file button."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, enable incoming files, and create their own shared group."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            for peer in session.sides:
                if peer != side:
                    run_action(session, side, 'select_group_contact', which=peer)
                    run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    def test_send_file_to_all_group_members(self) -> None:
        """Deliver each author's exact file to all three peers without duplicating or moving it."""
        session = self.session
        for sender in session.sides:
            with self.subTest(sender=sender):
                name       = f'{sender} group attachment.bin'
                recipients = [side for side in session.sides if side != sender]
                # Normal multicast files belong to the sender's direct Receiver conversation.
                for receiver in recipients:
                    run_action(session, receiver, 'select_group_contact', which=sender)
                    run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'select_group')
                run_action(session, sender, 'send_file', which='group', file_name=name)
                for receiver in recipients:
                    run_action(session, receiver, 'check_file', file_name=name)
                run_action(session, sender, 'check_file_cancelled', file_name=name)

                text = f'{sender} group message after multicast file'
                run_action(session, sender, 'send_group_message', text=text)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)

    def test_removing_a_member_sends_my_group_attachment_only_to_remaining_members(self) -> None:
        """Deliver the attachment to Bob and Chuck after Alice removes David from Friends."""
        session = self.session
        name    = 'Friends attachment after removing David.bin'
        run_action(session, User.Alice, 'edit_group', name='Friends', members=[User.Bob, User.Chuck])
        run_action(session, User.Bob, 'check_relay_group_activity', text='removed contacts from group',
                   value=User.Alice, members=[User.David])
        for recipient in (User.Bob, User.Chuck):
            run_action(session, recipient, 'select_group_contact', which=User.Alice)
            run_action(session, recipient, 'watch_incoming_file')
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Alice, 'send_file', which='group', file_name=name)
        for recipient in (User.Bob, User.Chuck):
            run_action(session, recipient, 'check_file', file_name=name)

        run_action(session, User.Alice, 'send_group_message', text='Friends attachment sent to the remaining members')
        for recipient in (User.Bob, User.Chuck):
            run_action(session, recipient, 'check_group_message',
                       text='Friends attachment sent to the remaining members', direction=MsgDir.Incoming)
        run_action(session, User.David, 'check_group_message_absent', text='Friends attachment sent to the remaining members')
        run_action(session, User.David, 'check_file_cancelled', file_name=name)
        received = session.working_dirs[User.David] / 'external_files' / 'received_files'
        self.assertFalse(any(path.is_file() for path in received.rglob('*')))


if __name__ == '__main__':
    unittest.main()
