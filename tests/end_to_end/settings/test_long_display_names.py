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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


NAME_PREFIX = 'Our friends from the neighborhood and weekend walk'


class TestLongDisplayNames(unittest.TestCase):
    """Keep recipients distinct when full names share the same 50-character visible prefix."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore three friends and enable logging for forwarding source and destination checks."""
        self.assertEqual(len(NAME_PREFIX), 50)
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Alice, User.Chuck), (User.Chuck, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def forward_to_named_recipient(self,
                                   destination : str,
                                   names       : tuple[tuple[str, str], ...],
                                   recipients  : tuple[User, ...],
                                   phase       : str,
                                   ) -> None:
        """Review complete names and send one copy only to the explicitly chosen contact or group."""
        session = self.session
        text    = f'Message forwarded to {destination} {phase}'
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(session, User.Alice, 'send_message', text=text)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', profile='main', text=text,
                       which=User.Bob if side == User.Alice else User.Alice,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=0 if side == User.Chuck else 1)
        run_action(session, User.Alice, 'open_forwarding', text=text, keep='Draft before choosing a long name')
        for which, name in names:
            run_action(session, User.Alice, 'inspect_display_name', method='forwarding', profile='main',
                       which=which, value=name)
        run_action(session, User.Alice, 'choose_forwarding_destination', text=text, profile='main', which=destination)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'send_forwarded_draft', text=text, profile='main', which=destination)
        for side in recipients:
            which = User.Alice if destination == User.Chuck and side == User.Chuck else destination
            run_action(session, side, 'check_forwarded_delivery', profile='main', which=which, text=text,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
        for side in session.sides:
            if side not in recipients:
                run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'check_forward_source')

    def test_contacts_with_the_same_shortened_name_still_get_the_messages_i_send_and_forward_after_restart(self) -> None:
        """Rename two friends, reveal their full names, and retain separate accounts and chats through restart."""
        session = self.session
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        for name in (NAME_PREFIX, NAME_PREFIX + 's'):
            run_action(session, User.Alice, 'change_nick_gui', nick=name)
            run_action(session, User.Alice, 'inspect_display_name', profile='main', which=User.Bob, value=name)
        names = ((User.Bob, NAME_PREFIX + ' - Bob'), (User.Chuck, NAME_PREFIX + ' - Chuck'))
        for peer, name in names:
            run_action(session, User.Alice, 'select_group_contact', which=peer)
            run_action(session, User.Alice, 'change_nick_gui', nick=name)
        for phase in ('before restart', 'after restart'):
            if phase == 'after restart':
                session.restart()
            for peer, name in names:
                run_action(session, User.Alice, 'inspect_display_name', profile='main', which=peer, value=name)
                text = f'Message to {peer} behind a shortened name {phase}'
                run_action(session, User.Alice, 'send_message', text=text)
                run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            self.forward_to_named_recipient(User.Chuck, names, (User.Alice, User.Chuck), phase)

    def test_groups_with_the_same_shortened_name_keep_their_own_members_messages_and_forwarded_copies_after_restart(self) -> None:
        """Rename independent groups, select their full identities, and deliver only to each group's members."""
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        run_action(session, User.Bob, 'create_control_group', which=User.Alice)
        run_action(session, User.Bob, 'edit_group', which='control', members=[User.Alice, User.Chuck])
        for side, members in ((User.Alice, [User.Bob, User.Chuck]), (User.Chuck, [User.Alice, User.Bob])):
            run_action(session, side, 'join_expanded_group', which='control', name='Side Room', members=members)
        names = (('group', NAME_PREFIX + ' - Book club'), ('control', NAME_PREFIX + ' - Walking club'))
        for which, name in names:
            action  = 'select_group' if which == 'group' else 'select_control_group'
            members = [User.Bob] if which == 'group' else [User.Bob, User.Chuck]
            run_action(session, User.Alice, action)
            run_action(session, User.Alice, 'edit_group', which=which, name=name, members=members)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_control_group')
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
        for phase in ('before restart', 'after restart'):
            if phase == 'after restart':
                session.restart()
            for which, name in names:
                run_action(session, User.Alice, 'inspect_display_name', profile='main', which=which, value=name)
                text   = f'Message to {which} behind a shortened group name {phase}'
                action = 'send_group_message' if which == 'group' else 'send_control_group_message'
                run_action(session, User.Alice, action, text=text)
                action  = 'check_group_message' if which == 'group' else 'check_control_group_message'
                viewers = (User.Bob,) if which == 'group' else (User.Bob, User.Chuck)
                for side in viewers:
                    run_action(session, side, action, text=text, direction=MsgDir.Incoming)
                if which == 'group':
                    run_action(session, User.Chuck, 'check_group_absent', text=text)
                recipients = (User.Alice, User.Bob) if which == 'group' else session.sides
                self.forward_to_named_recipient(which, names, recipients, phase)


if __name__ == '__main__':
    unittest.main()
