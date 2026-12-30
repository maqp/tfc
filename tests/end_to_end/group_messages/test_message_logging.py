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


class TestGroupMessageLogging(unittest.TestCase):
    """Change one group's local logging without changing members, contacts, or another group."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, their logged group, and independent Bob/Chuck group and direct controls."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Chuck, 'join_control_group')
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'save_group_option', which='control', setting='unread', enabled=True)
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
            run_action(session, side, 'save_contact_option', setting='unread', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
            run_action(session, side, 'save_group_option', setting='unread', enabled=True)

    def test_enable_and_disable_logging_for_one_group_only(self) -> None:
        """Exclude local unlogged sends and receives through restart while retaining other histories."""
        saved   = 'bob group log saved before disabling'
        control = ['bob Side Room logging control', 'chuck Side Room logging reply']
        direct  = ['bob direct logging control', 'chuck direct logging reply']
        on      = ['alice group log after enabling', 'bob group log after enabling']

        session = self.session
        off     = [f'{side} group log while Bob logging is off' for side in session.sides]
        run_action(session, User.Bob, 'send_group_message', text=saved)
        for side in session.sides:
            run_action(session, side, 'check_group_saved', text=saved)
        run_action(session, User.Bob, 'save_group_option', setting='logging', enabled=False)
        run_action(session, User.Bob, 'check_group_option', enabled=True)
        run_action(session, User.Bob, 'check_control_group_option')
        for sender, text in zip(session.sides, off, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                run_action(session, viewer, 'check_group_unsaved' if viewer == User.Bob else 'check_group_saved', text=text)

        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'select_control_group')
        for sender, text in zip((User.Bob, User.Chuck), control, strict=True):
            run_action(session, sender, 'send_control_group_message', text=text)
            for viewer in (User.Bob, User.Chuck):
                run_action(session, viewer, 'check_control_group_saved', text=text)
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'check_contact_option', enabled=True)
        for sender, text in zip((User.Bob, User.Chuck), direct, strict=True):
            run_action(session, sender, 'send_message', text=text)
            for viewer in (User.Bob, User.Chuck):
                run_action(session, viewer, 'check_saved_message', text=text)

        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'select_group')
        run_action(session, User.Bob, 'save_group_option', setting='logging', enabled=True)
        for sender, text in zip((User.Alice, User.Bob), on, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)
        for text in off:
            run_action(session, User.Bob, 'check_group_unsaved', text=text)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'select_group')
            order = [saved, *on] if side == User.Bob else [saved, *off, *on]
            keep  = saved if side == User.Bob else off[session.sides.index(side)]
            run_action(session, side, 'load_group_history', method='button', keep=keep, order=order,
                       missing=[*direct, *control, *(off if side == User.Bob else [])])
        # This action checks positive markers in both exports; Transmitter contains only Bob's own messages.
        run_action(session, User.Bob, 'export_group_history', keep=saved, order=[saved, on[1]], missing=[*off, *direct, *control])
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'check_control_group_option')
            for text in control:
                run_action(session, side, 'check_control_group_saved', text=text)
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'check_group_option', enabled=True)
            for text in direct:
                run_action(session, side, 'check_saved_message', text=text)


if __name__ == '__main__':
    unittest.main()
