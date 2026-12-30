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

import os
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS  = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
ORDERS = {User.Alice: ['friends', 'peer', User.Chuck, User.David],
          User.Bob:   ['peer', 'friends', User.Chuck, User.David]}


class TestGroupSettingsPersistence(unittest.TestCase):
    """Retain local group names, message policies, navigation order, and scoped history."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends under native drag support and create a manually loaded logged group."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
            run_action(session, side, 'save_contact_option', setting='unread', enabled=True)
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_bool_setting', setting='ask_password_for_log_access', enabled=True)
            run_action(session, side, 'edit_bool_setting', setting='load_message_log_automatically', enabled=False)
            run_action(session, side, 'save_settings_changes')

    def send_logged_group_probe(self,
                                sender : User,
                                text   : str,
                                ) -> None:
        """Deliver one group marker and verify each member's independent logging policy."""
        session = self.session
        run_action(session, sender, 'send_group_message', text=text)
        for viewer in session.sides:
            run_action(session, viewer, 'check_group_message', text=text,
                       direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
            action = 'check_group_saved' if viewer in (User.Alice, User.Chuck) else 'check_group_unsaved'
            run_action(session, viewer, action, text=text)

    def test_keep_group_settings_order_and_history_after_restart(self) -> None:
        """Reload ordered transcripts and exercise saved local logging and unread policies after restart."""
        session = self.session
        saved   = [f'{side} group history before settings changes' for side in session.sides]
        before  = [f'{side} group history after local settings changes' for side in session.sides]
        direct  = [f'{side} direct history isolation control' for side in session.sides]

        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)
        for side, text in zip(session.sides, direct, strict=True):
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'send_message', text=text)
            run_action(session, side, 'check_saved_message', text=text)
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'select_group')
            run_action(session, side, 'edit_group', name=f'{side} saved group name', members=members)
            run_action(session, side, 'save_group_option', setting='logging', enabled=side in (User.Alice, User.Chuck))
            run_action(session, side, 'save_group_option', setting='unread', enabled=side in (User.Alice, User.Bob))
            run_action(session, side, 'check_group_option', enabled=True)

        for side, order in ORDERS.items():
            run_action(session, side, 'drag_navigation_row', setting='conversations', which='friends',
                       method='peer' if side == User.Alice else User.Chuck, count=0 if side == User.Alice else 1,
                       order=order, normal=order, pinned=[])
        for sender, text in zip(session.sides, before, strict=True):
            self.send_logged_group_probe(sender, text)

        session.restart()
        for side, own in zip(session.sides, saved, strict=True):
            with self.subTest(viewer=side, phase='restarted'):
                if side in ORDERS:
                    order = ORDERS[side]
                    run_action(session, side, 'check_navigation_order', setting='conversations',
                               order=order, normal=order, pinned=[])
                members = [peer for peer in session.sides if peer != side]
                run_action(session, side, 'check_group_membership', name=f'{side} saved group name', members=members)
                run_action(session, side, 'select_group')
                logged  = side in (User.Alice, User.Chuck)
                history = [*saved, *before] if logged else saved
                missing = [*direct, *(before if not logged else [])]
                run_action(session, side, 'load_group_history', method='button', keep=own, order=history, missing=missing)
                run_action(session, side, 'export_group_history', method='ordered',
                           keep=own, order=history, missing=missing)
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, side, 'check_group_option', enabled=True)
                run_action(session, side, 'check_saved_message', text=direct[session.sides.index(side)])
                run_action(session, side, 'select_group')

        # Exercise both positive and negative unread policies only after delivery is confirmed.
        for sender in (User.Alice, User.Bob):
            with self.subTest(sender=sender, phase='fresh delivery'):
                for side in session.sides:
                    run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, sender, 'select_group')
                self.send_logged_group_probe(sender, f'{sender} fresh group message after restart')
                for viewer in session.sides:
                    count = int(viewer != sender and viewer in (User.Alice, User.Bob))
                    run_action(session, viewer, 'check_group_unread', count=count)
                    run_action(session, viewer, 'select_group')
                    run_action(session, viewer, 'check_group_unread', count=0)


if __name__ == '__main__':
    unittest.main()
