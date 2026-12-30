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

import json
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice : User.Bob,
         User.Bob   : User.Alice,
         User.Chuck : User.David,
         User.David : User.Chuck}


class TestGroupMessageClearing(unittest.TestCase):
    """Reset only the group's live rows and retain all direct chats and saved logs."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated friends and enable logging on two independent direct chats."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_clear_group_messages_from_screen_without_clearing_direct_chats(self) -> None:
        """Retain exact direct live histories while clearing and restoring logged group rows."""
        session = self.session
        direct  = [f'{side} retained direct clear control' for side in session.sides]
        groups  = [f'{side} saved group clear control' for side in session.sides]
        for sender, text in zip(session.sides, direct, strict=True):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)

        # Pin the direct caches before any group row can enter the snapshot.
        direct_views: dict[str, dict[str, str]] = {}
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', count=0, text='direct cache clear snapshot')
            direct_views[side] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                           .read_text(encoding='utf-8'))
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for sender, text in zip(session.sides, groups, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                run_action(session, viewer, 'check_group_saved', text=text)

        for side, own_group, own_direct in zip(session.sides, groups, direct, strict=True):
            with self.subTest(viewer=side):
                run_action(session, side, 'load_group_history', method='command', keep=own_group,
                           order=groups, missing=direct)
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='group clearing log snapshot')
                before: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                   .read_text(encoding='utf-8'))
                run_action(session, side, 'reset_group_view')
                run_action(session, side, 'check_group_view', keep='', missing=[*groups, *direct])
                run_action(session, side, 'clear_group_selection')
                run_action(session, side, 'check_group_view', keep='', missing=[*groups, *direct])
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='group clearing log snapshot')
                after: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                  .read_text(encoding='utf-8'))
                self.assertEqual(after['tx_log'], before['tx_log'])
                self.assertEqual(after['rx_log'], before['rx_log'])
                self.assertEqual(after['tx_messages'], direct_views[side]['tx_messages'])
                self.assertEqual(after['rx_messages'], direct_views[side]['rx_messages'])
                run_action(session, side, 'select_group')
                method = 'button' if side in (User.Alice, User.Chuck) else 'command'
                run_action(session, side, 'load_group_history', method=method,
                           keep=own_group, order=groups, missing=direct)
                run_action(session, side, 'export_group_history', method='ordered', keep=own_group,
                           order=groups, missing=direct)
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, side, 'check_conversation_view', keep=own_direct, missing=groups)
                order = [text for author, text in zip(session.sides, direct, strict=True)
                         if author in (side, PEERS[side])]
                run_action(session, side, 'export_history', keep=own_direct, order=order, missing=groups)

        session.restart()
        for side, own_group, own_direct in zip(session.sides, groups, direct, strict=True):
            run_action(session, side, 'select_group')
            run_action(session, side, 'load_group_history', method='command', keep=own_group, order=groups, missing=direct)
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            order = [text for author, text in zip(session.sides, direct, strict=True)
                     if author in (side, PEERS[side])]
            run_action(session, side, 'load_history', method='command', keep=own_direct, order=order, missing=groups)


if __name__ == '__main__':
    unittest.main()
