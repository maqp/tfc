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


class TestGroupContactMessageTimers(unittest.TestCase):
    """Keep four-member group histories untimed while direct messages expire."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own logged group and timed direct pairs."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'save_self_destruct_timer', value=60)
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_keep_group_messages_unchanged_by_contact_message_timers(self) -> None:
        """Expire inactive direct caches and packets while group rows survive reload and restart."""
        session = self.session
        groups  = [f'{side} untimed Friends message: café e\u0301 東京 🙂 <b>literal</b>' for side in session.sides]
        direct  = [f'{side} expiring direct timer isolation message' for side in session.sides]
        for side, text in zip(session.sides, groups, strict=True):
            run_action(session, side, 'send_group_message', text=text, method='paste', count=1)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == side else MsgDir.Incoming)
                run_action(session, viewer, 'check_group_saved', text=text)
        for side, own in zip(session.sides, groups, strict=True):
            run_action(session, side, 'load_group_history', method='command', keep=own, order=groups)
            run_action(session, side, 'check_group_timer_isolation', keep=own, order=groups, value=0)

        deadlines: list[int] = []
        for side, text in zip(session.sides, direct, strict=True):
            peer = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}[side]
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'send_message', text=text)
            run_action(session, side, 'check_message_deadline', text=text, direction=MsgDir.Outgoing, count=60)
            record   = json.loads((session.shared / f'{side}.message_deadline.json').read_text(encoding='utf-8'))
            deadline = int(record['delete_at'])
            deadlines.append(deadline)
            run_action(session, peer, 'select_group_contact', which=side)
            run_action(session, peer, 'check_message_deadline', text=text, direction=MsgDir.Incoming, value=deadline)
        for side, text in zip(session.sides, direct, strict=True):
            run_action(session, side, 'load_history', method='command', keep=text)
            run_action(session, side, 'select_group')

        # Keep every group active before the direct timers expire on inactive chats.
        waits: dict[User, str] = {}
        for side, own in zip(session.sides, groups, strict=True):
            waits[side] = session.send(side, 'check_group_timer_isolation', keep=own, order=groups,
                                       value=max(deadlines), missing=direct)
        for side, command in waits.items():
            session.wait_result(side, command)
        for side, own in zip(session.sides, groups, strict=True):
            with self.subTest(viewer=side):
                run_action(session, side, 'load_group_history', method='command', keep=own,
                           order=groups, missing=direct)
                run_action(session, side, 'export_group_history', method='ordered', keep=own,
                           order=groups, missing=direct)

        session.restart()
        for side, own in zip(session.sides, groups, strict=True):
            peer = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}[side]
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'check_self_destruct_timer', value=60)
            run_action(session, side, 'select_group')
            run_action(session, side, 'load_group_history', method='command', keep=own, order=groups, missing=direct)
            run_action(session, side, 'export_group_history', method='ordered', keep=own,
                       order=groups, missing=direct)


if __name__ == '__main__':
    unittest.main()
