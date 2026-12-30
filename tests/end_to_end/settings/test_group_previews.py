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

import time
import unittest

from tests.end_to_end.common.e2e_settings import ACTION_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestGroupPreviews(unittest.TestCase):
    """Keep direct previews off while each member receives background group previews."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, turn off direct previews, and create their shared group."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            for peer in session.sides:
                if peer != side:
                    run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                               value='prepare', enabled=False)

        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    def wait_preview_observer(self,
                              viewer     : User,
                              command_id : str,
                              ) -> None:
        """Wait for the exact incoming-message observer before its sender queues the probe."""
        session  = self.session
        deadline = time.monotonic() + ACTION_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            session.check_workers()
            record = read_record(session.shared / f'{viewer}.preview_armed.json')
            if record is not None and record['id'] == command_id:
                return
            time.sleep(0.1)
        self.fail(f'{viewer} did not arm its message-preview observer')

    def check_direct_preferences(self) -> None:
        """Require every direct conversation's saved and reopened preview toggle to remain off."""
        session = self.session
        for side in session.sides:
            for peer in session.sides:
                if peer != side:
                    run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                               value='check', enabled=False)

    def test_turn_on_group_previews_without_turning_on_direct_chat_previews(self) -> None:
        """Observe group popups and suppressed direct popups without changing any direct policy."""
        session = self.session
        self.check_direct_preferences()
        for side in session.sides:
            run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                       value='check', enabled=False)
            run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                       value='save', enabled=True)
        self.check_direct_preferences()

        for sender in session.sides:
            with self.subTest(sender=sender, conversation='group'):
                text = f'{sender} group preview with all direct previews off'

                observers: dict[User, str] = {}
                for viewer in session.sides:
                    if viewer == sender:
                        continue
                    command_id = session.send(viewer, 'observe_message_preview', setting='group', which=sender,
                                              text=text, direction=MsgDir.Incoming, value='inactive', enabled=True, count=1)
                    self.wait_preview_observer(viewer, command_id)
                    observers[viewer] = command_id
                run_action(session, sender, 'observe_message_preview', setting='group', which=PEERS[sender],
                           text=text, direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                for viewer, command_id in observers.items():
                    session.wait_result(viewer, command_id)

        for viewer, sender in PEERS.items():
            with self.subTest(viewer=viewer, conversation='direct'):
                text       = f'{sender} direct preview stays off for {viewer}'
                command_id = session.send(viewer, 'observe_message_preview', setting='contact', which=sender,
                                          text=text, direction=MsgDir.Incoming, value='inactive', enabled=False, count=0)
                self.wait_preview_observer(viewer, command_id)
                run_action(session, sender, 'select_group_contact', which=viewer)
                run_action(session, sender, 'send_message', text=text)
                session.wait_result(viewer, command_id)

        for side in session.sides:
            run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                       value='save', enabled=False)
        self.check_direct_preferences()


if __name__ == '__main__':
    unittest.main()
