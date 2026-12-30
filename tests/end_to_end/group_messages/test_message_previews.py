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


class TestGroupMessagePreviews(unittest.TestCase):
    """Show incoming group previews only when the saved policy and selected chat permit."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own group with previews enabled for every member."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                       value='save', enabled=True)

    def test_hide_group_previews_while_reading_group_or_sending_own_message(self) -> None:
        """Suppress active, disabled, and outgoing previews while the other members still receive theirs."""
        session = self.session
        for viewer, sender in ((User.Alice, User.Bob), (User.Bob, User.Chuck), (User.Chuck, User.David), (User.David, User.Alice)):
            previous = True
            for index, (enabled, active) in enumerate(((True, 'inactive'), (False, 'inactive'),
                                                      (True, 'active'), (True, 'inactive'))):
                with self.subTest(viewer=viewer, enabled=enabled, active=active, probe=index):
                    run_action(session, viewer, 'message_preview_settings', setting='group', which='Friends',
                               value='check' if previous == enabled else 'save', enabled=enabled)
                    previous = enabled

                    text = f'group preview probe {index} from {sender} for {viewer}'

                    observers: dict[User, str] = {}
                    for recipient in session.sides:
                        if recipient == sender:
                            continue
                        policy = enabled if recipient == viewer else True
                        chat   = active if recipient == viewer else 'inactive'

                        command_id = session.send(recipient, 'observe_message_preview', setting='group', which=sender,
                                                  text=text, direction=MsgDir.Incoming, value=chat, enabled=policy,
                                                  count=int(policy and chat == 'inactive'))
                        self.wait_preview_observer(recipient, command_id)
                        observers[recipient] = command_id
                    run_action(session, sender, 'observe_message_preview', setting='group', which=viewer,
                               text=text, direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                    for recipient, command_id in observers.items():
                        session.wait_result(recipient, command_id)

    def wait_preview_observer(self,
                              viewer     : User,
                              command_id : str,
                              ) -> None:
        """Wait until Receiver watches the intended group before allowing a member to send."""
        session  = self.session
        deadline = time.monotonic() + ACTION_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            session.check_workers()
            record = read_record(session.shared / f'{viewer}.preview_armed.json')
            if record is not None and record['id'] == command_id:
                return
            time.sleep(0.1)
        self.fail('Receiver did not arm its group-preview observer')


if __name__ == '__main__':
    unittest.main()
