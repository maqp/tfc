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


class TestGroupMessagePreviewPrivacy(unittest.TestCase):
    """Keep existing and newly delivered group preview text private while Receiver is locked."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own logged group with previews enabled."""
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
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_hide_group_preview_text_while_receiver_is_locked(self) -> None:
        """Dismiss previews on lock, reject a wrong password, and reveal queued text only after authentication."""
        session = self.session
        for viewer, sender in ((User.Alice, User.Bob), (User.Bob, User.Chuck), (User.Chuck, User.David), (User.David, User.Alice)):
            visible = f'group visible preview from {sender} for {viewer}'
            for stage in ('lock_overlay', 'locked_delivery', 'after_unlock'):
                with self.subTest(viewer=viewer, stage=stage):
                    text = visible if stage == 'lock_overlay' else f'group {stage} from {sender} for {viewer}'

                    observers: dict[User, str] = {}
                    for recipient in session.sides:
                        if recipient == sender:
                            continue
                        locked = recipient == viewer and stage == 'locked_delivery'
                        action = 'receive_locked_preview' if locked else 'observe_message_preview'

                        command_id = session.send(recipient, action, setting='group', which=sender, text=text,
                                                  keep=visible if locked else '', direction=MsgDir.Incoming, value='inactive',
                                                  enabled=True, count=1,
                                                  method='lock' if recipient == viewer and stage == 'lock_overlay' else '')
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
        """Wait until Receiver watches the intended group and confirms any required lock."""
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
