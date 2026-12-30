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


class TestGroupMessagePreviewText(unittest.TestCase):
    """Display bounded plain-text previews without changing the complete group message."""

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

    def test_show_long_group_previews_with_emoji_and_angle_brackets_as_short_plain_text(self) -> None:
        """Check every author's literal, flattened, truncated previews and exact live/saved text."""
        samples = (('こんにちは 🦊 café <b>literal &amp;</b>\nnext line',
                    'こんにちは 🦊 café <b>literal &amp;</b> next line'),
                   ('🦊' * 79 + '\n' + '<i>hidden suffix</i>', '🦊' * 79 + ' …'))

        session = self.session
        for sender in session.sides:
            for index, (text, preview) in enumerate(samples):
                with self.subTest(sender=sender, text_case=index):
                    # Keep authors distinct without moving the preview truncation boundary.
                    message = text + f' [{sender} to Friends]'
                    shown   = preview + f' [{sender} to Friends]' if index == 0 else preview

                    observers: dict[User, str] = {}
                    for recipient in session.sides:
                        if recipient == sender:
                            continue
                        command_id = session.send(recipient, 'observe_message_preview', setting='group', which=sender,
                                                  text=message, keep=shown, direction=MsgDir.Incoming, value='inactive',
                                                  enabled=True, count=1)
                        self.wait_preview_observer(recipient, command_id)
                        observers[recipient] = command_id
                    peer = next(side for side in session.sides if side != sender)
                    run_action(session, sender, 'observe_message_preview', setting='group', which=peer,
                               text=message, direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                    for recipient, command_id in observers.items():
                        session.wait_result(recipient, command_id)
                    for side in session.sides:
                        run_action(session, side, 'check_group_saved', text=message)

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
