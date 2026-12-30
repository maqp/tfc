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


class TestMessagePreviews(unittest.TestCase):
    """Show direct-message previews only when the saved policy and lock state permit."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore both users, create an alternate chat, and verify enabled previews."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, viewer, 'message_preview_settings', setting='contact',
                       which=peer, value='check', enabled=True)

    def wait_preview_observer(self,
                              viewer     : User,
                              command_id : str,
                              ) -> None:
        """Wait for Receiver to observe the intended chat before allowing a peer to send."""
        session  = self.session
        deadline = time.monotonic() + ACTION_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            session.check_workers()
            record = read_record(session.shared / f'{viewer}.preview_armed.json')
            if record is not None and record['id'] == command_id:
                return
            time.sleep(0.1)
        self.fail('Receiver did not arm its message-preview observer')

    def test_hide_message_previews_for_open_chat_and_own_messages(self) -> None:
        """Show enabled incoming previews in another chat and suppress open/own/disabled ones."""
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            previous = True
            for index, (enabled, active) in enumerate(((True, 'inactive'), (False, 'inactive'),
                                                      (True, 'active'), (True, 'inactive'))):
                with self.subTest(viewer=viewer, enabled=enabled, active=active, probe=index):
                    run_action(session, viewer, 'message_preview_settings', setting='contact', which=peer,
                               value='check' if previous == enabled else 'save', enabled=enabled)
                    previous = enabled
                    text = f'contact preview probe {index} from {peer} to {viewer}'
                    receiver_id = session.send(viewer, 'observe_message_preview', setting='contact', which=peer,
                                               text=text, direction=MsgDir.Incoming, value=active, enabled=enabled,
                                               count=int(enabled and active == 'inactive'))
                    self.wait_preview_observer(viewer, receiver_id)
                    run_action(session, peer, 'observe_message_preview', setting='contact', which=viewer,
                               text=text, direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                    session.wait_result(viewer, receiver_id)

    def test_show_long_previews_with_emoji_and_angle_brackets_as_short_plain_text(self) -> None:
        """Flatten and truncate literal previews while retaining the full Unicode messages."""
        samples = (('こんにちは 🦊 café <b>literal &amp;</b>\nnext line',
                    'こんにちは 🦊 café <b>literal &amp;</b> next line'),
                   ('🦊' * 79 + '\n' + '<i>hidden suffix</i>', '🦊' * 79 + ' …'))
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for index, (text, preview) in enumerate(samples):
                with self.subTest(viewer=viewer, text_case=index):
                    # Keep directions distinct without moving the preview truncation boundary.
                    message = text + f' [{peer} to {viewer}]'
                    shown   = preview + f' [{peer} to {viewer}]' if index == 0 else preview

                    receiver_id = session.send(viewer, 'observe_message_preview', setting='contact', which=peer,
                                               text=message, keep=shown, direction=MsgDir.Incoming, value='inactive',
                                               enabled=True, count=1)
                    self.wait_preview_observer(viewer, receiver_id)
                    run_action(session, peer, 'observe_message_preview', setting='contact', which=viewer,
                               text=message, direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                    session.wait_result(viewer, receiver_id)

    def test_close_message_preview_and_replace_it_with_new_preview(self) -> None:
        """Replace direct/group/WHOIS overlays and verify resize, click, close, and expiry."""
        session = self.session
        for viewer in (User.Alice, User.Bob):
            run_action(session, viewer, 'message_preview_settings', setting='group', which='Friends',
                       value='save', enabled=True)
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            prefix      = f'Overlay dismissal for {viewer}'
            receiver_id = session.send(viewer, 'observe_preview_overlays', which=peer, text=prefix)
            for stage, kind in (('first', 'contact'), ('replacement', 'group'),
                                ('after_whois', 'contact'), ('expiry', 'group')):
                with self.subTest(viewer=viewer, stage=stage):
                    self.wait_preview_observer(viewer, receiver_id + ':' + stage)
                    run_action(session, peer, 'observe_message_preview', setting=kind, which=viewer,
                               text=f'{prefix} {stage}', direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
            session.wait_result(viewer, receiver_id)

    def test_hide_message_preview_text_while_receiver_is_locked(self) -> None:
        """Dismiss the live preview on lock and reveal queued text only after authentication."""
        session = self.session
        for viewer in (User.Alice, User.Bob):
            run_action(session, viewer, 'save_contact_option', setting='logging', enabled=True)
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            visible = f'contact visible preview from {peer} to {viewer}'
            for stage in ('lock_overlay', 'locked_delivery', 'after_unlock'):
                with self.subTest(viewer=viewer, stage=stage):
                    text = visible if stage == 'lock_overlay' else f'contact {stage} from {peer} to {viewer}'
                    action = 'receive_locked_preview' if stage == 'locked_delivery' else 'observe_message_preview'
                    receiver_id = session.send(viewer, action, setting='contact', which=peer, text=text,
                                               keep=visible if stage == 'locked_delivery' else '',
                                               direction=MsgDir.Incoming, value='inactive', enabled=True, count=1,
                                               method='lock' if stage == 'lock_overlay' else '')
                    self.wait_preview_observer(viewer, receiver_id)
                    run_action(session, peer, 'observe_message_preview', setting='contact', which=viewer,
                               text=text, direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                    session.wait_result(viewer, receiver_id)


if __name__ == '__main__':
    unittest.main()
