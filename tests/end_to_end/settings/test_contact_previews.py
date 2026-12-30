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

from typing import Optional as O

from tests.end_to_end.common.e2e_settings import ACTION_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


def check_background_delivery(session  : FunctionalitySession,
                              viewer   : User,
                              *,
                              enabled  : bool,
                              marker   : str,
                              duration : O[float] = None,
                              ) -> None:
    """Arm Receiver before the peer sends and require the selected group chat to stay open."""
    peer       = PEERS[viewer]
    text       = f'{peer} background contact preview for {viewer}: {marker}'
    timing     = {'duration': duration} if duration is not None else {}
    command_id = session.send(viewer, 'observe_message_preview', setting='contact', which=peer, text=text,
                              direction=MsgDir.Incoming, value='inactive', enabled=enabled, count=int(enabled), **timing)
    deadline = time.monotonic() + ACTION_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        session.check_workers()
        record = read_record(session.shared / f'{viewer}.preview_armed.json')
        if record is not None and record['id'] == command_id:
            break
        time.sleep(0.1)
    else:
        raise AssertionError('Receiver did not arm its background contact-preview observer')

    run_action(session, peer, 'select_group_contact', which=viewer)
    run_action(session, peer, 'send_message', text=text)
    session.wait_result(viewer, command_id)


class TestNotificationDuration(unittest.TestCase):
    """Apply a saved notification duration to incoming contact messages."""

    def test_receiver_message_previews_use_my_saved_notification_duration_after_reopening_tfc(self) -> None:
        """Save a different duration and see the sender and message until the banner expires."""
        session = self.enterContext(FunctionalitySession(group=True, settings=True))
        seconds = 2.35
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'check_numeric_setting', setting='new_message_notify_duration', value=1.0)
        run_action(session, User.Alice, 'edit_numeric_setting', setting='new_message_notify_duration', value=seconds)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'check_setting_owner', setting='new_message_notify_duration',
                   which='receiver', value=seconds)

        session.restart()
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'check_numeric_setting', setting='new_message_notify_duration', value=seconds)
        run_action(session, User.Alice, 'close_settings_dialog')
        check_background_delivery(session, User.Alice, enabled=True, marker='after reopening TFC', duration=seconds)


class TestContactPreviews(unittest.TestCase):
    """Apply direct preview policies while real messages arrive behind the selected group chat."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, create the background chat, and start with previews turned off."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for viewer in session.sides:
            run_action(session, viewer, 'message_preview_settings', setting='contact', which=PEERS[viewer],
                       value='prepare', enabled=False)

    def test_turn_contact_previews_on_and_off_while_reading_another_chat(self) -> None:
        """Keep canceled drafts local, observe saved on/off policies, and retain independent flags after restart."""
        session = self.session
        for viewer in session.sides:
            run_action(session, viewer, 'message_preview_settings', setting='contact', which=PEERS[viewer],
                       value='check', enabled=False)
            for requested, decision, saved in ((True, 'cancel', False), (True, 'save', True),
                                                (False, 'cancel', True), (False, 'save', False)):
                with self.subTest(viewer=viewer, enabled=requested, decision=decision):
                    run_action(session, viewer, 'message_preview_settings', setting='contact', which=PEERS[viewer],
                               value=decision, enabled=requested)
                    check_background_delivery(session, viewer, enabled=saved, marker=f'{decision} {requested}')
            if viewer in (User.Alice, User.Chuck):
                run_action(session, viewer, 'message_preview_settings', setting='contact', which=PEERS[viewer],
                           value='save', enabled=True)

        session.restart()
        for viewer in session.sides:
            enabled = viewer in (User.Alice, User.Chuck)
            with self.subTest(viewer=viewer, phase='restarted', enabled=enabled):
                run_action(session, viewer, 'message_preview_settings', setting='contact', which=PEERS[viewer],
                           value='check', enabled=enabled)
                check_background_delivery(session, viewer, enabled=enabled, marker='restarted')


if __name__ == '__main__':
    unittest.main()
