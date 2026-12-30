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
import time
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestSelfDestructingMessageHistory(unittest.TestCase):
    """Discard late expired deliveries and keep saved history clean through restart."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_discard_expired_messages_when_offline_contact_returns(self) -> None:
        """Deliver an expired packet after recovery without showing or retaining it."""
        timed = 'Alice timed message queued while Bob was offline'
        probe = 'Alice fresh recovery probe after expired delivery'

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        # Restored users skip the greeting; deliver our own first baseline packet.
        run_action(session, User.Alice, 'send_message', text='alice offline expiry packet baseline')
        run_action(session, User.Bob, 'check_message', text='alice offline expiry packet baseline', direction=MsgDir.Incoming)
        # Both Receivers must log before either peer sends the persisted control.
        for side in session.sides:
            run_action(session, side, 'send_message', text=f'{side} offline expiry control')
        run_action(session, User.Bob, 'check_message_deadline', text='alice offline expiry control',
                   direction=MsgDir.Incoming, value=0)
        # Record both delivered baseline packets before counting the late deliveries.
        run_action(session, User.Bob, 'watch_late_expired_message', text=timed, count=2)
        # Keep the packet queued even if an existing download survives profile shutdown.
        session.router.set_outage(True)
        run_action(session, User.Bob, 'set_profile_online', profile='main', online=False)
        bob_address = json.loads((session.shared / 'bob.address.json').read_text(encoding='utf-8'))['address']
        self.assertFalse(session.router.has_route(bob_address), 'Bob remained published while offline')
        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        run_action(session, User.Alice, 'send_message', text=timed)
        run_action(session, User.Alice, 'check_message_deadline', text=timed, direction=MsgDir.Outgoing, count=60)
        record   = json.loads((session.shared / 'alice.message_deadline.json').read_text(encoding='utf-8'))
        deadline = int(record['delete_at'])
        run_action(session, User.Alice, 'load_history', method='command', keep='alice offline expiry control')
        run_action(session, User.Alice, 'check_restarted_expiry', text=timed, direction=MsgDir.Outgoing,
                   value=deadline, enabled=False, keep='alice offline expiry control')
        self.assertFalse(session.router.has_route(bob_address), 'Bob came online before the message expired')

        # A fresh queued message proves Receiver processed traffic following the expired packet.
        run_action(session, User.Alice, 'save_self_destruct_timer', value=0)
        run_action(session, User.Alice, 'send_message', text=probe)
        run_action(session, User.Bob, 'set_profile_online', profile='main', online=True)
        session.router.set_outage(False)
        run_action(session, User.Bob, 'check_late_expired_message', text=timed, keep=probe, value=deadline)
        for side in session.sides:
            run_action(session, side, 'load_history', method='command', missing=timed,
                       keep=f'{side} offline expiry control')
            run_action(session, side, 'export_history', missing=timed, keep=f'{side} offline expiry control')

    def test_keep_disappeared_messages_out_of_history_and_exports_after_restart(self) -> None:
        """Retain the original expiry through restart and keep later exports clean."""
        timed = 'Alice timed message across two restarts'

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'send_message', text=f'{side} restart expiry control')
            run_action(session, side, 'check_saved_message', text=f'{side} restart expiry control')
        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        run_action(session, User.Alice, 'send_message', text=timed)
        run_action(session, User.Alice, 'check_message_deadline', text=timed, direction=MsgDir.Outgoing, count=60)
        record   = json.loads((session.shared / 'alice.message_deadline.json').read_text(encoding='utf-8'))
        deadline = int(record['delete_at'])
        run_action(session, User.Bob, 'check_message_deadline', text=timed, direction=MsgDir.Incoming, value=deadline)
        self.assertLess(time.time(), deadline, 'The first restart must begin before expiry')

        session.restart()
        self.assertLess(time.time(), deadline, 'The first restart must finish before expiry')
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'load_history', method='command', keep=f'{side} restart expiry control')
            run_action(session, side, 'check_restarted_expiry', text=timed, direction=direction,
                       value=deadline, enabled=True, keep=f'{side} restart expiry control')
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_restarted_expiry', text=timed, direction=direction,
                       value=deadline, enabled=False, keep=f'{side} restart expiry control')

        session.restart()
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'load_history', method='command', missing=timed,
                       keep=f'{side} restart expiry control')
            run_action(session, side, 'check_restarted_expiry', text=timed, direction=direction,
                       value=deadline, enabled=False, keep=f'{side} restart expiry control')
            run_action(session, side, 'export_history', missing=timed, keep=f'{side} restart expiry control')


if __name__ == '__main__':
    unittest.main()
