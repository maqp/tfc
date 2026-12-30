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
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestDefaultInactivityLock(unittest.TestCase):
    """Exercise automatic locking in a newly registered installation."""

    def test_transmitter_and_receiver_lock_after_five_minutes_by_default(self) -> None:
        """Leave both programs idle and see each hide its conversation behind Unlock."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_INACTIVITY_CLOCK': '1'}))
        session = self.enterContext(FunctionalitySession((User.Alice,), initial_setup=True, settings=True))
        run_action(session, User.Alice, 'create_master_passwords')
        run_action(session, User.Alice, 'complete_initial_setup')
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'check_numeric_setting', setting='auto_lock_timeout', value=300)
        run_action(session, User.Alice, 'close_settings_dialog')
        run_action(session, User.Alice, 'check_default_inactivity_lock')


class TestInactivityLock(unittest.TestCase):
    """Lock inactive endpoints without letting peer activity override the user's timeout."""

    session: FunctionalitySession

    def prepare_session(self) -> None:
        """Restore two friends and save visible plaintext before enabling automatic locking."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        for sender in self.session.sides:
            text = f'{sender} plaintext before inactivity lock'
            run_action(self.session, sender, 'send_message', text=text)
            for side in self.session.sides:
                run_action(self.session, side, 'check_saved_message', text=text)

    def save_timeout(self, seconds: int) -> None:
        """Save Alice's timeout through Settings and wait for Receiver to use it."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_numeric_setting', setting='auto_lock_timeout', value=seconds)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'check_setting_owner', setting='auto_lock_timeout', which='receiver', value=seconds)

    def test_lock_both_computers_after_inactivity_and_require_passwords_to_unlock(self) -> None:
        """Hide both transcripts, reject wrong passwords, and start a fresh idle period after unlock."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_INACTIVITY_CLOCK': '1'}))
        self.prepare_session()
        self.save_timeout(8)

        session  = self.session
        tx_clock = session.shared / 'alice.transmitter_idle.json'
        rx_clock = session.shared / 'alice.receiver_idle.json'
        # Give Transmitter's health poll time to apply the new timeout at zero.
        run_action(session, User.Alice, 'observe_unlocked_period', value=1)

        # Keep Receiver below its fallback deadline so the first lock comes from Transmitter.
        publish(tx_clock, {'seconds': '8'})
        run_action(session, User.Alice, 'wait_for_inactivity_lock', method='unlock', value=4)
        run_action(session, User.Alice, 'observe_unlocked_period', value=1)

        # Transmitter authenticated at eight seconds and Receiver at four.
        publish(tx_clock, {'seconds': '15'})
        publish(rx_clock, {'seconds': '11'})
        run_action(session, User.Alice, 'observe_unlocked_period', value=3)

        publish(tx_clock, {'seconds': '16'})
        run_action(session, User.Alice, 'wait_for_inactivity_lock', method='unlock')
        run_action(session, User.Alice, 'send_message', text='alice fresh message after automatic unlock')
        run_action(session, User.Bob, 'check_message', text='alice fresh message after automatic unlock', direction=MsgDir.Incoming)

    def test_keyboard_and_pointer_activity_postpone_transmitter_locking(self) -> None:
        """Keep working beyond the timeout with either input method, then lock after activity stops."""
        self.prepare_session()
        self.save_timeout(8)
        for method in ('keyboard', 'pointer'):
            with self.subTest(activity=method):
                run_action(self.session, User.Alice, 'keep_transmitter_active', method=method, value=12)
                run_action(self.session, User.Alice, 'wait_for_inactivity_lock', method='unlock')

    def test_incoming_messages_and_relay_activity_cannot_keep_receiver_unlocked(self) -> None:
        """Lock Receiver while peer traffic continues and Transmitter stays active, then unlock locally."""
        self.prepare_session()
        session = self.session
        self.save_timeout(8)
        sender = session.send(User.Bob, 'send_activity_messages', text='bob remote traffic during inactivity', value=16)
        run_action(session, User.Alice, 'observe_receiver_fallback', method='remote',
                   text='bob remote traffic during inactivity', value=12)
        session.wait_result(User.Bob, sender)
        run_action(session, User.Alice, 'unlock_receiver_after_inactivity')
        run_action(session, User.Alice, 'observe_unlocked_period', value=6)
        run_action(session, User.Alice, 'observe_receiver_fallback', value=12)

    def test_source_messages_reset_receiver_timeout_and_silence_allows_independent_locking(self) -> None:
        """Keep Receiver open with authenticated Source messages, then let only Receiver time out."""
        self.prepare_session()
        self.save_timeout(8)
        run_action(self.session, User.Alice, 'send_activity_messages', text='alice authenticated Source activity', value=12)
        run_action(self.session, User.Alice, 'observe_receiver_fallback', value=12, count=5)

    def test_change_or_disable_the_timeout_and_keep_the_setting_after_restart(self) -> None:
        """Extend a running timeout, disable it, and restore a saved timeout without manual locking."""
        self.prepare_session()
        session = self.session
        self.save_timeout(8)
        self.save_timeout(15)
        run_action(session, User.Alice, 'observe_unlocked_period', value=10)
        self.save_timeout(0)
        run_action(session, User.Alice, 'observe_unlocked_period', value=17)
        session.restart()
        run_action(session, User.Alice, 'prepare_settings_contact')
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'check_numeric_setting', setting='auto_lock_timeout', value=0)
        run_action(session, User.Alice, 'close_settings_dialog')
        run_action(session, User.Alice, 'observe_unlocked_period', value=10)
        self.save_timeout(8)
        session.restart()
        run_action(session, User.Alice, 'prepare_settings_contact')
        run_action(session, User.Alice, 'wait_for_inactivity_lock', method='unlock')
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'check_numeric_setting', setting='auto_lock_timeout', value=8)
        run_action(session, User.Alice, 'close_settings_dialog')


if __name__ == '__main__':
    unittest.main()
