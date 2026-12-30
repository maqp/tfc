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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestLocalKeyCandidates(unittest.TestCase):
    """Accept only the current key attempt while retaining saved friendships and usable messaging."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and expose candidate actions on their real local-key setup pages."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_LOCAL_KEY_CANDIDATES': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def complete_latest_candidate(self) -> None:
        """Reject old packets and codes, import the latest candidate, and confirm its actual Receiver code."""
        session = self.session
        run_action(session, User.Alice, 'reject_old_key_candidate')
        run_action(session, User.Alice, 'import_active_key_candidate')
        run_action(session, User.Alice, 'confirm_active_key_candidate')

    def check_messaging(self, phase: str) -> None:
        """Select the original friendship and deliver fresh messages in both directions."""
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still chat {phase}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_resend_a_key_and_finish_setup_only_with_its_new_confirmation(self) -> None:
        """Import the first attempt, resend it, and refuse its old ciphertext, code, and completion event."""
        session = self.session
        run_action(session, User.Alice, 'start_key_attempt')
        run_action(session, User.Alice, 'remember_key_candidate', method='import')
        run_action(session, User.Alice, 'resend_key_candidate')
        self.complete_latest_candidate()
        self.check_messaging('after resending a local-key attempt')

    def test_a_new_key_clears_partially_typed_digits_and_ignores_older_key_data(self) -> None:
        """Clear the old input when Resend delivers a new candidate, then reject replayed old data."""
        session = self.session
        run_action(session, User.Alice, 'start_key_attempt')
        run_action(session, User.Alice, 'remember_key_candidate', method='partial')
        run_action(session, User.Alice, 'resend_key_candidate')
        self.complete_latest_candidate()
        self.check_messaging('after replacing a partially entered local key')

    def test_send_local_key_recovers_a_missed_delivery_and_stops_retrying_after_setup(self) -> None:
        """Enter the original protection key after the retry and use the confirmed key after reopening."""
        session = self.session
        run_action(session, User.Alice, 'miss_first_confirmation_delivery', method='local-key')
        run_action(session, User.Alice, 'start_key_attempt')
        run_action(session, User.Alice, 'remember_key_candidate', method='import')
        run_action(session, User.Alice, 'confirm_active_key_candidate')
        run_action(session, User.Alice, 'check_confirmation_retries_stopped')
        session.restart()
        run_action(session, User.Alice, 'check_installed_key_candidate')
        self.check_messaging('after recovering a missed Local Key delivery')

    def test_cancel_a_key_attempt_then_start_again_and_keep_the_new_key_after_restart(self) -> None:
        """Revoke the old confirmation, authenticate a new attempt, and reopen exactly the confirmed key."""
        session = self.session
        run_action(session, User.Alice, 'miss_first_confirmation_delivery', method='local-key')
        run_action(session, User.Alice, 'start_key_attempt')
        run_action(session, User.Alice, 'remember_key_candidate', method='import')
        run_action(session, User.Alice, 'cancel_key_attempt')
        run_action(session, User.Alice, 'check_confirmation_retries_stopped')
        run_action(session, User.Alice, 'start_key_attempt')
        self.complete_latest_candidate()
        self.check_messaging('after canceling and restarting local-key setup')
        session.restart()
        run_action(session, User.Alice, 'check_installed_key_candidate')
        self.check_messaging('after restarting with the newly confirmed local key')


if __name__ == '__main__':
    unittest.main()
