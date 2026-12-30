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


class TestSerialErrorCorrection(unittest.TestCase):
    """Apply saved serial choices on restart and reject incomplete or non-integer drafts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends with real socket-backed diode lanes and enable incoming attachments."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def check_connection(self,
                         configured : int,
                         active     : int,
                         ) -> None:
        """Require persisted Gateway choices and current codecs on every program in each installation."""
        for side in self.session.sides:
            run_action(self.session, side, 'exercise_serial_correction', method='state',
                       value=configured, keep=str(active))

    def save_correction(self, value: int) -> None:
        """Save the user's new parity count through each Transmitter's actual Settings dialog."""
        for side in self.session.sides:
            run_action(self.session, side, 'open_settings_dialog')
            run_action(self.session, side, 'edit_numeric_setting', setting='serial_error_correction', value=value)
            run_action(self.session, side, 'save_settings_changes')
            run_action(self.session, side, 'check_setting_owner', which='gateway',
                       setting='serial_error_correction', value=value)
            run_action(self.session, side, 'open_settings_dialog')
            run_action(self.session, side, 'check_numeric_setting', setting='serial_error_correction', value=value)
            run_action(self.session, side, 'close_settings_dialog')

    def send_messages_and_files(self,
                                phase  : str,
                                active : int,
                                ) -> None:
        """Inspect real wire encoding and deliver exact messages and attachments in both directions."""
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can chat {phase} with serial correction {active}'
            run_action(self.session, sender, 'exercise_serial_correction', method='send', value=active, text=text)
            run_action(self.session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
            name = f'{sender} attachment {phase} correction {active}.bin'
            run_action(self.session, recipient, 'watch_incoming_file')
            run_action(self.session, sender, 'send_file', file_name=name)
            run_action(self.session, recipient, 'check_file', file_name=name)

    def test_saving_more_or_less_error_correction_keeps_chat_working_and_changes_the_connection_after_restart(self) -> None:
        """Keep the old wire codec until restart, then use each newly saved positive parity count."""
        active = 5
        self.check_connection(active, active)
        for correction in (8, 3):
            with self.subTest(correction=correction):
                self.save_correction(correction)
                self.check_connection(correction, active)
                self.send_messages_and_files(f'before restarting for {correction}', active)
                self.session.restart()
                self.check_connection(correction, correction)
                self.send_messages_and_files(f'after restarting for {correction}', correction)
                active = correction

    def test_canceling_a_serial_correction_change_keeps_the_original_connection_after_restart(self) -> None:
        """Discard the new parity count from both Cancel and Escape without changing stored or live codecs."""
        for close in ('close_settings_dialog', 'escape_settings_dialog'):
            for side in self.session.sides:
                run_action(self.session, side, 'open_settings_dialog')
                run_action(self.session, side, 'edit_numeric_setting', setting='serial_error_correction', value=8)
                run_action(self.session, side, close)
            self.check_connection(5, 5)
        self.session.restart()
        self.check_connection(5, 5)
        self.send_messages_and_files('after canceling new serial settings', 5)

    def configure_each_program(self, scenario: str) -> None:
        """Open Configure Data Diode on all three programs in both installations."""
        for side in self.session.sides:
            for program in ('transmitter', 'relay', 'receiver'):
                with self.subTest(scenario=scenario, user=side, program=program):
                    run_action(self.session, side, 'configure_diodes', which=program, method=scenario)

    def test_canceling_then_saving_data_diode_settings_lets_me_chat_after_reopening(self) -> None:
        """Keep the old connection on Cancel and use the backup diode with the matching saved settings."""
        self.configure_each_program('cancel-recovery')
        self.session.restart()
        self.configure_each_program('check-canceled-recovery')
        self.check_connection(5, 5)
        self.send_messages_and_files('after canceling Data Diode Configuration', 5)

        self.configure_each_program('save-recovery')
        self.check_connection(8, 5)
        self.session.restart()
        self.configure_each_program('check-recovery')
        self.check_connection(8, 8)
        self.send_messages_and_files('using the backup diode after reopening', 8)

    def test_non_integer_error_correction_keeps_my_draft_and_does_not_save_other_settings(self) -> None:
        """Reject the entire edit, correct it, cancel the batch, and keep messaging after restart."""
        session = self.session
        for text in ('1.5', 'five', '-1', '1e2', '', '5 0'):
            with self.subTest(input=text):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_numeric_setting', setting='autoreplay_times', value=3)
                run_action(session, User.Alice, 'exercise_serial_correction', method='reject', text=text)
                run_action(session, User.Alice, 'edit_numeric_setting', setting='serial_error_correction', value=5)
                run_action(session, User.Alice, 'check_numeric_setting', setting='autoreplay_times', value=3)
                run_action(session, User.Alice, 'close_settings_dialog')
                self.check_connection(5, 5)
        session.restart()
        self.check_connection(5, 5)
        self.send_messages_and_files('after correcting invalid serial input', 5)

    def test_zero_error_correction_is_rejected_and_one_still_delivers_messages_and_files(self) -> None:
        """Keep Reed-Solomon mandatory and allow its minimum positive correction setting."""
        for side in self.session.sides:
            run_action(self.session, side, 'open_settings_dialog')
            run_action(self.session, side, 'edit_numeric_setting', setting='autoreplay_times', value=3)
            run_action(self.session, side, 'exercise_serial_correction', method='reject-zero', text='0')
            run_action(self.session, side, 'close_settings_dialog')
        self.check_connection(5, 5)
        self.save_correction(1)
        self.check_connection(1, 5)
        self.session.restart()
        self.check_connection(1, 1)
        self.send_messages_and_files('after restarting with minimum error correction', 1)


if __name__ == '__main__':
    unittest.main()
