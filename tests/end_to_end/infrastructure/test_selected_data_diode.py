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


class TestSelectedDataDiode(unittest.TestCase):
    """Apply the simulator's visible fault controls only to the diode the user selects."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore friends and add three named socket-backed diodes in both local transport directions."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        run_action(self.session, User.Alice, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'prepare_serial_lanes', correction=5, lanes=3)

    def check_faulted_messages(self, phase: str) -> None:
        """Require real messages through each faulted route to reach both users' Receivers."""
        for direction in ('source_to_relay', 'relay_to_destination'):
            for index in range(3):
                for fault in ('drop', 'malform'):
                    text = f'{direction} diode {index + 1} {fault} {phase}'
                    run_action(self.session, User.Alice, 'check_message', text=text, direction=MsgDir.Outgoing)
                    run_action(self.session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_drop_and_malform_next_follow_the_selected_diode_without_arming_its_neighbors(self) -> None:
        """Switch away from an armed lane, send a real message, and consume its fault exactly once."""
        run_action(self.session, User.Alice, 'exercise_simulator', method='manual')
        self.check_faulted_messages('once')

    def test_drop_and_error_rates_change_only_the_selected_diode_and_use_its_error_byte_range(self) -> None:
        """Apply certain drops and six-byte error chunks while healthy parallel lanes retain every message."""
        run_action(self.session, User.Alice, 'exercise_simulator', method='rates')
        self.check_faulted_messages('rate')

    def test_each_diode_keeps_its_settings_until_restart_without_changing_other_lanes(self) -> None:
        """Cancel edits, disable and re-enable, remove and re-add, then restart with clean local-test lanes."""
        run_action(self.session, User.Alice, 'exercise_simulator', method='settings_persistence')
        run_action(self.session, User.Alice, 'send_message', text='Chat works after editing individual diodes')
        run_action(self.session, User.Bob, 'check_message',
                   text='Chat works after editing individual diodes', direction=MsgDir.Incoming)
        self.session.restart()
        for program in ('transmitter', 'relay'):
            run_action(self.session, User.Alice, 'configure_diodes', which=program, method='local-restart')
        run_action(self.session, User.Alice, 'exercise_simulator', method='restart')
        run_action(self.session, User.Bob, 'prepare_settings_contact')
        run_action(self.session, User.Bob, 'send_message', text='Chat works both ways after the simulator restarts')
        run_action(self.session, User.Alice, 'check_message',
                   text='Chat works both ways after the simulator restarts', direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
