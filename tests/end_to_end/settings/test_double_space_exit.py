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
import unittest

from tests.end_to_end.common.e2e_settings import EXTENDED_PROCESS_SHUTDOWN_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestDoubleSpaceExit(unittest.TestCase):
    """Close the application and its backend children through the composer."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice and Bob installations for actual application exit."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_exit_application_and_stop_child_processes_with_double_space(self) -> None:
        """Require both GUI stacks to exit cleanly and report stopped backend children."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_interface_choice', setting='double_space', value='exit')
            run_action(session, side, 'save_settings_changes')

        # Ordinary action waits reject exited workers; inspect the terminal reports directly.
        commands = {side: session.send(side, 'check_double_space_exit') for side in session.sides}
        for side, command_id in commands.items():
            exit_code = session.processes[side].wait(timeout=EXTENDED_PROCESS_SHUTDOWN_TIMEOUT_SECONDS)
            self.assertEqual(exit_code, 0, f'{side} did not exit cleanly')
            error_file = session.shared / f'{side}.error.json'
            self.assertFalse(error_file.exists(), error_file.read_text(encoding='utf-8') if error_file.exists() else '')
            report = json.loads((session.shared / f'{side}.terminal_exit.json').read_text(encoding='utf-8'))
            self.assertEqual(report, {'id': command_id, 'programs_closed': 'True', 'children_stopped': 'True'})


if __name__ == '__main__':
    unittest.main()
