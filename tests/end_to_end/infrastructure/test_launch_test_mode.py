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
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path

from tests.end_to_end.common.e2e_settings import LAUNCH_TIMEOUT_SECONDS, LOGGED_IN_LAUNCH_TIMEOUT_SECONDS
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.local_tor_router import LocalTorRouter
from tests.end_to_end.common.worker_processes import stop_worker


class TestLaunchTestMode(unittest.TestCase):
    """Check the real launchers' smoke-test windows and the Relay Tor failure path."""

    def run_launcher(self, program: str, *worker_arguments: str) -> str:
        """Return observations from the launcher in a disposable home directory."""
        with (tempfile.TemporaryDirectory(prefix='tfc-launch-test-') as directory,
              reserve_local_test_profiles(1) as profiles):
            root = Path(directory)
            home = root / 'home'
            home.mkdir()
            env = os.environ.copy()
            env['HOME'] = str(home)
            env.pop('TFC_WORKING_DIR', None)
            if program == 'relay-tor-failure':
                # Let Stem launch Tor and see initial progress before the process exits.
                tor = root / 'tor'
                tor.write_text("#!/bin/sh\nprintf '%s\\n' '[notice] Bootstrapped 0%: Starting'\nexit 42\n")
                tor.chmod(0o700)
                env['PATH'] = f'{root}{os.pathsep}{env.get("PATH", "")}'
            process = subprocess.Popen(
                [sys.executable, '-m', 'tests.end_to_end.infrastructure.launch_test_worker',
                 program, str(profiles[0]), *worker_arguments],
                cwd=Path(__file__).resolve().parents[3], env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
            timeout = LOGGED_IN_LAUNCH_TIMEOUT_SECONDS if program == 'local-test-logged-in' else LAUNCH_TIMEOUT_SECONDS
            try:
                output, _ = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                stop_worker(process)
                output, _ = process.communicate()
                self.fail(f'{program} did not exit after the expected launcher workflow:\n{output}')
            finally:
                stop_worker(process)
            self.assertEqual(process.returncode, 0, output)
            if program != 'local-test-logged-in':
                self.assertFalse(any(home.rglob('*.db')), 'Launch test created a database without login')
            return output

    def check_launch_test(self, program: str) -> None:
        """Observe painted windows and a successful automatic exit."""
        output = self.run_launcher(program)
        self.assertIn('Launch-test windows painted without login or backend startup', output)

    def test_transmitter_shows_its_login_window_then_exits_without_logging_in(self) -> None:
        """Open the standalone Transmitter through its launch-test command-line flag."""
        self.check_launch_test('transmitter')

    def test_receiver_shows_its_login_window_then_exits_without_logging_in(self) -> None:
        """Open the standalone Receiver through its launch-test command-line flag."""
        self.check_launch_test('receiver')

    def test_relay_shows_its_window_then_exits_without_starting_tor(self) -> None:
        """Open the standalone Relay while rejecting every attempted child-process launch."""
        self.check_launch_test('relay')

    def test_relay_desktop_launch_test_displays_reciprocal_contact_requests(self) -> None:
        """Publish both test profiles and render each received request on its owning tab."""
        router = LocalTorRouter()
        self.addCleanup(router.close)
        output = self.run_launcher('relay-contact-requests', str(router.port))
        self.assertIn('Both Relay profiles displayed the contact request from their peer', output)

    def test_local_testing_shows_all_three_program_panes_then_exits_without_login_or_tor(self) -> None:
        """Paint the complete local workspace without starting either endpoint or Relay."""
        self.check_launch_test('local-test')

    def test_local_testing_shows_transmitter_receiver_and_relay_in_separate_windows(self) -> None:
        """Open three independent windows and let the launch test exit automatically."""
        self.check_launch_test('local-test-separate-windows')

    def test_closing_separate_local_testing_windows_after_login_stops_all_three_programs(self) -> None:
        """Complete first-time setup, then close Transmitter, Receiver, and Relay."""
        router = LocalTorRouter()
        self.addCleanup(router.close)
        output = self.run_launcher('local-test-logged-in', str(router.port))
        self.assertIn('Transmitter, Receiver, and Relay closed with all workers stopped', output)

    def test_relay_asks_me_to_restart_when_tor_exits_during_startup(self) -> None:
        """Launch Relay with a Tor process that exits before it opens a control socket."""
        output = self.run_launcher('relay-tor-failure')
        self.assertIn('Tor exited before startup completed.', output)
        self.assertIn('Relay showed its restart warning and closed with all workers stopped', output)


if __name__ == '__main__':
    unittest.main()
