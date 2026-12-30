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
import os
import subprocess
import sys
import tempfile
import time
import unittest

from pathlib import Path

from tests.end_to_end.common.e2e_settings import PROCESS_SHUTDOWN_TIMEOUT_SECONDS, STARTUP_TIMEOUT_SECONDS
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import stop_worker


class TestTorConnection(unittest.TestCase):
    """Publish a fresh profile through real Tor using the ordinary Relay setup GUI."""

    def test_connect_relay_to_tor(self) -> None:
        """Register a disposable user, confirm Relay/local keys, and require completed onion publication."""
        with tempfile.TemporaryDirectory(prefix='tfc-tor-connection-') as directory, \
                reserve_local_test_profiles(1) as profiles:
            root    = Path(directory)
            shared  = root / 'handoff'
            working = root / User.Alice
            shared.mkdir()
            working.mkdir()
            with (root / 'alice.log').open('w+', encoding='utf-8') as log:
                process = subprocess.Popen(
                    [sys.executable, '-m', 'tests.end_to_end.common.hybrid_kex_worker',
                     User.Alice, str(shared), str(working), str(profiles[0]), '--connection-only'],
                    cwd=Path(__file__).resolve().parents[3], env=os.environ.copy(),
                    stdout=log, stderr=subprocess.STDOUT, text=True, start_new_session=True)
                try:
                    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
                    complete = shared / 'alice.tor_connected.json'
                    error    = shared / 'alice.error.json'
                    while not complete.exists():
                        if error.exists():
                            failure = json.loads(error.read_text(encoding='utf-8'))
                            self.fail(f'Tor setup failed during {failure["stage"]}:\n{failure["traceback"]}')
                        if process.poll() is not None or time.monotonic() >= deadline:
                            log.flush()
                            log.seek(0)
                            self.fail(f'Tor setup did not complete:\n{log.read()}')
                        time.sleep(0.2)
                    result = json.loads(complete.read_text(encoding='utf-8'))
                    self.assertEqual(len(result['address']), 56)
                    self.assertEqual(result['online'], 'True')
                    self.assertEqual(result['progress'], '100')
                    self.assertEqual(process.wait(timeout=PROCESS_SHUTDOWN_TIMEOUT_SECONDS), 0,
                                     'The Tor-connected GUI did not close cleanly')
                    self.assertFalse(error.exists())
                finally:
                    stop_worker(process)


if __name__ == '__main__':
    unittest.main()
