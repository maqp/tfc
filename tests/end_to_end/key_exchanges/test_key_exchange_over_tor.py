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
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from pathlib import Path
from typing import TextIO

from tests.end_to_end.common.e2e_settings import PROCESS_SHUTDOWN_TIMEOUT_SECONDS, SETUP_TIMEOUT_SECONDS, STARTUP_TIMEOUT_SECONDS
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import stop_worker


MAX_STARTUP_ATTEMPTS = 3
POLL_SECONDS         = 0.2


class TestTorHybridKeyExchange(unittest.TestCase):
    """Verify both GUI stacks exchange keys and messages through real Relays."""

    def test_confirm_a_new_contact_and_exchange_messages_over_tor_despite_proxy_settings(self) -> None:
        """Require both Receiver confirmations, matching fingerprints, and delivery over Tor."""
        with tempfile.TemporaryDirectory(prefix='tfc-hybrid-kex-') as directory, \
                reserve_local_test_profiles(2) as profile_numbers, \
                socket.socket() as proxy_socket:
            # Reserve an address that cannot accept connections from either Relay.
            proxy_socket.bind(('127.0.0.1', 0))
            proxy = f'http://127.0.0.1:{proxy_socket.getsockname()[1]}'

            profiles = dict(zip((User.Alice, User.Bob), profile_numbers, strict=True))

            root   = Path(directory)
            shared = root / 'handoff'
            shared.mkdir()
            processes: dict[User, subprocess.Popen[str]] = {}
            logs: dict[User, list[TextIO]] = {User.Alice: [], User.Bob: []}
            attempts = {User.Alice: 0, User.Bob: 0}
            started_at: dict[User, float] = {}

            def launch(worker_side: User) -> None:
                """Start one fresh installation without disturbing the other side."""
                attempts[worker_side] += 1
                profile = profiles[worker_side]
                working = root / worker_side / f'attempt-{attempts[worker_side]}'
                working.mkdir(parents=True)
                worker_log = (root / f'{worker_side}-{attempts[worker_side]}.log').open('w+', encoding='utf-8')
                logs[worker_side].append(worker_log)

                env = os.environ.copy()
                for name in ('http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'):
                    env[name] = proxy
                env['no_proxy'] = env['NO_PROXY'] = ''
                processes[worker_side] = subprocess.Popen(
                    [sys.executable, '-m', 'tests.end_to_end.common.hybrid_kex_worker',
                     worker_side, str(shared), str(working), str(profile)],
                    cwd=Path(__file__).resolve().parents[3], env=env,
                    stdout=worker_log, stderr=subprocess.STDOUT, text=True,
                    start_new_session=True)
                started_at[worker_side] = time.monotonic()

            def restart_startup(worker_side: User, reason: str) -> None:
                """Retry only the worker that failed to finish fresh setup."""
                if attempts[worker_side] >= MAX_STARTUP_ATTEMPTS:
                    self.fail(f'{worker_side} did not complete initial setup after '
                              f'{MAX_STARTUP_ATTEMPTS} fresh attempts ({reason})')
                print(f'{worker_side}: {reason}; restarting with fresh data '
                      f'({attempts[worker_side] + 1}/{MAX_STARTUP_ATTEMPTS})',
                      file=sys.stderr, flush=True)
                stop_worker(processes[worker_side])
                for kind in ('error', 'address'):
                    (shared / f'{worker_side}.{kind}.json').unlink(missing_ok=True)
                launch(worker_side)

            try:
                for side in (User.Alice, User.Bob):
                    launch(side)

                deadline = time.monotonic() + SETUP_TIMEOUT_SECONDS
                completions: dict[User, dict[str, str]] = {}
                while len(completions) < 2 and time.monotonic() < deadline:
                    for side in (User.Alice, User.Bob):
                        address_file = shared / f'{side}.address.json'
                        error_file   = shared / f'{side}.error.json'
                        if error_file.exists():
                            error = json.loads(error_file.read_text(encoding='utf-8'))
                            self.fail(f'{side} failed during {error["stage"]}:\n{error["traceback"]}')
                        complete_file = shared / f'{side}.complete.json'
                        if complete_file.exists() and side not in completions:
                            completions[side] = json.loads(complete_file.read_text(encoding='utf-8'))
                        if side not in completions and processes[side].poll() is not None:
                            if not address_file.exists():
                                restart_startup(side, f'worker exited with code {processes[side].returncode}')
                                continue
                            self.fail(f'{side} exited early with code {processes[side].returncode}')
                        if (side not in completions and not address_file.exists()
                                and time.monotonic() - started_at[side] >= STARTUP_TIMEOUT_SECONDS):
                            restart_startup(side, f'initial setup exceeded {STARTUP_TIMEOUT_SECONDS}s')
                    if len(completions) < 2:
                        time.sleep(POLL_SECONDS)

                self.assertEqual(set(completions), {User.Alice, User.Bob},
                                 'Timed out waiting for both Receivers to show sent and received greetings')
                first_keys = list(shared.glob('*.first_public_key.json'))
                self.assertEqual(len(first_keys), 1, 'Exactly one first public key must use the off-band handoff')
                first_key    = json.loads(first_keys[0].read_text(encoding='utf-8'))
                fingerprints = {
                    side: json.loads((shared / f'{side}.fingerprint.json').read_text(encoding='utf-8'))
                    for side in (User.Alice, User.Bob)
                }
                alice, bob = fingerprints[User.Alice], fingerprints[User.Bob]
                sender     = alice if first_keys[0].name.startswith('alice.') else bob
                recipient  = bob if sender is alice else alice
                self.assertEqual((first_key['owner'], first_key['recipient']),
                                 (sender['address'], recipient['address']))
                self.assertEqual(alice['peer'], bob['address'])
                self.assertEqual(bob['peer'], alice['address'])
                self.assertNotEqual(alice['address'], bob['address'])
                self.assertEqual(alice['tx'], bob['rx'])
                self.assertEqual(alice['rx'], bob['tx'])
                for side, fingerprint in fingerprints.items():
                    confirmation_file = shared / f'{side}.pending_contact_confirmed.json'
                    self.assertTrue(confirmation_file.exists(), f'{side} did not complete Pending Contact Delivery')
                    self.assertEqual(json.loads(confirmation_file.read_text(encoding='utf-8')),
                                     {'address': fingerprint['address'], 'peer': fingerprint['peer']})
                self.assertEqual(completions[User.Alice], {
                    'address': alice['address'], 'outgoing': 'Hi Bob', 'incoming': 'Hi Alice'})
                self.assertEqual(completions[User.Bob], {
                    'address': bob['address'], 'outgoing': 'Hi Alice', 'incoming': 'Hi Bob'})

                for side, process in processes.items():
                    self.assertEqual(process.wait(timeout=PROCESS_SHUTDOWN_TIMEOUT_SECONDS), 0,
                                     f'{side} failed while closing its GUI')
            except BaseException:
                for side, side_logs in logs.items():
                    for attempt_number, log in enumerate(side_logs, 1):
                        log.flush()
                        log.seek(0)
                        output = log.read()
                        if output:
                            print(f'\n--- {side} attempt {attempt_number} output ---\n{output[-8000:]}',
                                  file=sys.stderr)
                raise
            finally:
                for process in processes.values():
                    stop_worker(process)
                for side_logs in logs.values():
                    for log in side_logs:
                        log.close()


if __name__ == '__main__':
    unittest.main()
