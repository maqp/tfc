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
from typing import TextIO

from tests.end_to_end.common.e2e_settings import (
    MITM_SESSION_TIMEOUT_SECONDS,
    PROCESS_SHUTDOWN_TIMEOUT_SECONDS,
    STARTUP_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.local_tor_router import LocalTorRouter
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import stop_worker


MAX_STARTUP_ATTEMPTS = 3
POLL_SECONDS         = 0.2
SIDES                = (User.Alice, User.Bob, User.Mallory)


class TestHybridMitm(unittest.TestCase):
    """Exercise three full local-testing installations through loopback Relays."""

    def test_expose_man_in_the_middle_by_comparing_fingerprints_after_altered_messages(self) -> None:
        """Require decrypted originals, altered deliveries, and mismatched victim fingerprints."""
        with tempfile.TemporaryDirectory(prefix='tfc-mitm-') as directory, \
                reserve_local_test_profiles(len(SIDES)) as profile_numbers:
            profiles = dict(zip(SIDES, profile_numbers, strict=True))

            root   = Path(directory)
            router = LocalTorRouter(root / 'router.log')
            shared = root / 'handoff'
            shared.mkdir()

            processes : dict[User, subprocess.Popen[str]] = {}
            logs      : dict[User, list[TextIO]]          = {side: [] for side in SIDES}

            attempts = {side: 0 for side in SIDES}
            started_at: dict[User, float] = {}
            addresses_ready = False

            def record(side: User, kind: str) -> dict[str, str]:
                """Read an atomic handoff record published by one real GUI worker."""
                result: dict[str, str] = json.loads((shared / f'{side}.{kind}.json').read_text(encoding='utf-8'))
                return result

            def launch(side: User) -> None:
                """Start one fresh app installation with an independent Tor profile."""
                attempts[side] += 1
                working = root / side / f'attempt-{attempts[side]}'
                working.mkdir(parents=True)
                worker_log = (root / f'{side}-{attempts[side]}.log').open('w+', encoding='utf-8')
                logs[side].append(worker_log)
                env = os.environ.copy()

                processes[side] = subprocess.Popen([sys.executable,
                                                    '-m',
                                                    'tests.end_to_end.security.mitm_worker',
                                                    side,
                                                    str(shared),
                                                    str(working),
                                                    str(profiles[side]),
                                                    str(router.port)],
                                                   cwd               = Path(__file__).resolve().parents[3],
                                                   env               = env,
                                                   stdout            = worker_log,
                                                   stderr            = subprocess.STDOUT,
                                                   text              = True,
                                                   start_new_session = True)
                started_at[side] = time.monotonic()

            def restart_startup(side: User, reason: str) -> None:
                """Retry only a stalled fresh registration without resetting peers."""
                if attempts[side] >= MAX_STARTUP_ATTEMPTS:
                    self.fail(f'{side} did not complete initial setup after '
                              f'{MAX_STARTUP_ATTEMPTS} attempts ({reason})')
                print(f'{side}: {reason}; restarting fresh setup '
                      f'({attempts[side] + 1}/{MAX_STARTUP_ATTEMPTS})',
                      file=sys.stderr, flush=True)
                stop_worker(processes[side])
                for kind in ('error', 'address', 'stage'):
                    (shared / f'{side}.{kind}.json').unlink(missing_ok=True)
                launch(side)

            try:
                for side in SIDES:
                    launch(side)

                deadline = time.monotonic() + MITM_SESSION_TIMEOUT_SECONDS
                completions: dict[User, dict[str, str]] = {}

                while len(completions) < len(SIDES) and time.monotonic() < deadline:
                    for side in SIDES:
                        address_file = shared / f'{side}.address.json'
                        error_file   = shared / f'{side}.error.json'
                        if error_file.exists():
                            error = record(side, 'error')
                            self.fail(f'{side} failed during {error["stage"]}:\n{error["traceback"]}')

                        complete_file = shared / f'{side}.complete.json'
                        if complete_file.exists() and side not in completions:
                            completions[side] = record(side, 'complete')

                        if side not in completions and processes[side].poll() is not None:
                            if not address_file.exists() and not addresses_ready:
                                restart_startup(side, f'worker exited with code {processes[side].returncode}')
                                continue
                            self.fail(f'{side} exited early with code {processes[side].returncode}')

                        if (side not in completions and not address_file.exists()
                                and time.monotonic() - started_at[side] >= STARTUP_TIMEOUT_SECONDS):
                            restart_startup(side, f'initial setup exceeded {STARTUP_TIMEOUT_SECONDS}s')

                    if not addresses_ready and all((shared / f'{side}.address.json').exists() for side in SIDES):
                        # No worker begins a contact exchange until every account is stable.
                        (shared / 'addresses-ready').write_text('ready', encoding='utf-8')
                        addresses_ready = True
                    if len(completions) < len(SIDES):
                        time.sleep(POLL_SECONDS)

                self.assertEqual(set(completions), set(SIDES),
                                 'Timed out before both altered messages reached the victims')

                addresses = {side: record(side, 'address')['address'] for side in SIDES}
                self.assertEqual(len(set(addresses.values())), 3)

                alice         = record(User.Alice,   'fingerprint')
                bob           = record(User.Bob,     'fingerprint')
                mallory_alice = record(User.Mallory, 'alice.fingerprint')
                mallory_bob   = record(User.Mallory, 'bob.fingerprint')

                self.assertEqual(alice['address'],      addresses[User.Alice])
                self.assertEqual(bob['address'],        addresses[User.Bob])
                self.assertEqual(alice['peer'],         addresses[User.Mallory])
                self.assertEqual(bob['peer'],           addresses[User.Mallory])
                self.assertEqual(mallory_alice['peer'], addresses[User.Alice])
                self.assertEqual(mallory_bob['peer'],   addresses[User.Bob])
                self.assertEqual(alice['tx'],           mallory_alice['rx'])
                self.assertEqual(alice['rx'],           mallory_alice['tx'])
                self.assertEqual(bob['tx'],             mallory_bob['rx'])
                self.assertEqual(bob['rx'],             mallory_bob['tx'])

                self.assertNotEqual(alice['tx'], bob['rx'],   'Alice-to-Bob fingerprints should reveal the substitution')
                self.assertNotEqual(bob['tx'],   alice['rx'], 'Bob-to-Alice fingerprints should reveal the substitution')

                self.assertEqual(record(User.Mallory, 'observed'), {User.Alice : 'Alice secret for Bob',
                                                                 User.Bob   : 'Bob secret for Alice'})

                self.assertEqual(completions[User.Alice], {'address'  : addresses[User.Alice],
                                                        'peer'     : addresses[User.Mallory],
                                                        'outgoing' : 'Alice secret for Bob',
                                                        'incoming' : 'Changed by Mallory for Alice'})

                self.assertEqual(completions[User.Bob], {'address'  : addresses[User.Bob],
                                                      'peer'     : addresses[User.Mallory],
                                                      'outgoing' : 'Bob secret for Alice',
                                                      'incoming' : 'Changed by Mallory for Bob'})

                self.assertEqual(completions[User.Mallory], {'address'    : addresses[User.Mallory],
                                                          'read_alice' : 'Alice secret for Bob',
                                                          'read_bob'   : 'Bob secret for Alice',
                                                          'sent_alice' : 'Changed by Mallory for Alice',
                                                          'sent_bob'   : 'Changed by Mallory for Bob'})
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
                router.close()


if __name__ == '__main__':
    unittest.main()
