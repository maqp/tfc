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

from contextlib import ExitStack
from pathlib import Path
from typing import TextIO

from tests.end_to_end.common.e2e_settings import (
    ACTION_TIMEOUT_SECONDS,
    PROCESS_SHUTDOWN_TIMEOUT_SECONDS,
    SETUP_TIMEOUT_SECONDS,
    STARTUP_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.local_tor_router import LocalTorRouter
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import stop_worker


MAX_STARTUP_ATTEMPTS = 3
POLL_SECONDS         = 0.2


class EndpointAttackTestCase(unittest.TestCase):
    """Start fresh Alice and Bob stacks for every test attempt."""

    root           : Path
    shared         : Path
    temporary      : tempfile.TemporaryDirectory[str]
    processes      : dict[str, subprocess.Popen[str]]
    logs           : dict[str, list[TextIO]]
    attempts       : dict[str, int]
    started_at     : dict[str, float]
    command_number : int
    router         : LocalTorRouter
    profile_leases : ExitStack
    profiles       : dict[str, int]

    def setUp(self) -> None:
        """Register Alice and Bob and finish a hybrid exchange for this attempt."""
        self.temporary      = tempfile.TemporaryDirectory(prefix='tfc-endpoint-attacks-')
        self.root           = Path(self.temporary.name)
        self.router         = LocalTorRouter(self.root / 'router.log')
        self.shared         = self.root / 'handoff'
        self.shared         .mkdir()
        self.processes      = {}
        self.logs           = {User.Alice: [], User.Bob: []}
        self.attempts       = {User.Alice: 0, User.Bob: 0}
        self.started_at     = {}
        self.command_number = 0
        self.profile_leases = ExitStack()

        try:
            profile_numbers = self.profile_leases.enter_context(reserve_local_test_profiles(2))
            self.profiles    = dict(zip((User.Alice, User.Bob), profile_numbers, strict=True))
            for side in (User.Alice, User.Bob):
                self._launch(side)
            deadline = time.monotonic() + SETUP_TIMEOUT_SECONDS
            while time.monotonic() < deadline:
                self._check_workers(allow_startup_restart=True)
                if all((self.shared / f'{side}.ready.json').exists()
                       for side in (User.Alice, User.Bob)):
                    return
                time.sleep(POLL_SECONDS)
            raise AssertionError('Timed out waiting for both hybrid key exchanges')
        except BaseException:
            self._print_logs()
            self._cleanup()
            raise

    def tearDown(self) -> None:
        """Close the live applications after all attack assertions."""
        try:
            for side in (User.Alice, User.Bob):
                if self.processes[side].poll() is None:
                    self._send(side, 'shutdown')
            for process in self.processes.values():
                try:
                    process.wait(timeout=PROCESS_SHUTDOWN_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            self._cleanup()

    def _launch(self, side: User) -> None:
        """Start one isolated Transmitter, Receiver, and Relay stack."""
        self.attempts[side] += 1

        working = self.root / side / f'attempt-{self.attempts[side]}'
        working.mkdir(parents=True)

        log = (self.root / f'{side}-{self.attempts[side]}.log').open('w+', encoding='utf-8')
        self.logs[side].append(log)

        env = os.environ.copy()

        if side == User.Bob:
            env['TFC_E2E_SECURITY_INTERCEPT'] = '1'

        self.processes[side] = subprocess.Popen([sys.executable,
                                                 '-m',
                                                 'tests.end_to_end.security.endpoint_attack_worker',
                                                 side, str(self.shared),
                                                 str(working),
                                                 str(self.profiles[side]),
                                                 str(self.router.port)],
                                                cwd               =  Path(__file__).resolve().parents[3],
                                                env               = env,
                                                stdout            =  log,
                                                stderr            = subprocess.STDOUT,
                                                text              = True,
                                                start_new_session = True)

        self.started_at[side] = time.monotonic()

    def _check_workers(self, *, allow_startup_restart: bool = False) -> None:
        """Surface worker errors and retry only stalled fresh registration."""
        for side in (User.Alice, User.Bob):

            error_file = self.shared / f'{side}.error.json'
            if error_file.exists():
                error = json.loads(error_file.read_text(encoding='utf-8'))
                raise AssertionError(f'{side} failed during {error["stage"]}:\n{error["traceback"]}')

            process        = self.processes[side]
            address_exists = (self.shared / f'{side}.address.json').exists()

            if process.poll() is not None:
                reason = f'worker exited with code {process.returncode}'
            elif (allow_startup_restart and not address_exists
                  and time.monotonic() - self.started_at[side] >= STARTUP_TIMEOUT_SECONDS):
                reason = f'initial setup exceeded {STARTUP_TIMEOUT_SECONDS}s'
            else:
                continue

            if not allow_startup_restart or address_exists or self.attempts[side] >= MAX_STARTUP_ATTEMPTS:
                raise AssertionError(f'{side}: {reason}')

            print(f'{side}: {reason}; restarting with fresh data '
                  f'({self.attempts[side] + 1}/{MAX_STARTUP_ATTEMPTS})',
                  file=sys.stderr, flush=True)

            stop_worker(process)
            for kind in ('address', 'fingerprint', 'ready', 'stage'):
                (self.shared / f'{side}.{kind}.json').unlink(missing_ok=True)

            self._launch(side)

    def _send(self,
              side   : User,
              action : str,
              value  : str = ''
              ) -> str:
        """Atomically publish one instruction to a live GUI worker."""
        self.command_number += 1
        command_id = str(self.command_number)
        path       = self.shared / f'{side}.command.json'
        writing    = path.with_suffix('.writing')
        writing.write_text(json.dumps({'id': command_id, 'action': action, 'value': value}),
                           encoding='utf-8')
        writing.replace(path)
        return command_id

    def _print_logs(self) -> None:
        """Show recent worker output when a long-running setup or attack fails."""
        for side, side_logs in self.logs.items():
            for number, log in enumerate(side_logs, 1):
                log.flush()
                log.seek(0)
                output = log.read()
                if output:
                    print(f'\n--- {side} attempt {number} output ---\n{output[-8000:]}',
                          file=sys.stderr)

    def _cleanup(self) -> None:
        """Release process groups and temporary files."""
        for process in self.processes.values():
            stop_worker(process)
        for side_logs in self.logs.values():
            for log in side_logs:
                log.close()
        self.router.close()
        self.profile_leases.close()
        self.temporary.cleanup()

    def _action(self,
                side   : User,
                action : str,
                value  : str = '',
                ) -> dict[str, str]:
        """Wait for one GUI-confirmed outcome from the target endpoint."""
        command_id = self._send(side, action, value)
        deadline   = time.monotonic() + ACTION_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            self._check_workers()
            result_file = self.shared / f'{side}.result.json'
            if result_file.exists():
                result: dict[str, str] = json.loads(result_file.read_text(encoding='utf-8'))
                if result['id'] == command_id:
                    return result
            time.sleep(POLL_SECONDS)
        self._print_logs()
        self.fail(f'Timed out waiting for {side} to complete {action}')
