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
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time

from contextlib import ExitStack
from pathlib import Path
from typing import Never, Optional as O, TextIO

from tests.end_to_end.common.e2e_settings import (
    ACTION_TIMEOUT_SECONDS,
    E2E_INTERACTIVE_ENV,
    LAUNCH_TIMEOUT_SECONDS,
    PROCESS_SHUTDOWN_TIMEOUT_SECONDS,
    RESUME_LOGIN_TIMEOUT_SECONDS,
    SETUP_TIMEOUT_SECONDS,
    STARTUP_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.local_tor_router import LocalTorRouter
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import launch_worker, stop_worker


PREPARED_STARTUP_TIMEOUT_SECONDS = LAUNCH_TIMEOUT_SECONDS + RESUME_LOGIN_TIMEOUT_SECONDS
MAX_STARTUP_ATTEMPTS             = 3
POLL_SECONDS                     = 0.2


class FunctionalitySession:
    """Start named endpoint stacks once, then send actions to live workers."""

    def __init__(self,
                 sides                 : tuple[User, ...] = (User.Alice, User.Bob),
                 *,
                 group                 : bool             = False,
                 wipe                  : bool             = False,
                 settings              : bool             = False,
                 migration             : bool             = False,
                 prepared_users        : O[Path]          = None,
                 build_users           : bool             = False,
                 initial_setup         : bool             = False,
                 minimum_argon2_memory : bool             = False,
                 ) -> None:
        """Select the live worker journey for each named participant."""
        self.sides     = sides
        self.group     = group
        self.wipe      = wipe
        self.settings  = settings
        self.migration = migration

        self.prepared_users        = prepared_users
        self.build_users           = build_users
        self.initial_setup         = initial_setup
        self.minimum_argon2_memory = minimum_argon2_memory

        if len(set(sides)) != len(sides) or any(side not in User or side == User.Mallory for side in sides):
            raise ValueError('Session sides must be distinct named test users')

        self.temporary = tempfile.TemporaryDirectory(prefix='tfc-functionality-')
        self.root      = Path(self.temporary.name)
        self.router    = LocalTorRouter(self.root / 'router.log')
        self.shared    = self.root / 'handoff'
        self.shared.mkdir()

        self.processes    : dict[User, subprocess.Popen[str]] = {}
        self.logs         : dict[User, list[TextIO]]           = {side: [] for side in sides}
        self.attempts     : dict[User, int]                    = {side: 0 for side in sides}
        self.started_at   : dict[User, float]                  = {}
        self.working_dirs : dict[User, Path]                   = {}
        self.command_number                                   = 0

        self._reported_worker_errors: dict[subprocess.Popen[str], str] = {}

        self.profile_leases : ExitStack       = ExitStack()
        self.profiles       : dict[User, int] = {}

    def __enter__(self) -> 'FunctionalitySession':
        try:
            profile_numbers = self.profile_leases.enter_context(reserve_local_test_profiles(len(self.sides)))
            self.profiles   = dict(zip(self.sides, profile_numbers, strict=True))
            if self.prepared_users is not None:
                for side in self.sides:
                    for kind in ('address', 'local_key_digest'):
                        shutil.copy2(self.prepared_users / 'handoff' / f'{side}.{kind}.json', self.shared)
                # Every stored contact needs its account record even when its worker stays offline.
                for address_file in (self.prepared_users / 'handoff').glob('*.address.json'):
                    shutil.copy2(address_file, self.shared)
            for side in self.sides:
                self.launch(side, load_users=self.prepared_users is not None)
            self._wait_until_ready('initial setup', SETUP_TIMEOUT_SECONDS, allow_startup_restart=True)
            return self
        except BaseException:
            self.cleanup(report_logs=True)
            raise

    def __exit__(self,
                 error_type : object,
                 error      : object,
                 traceback  : object
                 ) -> None:
        try:
            self.close(check_exit=error_type is None, ignore_reported_errors=True)
        finally:
            self.cleanup(report_logs=error_type is not None)

    def launch(self,
               side             : User,
               *,
               load_users       : bool = False,
               resume           : bool = False,
               reuse_working    : bool = False,
               password_changed : bool = False,
               ) -> None:
        """Start one isolated stack with its own data and loopback Relay."""
        self.attempts[side] += 1
        working = (self.working_dirs[side] if resume or reuse_working
                   else self.root / side / f'attempt-{self.attempts[side]}')
        if load_users:
            assert self.prepared_users is not None
            shutil.copytree(self.prepared_users / side, working)
        else:
            working.mkdir(parents=True, exist_ok=resume or reuse_working)
        self.working_dirs[side] = working

        log = (self.root / f'{side}-{self.attempts[side]}.log').open('a', encoding='utf-8')
        self.logs[side].append(log)

        env = os.environ.copy()
        if self.build_users:
            # Keep the display preference while clearing scenario and fault settings.
            env = {name: value for name, value in env.items()
                   if name == E2E_INTERACTIVE_ENV or not name.startswith('TFC_E2E_')}

        env['TFC_E2E_FILE_TRACE']     = '1'
        env['TFC_E2E_EXT_BASE_DIR']   = str(working / 'external_files')
        env['TFC_E2E_POLICY_CLOCK']   = str(self.shared / f'{side}.policy_clock')
        env['TFC_E2E_RESUME']         = '1' if resume or load_users                                         else '0'
        env['TFC_E2E_GROUP']          = '1' if self.group                                                   else '0'
        env['TFC_E2E_SETTINGS']       = '1' if self.settings                                                else '0'
        env['TFC_E2E_MIGRATION']      = '1' if self.migration                                               else '0'
        env['TFC_E2E_PREPARED_USERS'] = '1' if self.build_users or self.prepared_users is not None          else '0'
        env['TFC_E2E_LOAD_USERS']     = '1' if load_users                                                    else '0'

        env['TFC_E2E_PASSWORD_CHANGED'] = '1' if password_changed   else '0'
        env['TFC_E2E_AFTER_WIPE']       = '1' if reuse_working      else '0'
        env['TFC_E2E_INITIAL_SETUP']    = '1' if self.initial_setup else '0'

        env['TFC_E2E_MINIMUM_ARGON2_MEMORY'] = '1' if self.minimum_argon2_memory else '0'

        module = ('tests.end_to_end.wipe.wipe_worker' if self.wipe else 'tests.end_to_end.common.functionality_worker')
        self.processes[side] = launch_worker(
            ['-m', module, str(side), str(self.shared), str(working), str(self.profiles[side]), str(self.router.port)],
            Path(__file__).resolve().parents[3], env, log)

        self.started_at[side] = time.monotonic()

    def restart_after_wipe(self) -> None:
        """Relaunch fresh registration in the same paths deleted by the wipe."""
        for side in self.sides:
            if self.processes[side].poll() != 0 or self.working_dirs[side].exists():
                raise AssertionError(f'{side}: wipe did not exit cleanly and remove its data')
            stop_worker(self.processes[side])
        self.shared = self.root / 'after_wipe_handoff'
        self.shared.mkdir()
        for side in self.sides:
            self.launch(side, reuse_working=True)
        self._wait_until_ready('setup after wipe', SETUP_TIMEOUT_SECONDS)

    def restart(self, *, password_changed: bool = False) -> None:
        """Reopen the same installations, optionally rejecting replaced passwords first."""
        self.close(check_exit=True)
        original_dirs = dict(self.working_dirs)
        for side in self.sides:
            for kind in ('ready', 'error', 'result', 'command', 'stage'):
                (self.shared / f'{side}.{kind}.json').unlink(missing_ok=True)
            self.launch(side, resume=True, password_changed=password_changed)
            if self.working_dirs[side] != original_dirs[side]:
                raise AssertionError(f'{side}: restart allocated a new installation')
        timeout = PREPARED_STARTUP_TIMEOUT_SECONDS if self.prepared_users is not None else SETUP_TIMEOUT_SECONDS
        self._wait_until_ready('login after restart', timeout)

    def _wait_until_ready(self,
                          phase                 : str,
                          timeout               : int,
                          *,
                          allow_startup_restart : bool = False,
                          ) -> None:
        """Wait for each participant and identify any that never became ready."""
        deadline = time.monotonic() + timeout
        while True:
            self.check_workers(allow_startup_restart=allow_startup_restart)
            pending = [side for side in self.sides if not (self.shared / f'{side}.ready.json').exists()]
            if not pending:
                return
            if time.monotonic() >= deadline:
                details = '\n'.join(f'{side}: {self._last_worker_stage(side)}' for side in pending)
                raise AssertionError(f'Timed out after {timeout}s during {phase}. Pending workers:\n{details}')
            time.sleep(POLL_SECONDS)

    def check_workers(self, *, allow_startup_restart: bool = False) -> None:
        """Surface worker errors and recover from stalls during initial startup."""
        for side in self.sides:
            process   = self.processes[side]
            exit_code = process.poll()
            error     = self._worker_error(side)
            if error is not None:
                self.print_logs()
                self._raise_worker_error(process, error)

            address_exists = (self.shared / f'{side}.address.json').exists()

            if exit_code is not None:
                reason = self._worker_exit(side, process)
            elif allow_startup_restart and self.prepared_users is not None:
                if (time.monotonic() - self.started_at[side] >= PREPARED_STARTUP_TIMEOUT_SECONDS
                        and not (self.shared / f'{side}.ready.json').exists()):
                    self._retry_prepared_startup(side, process)
                continue
            elif (allow_startup_restart and not address_exists
                  and time.monotonic() - self.started_at[side] >= STARTUP_TIMEOUT_SECONDS):
                reason = f'initial setup exceeded {STARTUP_TIMEOUT_SECONDS}s'
            else:
                continue
            if (not allow_startup_restart or self.prepared_users is not None or address_exists
                    or self.attempts[side] >= MAX_STARTUP_ATTEMPTS):
                self.print_logs()
                self._raise_worker_error(process, f'{side}: {reason}')

            print(f'{side}: {reason}; restarting with fresh data '
                  f'({self.attempts[side] + 1}/{MAX_STARTUP_ATTEMPTS})',
                  file=sys.stderr, flush=True)

            stop_worker(process)

            for kind in ('address', 'fingerprint', 'complete', 'ready', 'stage'):
                (self.shared / f'{side}.{kind}.json').unlink(missing_ok=True)
            self.launch(side)

    def _retry_prepared_startup(self,
                                side    : User,
                                process : subprocess.Popen[str],
                                ) -> None:
        """Retry one silent startup with a fresh copy and a different port group."""
        message = (f'{side}: prepared user did not become ready in {PREPARED_STARTUP_TIMEOUT_SECONDS}s. '
                   f'Last worker stage: {self._last_worker_stage(side)}')
        if self.attempts[side] > 1:
            self._raise_worker_error(process, message)

        stop_worker(process)
        error = self._worker_error(side)
        if error is not None:
            self._raise_worker_error(process, error)

        print(f'{message} Retrying from the prepared cache.', file=sys.stderr, flush=True)
        for kind in ('ready', 'stage'):
            (self.shared / f'{side}.{kind}.json').unlink(missing_ok=True)
        profile, = self.profile_leases.enter_context(reserve_local_test_profiles(1))
        self.profiles[side] = profile
        self.launch(side, load_users=True)

    def _worker_error(self, side: User) -> O[str]:
        """Read the worker's published traceback, if it reported a failure."""
        try:
            error = json.loads((self.shared / f'{side}.error.json').read_text(encoding='utf-8'))
        except FileNotFoundError:
            return None
        return f'{side} failed during {error["stage"]}:\n{error["traceback"]}'

    def _raise_worker_error(self,
                            process : subprocess.Popen[str],
                            message : str,
                            ) -> Never:
        """Remember the reported failure so cleanup can identify the same error."""
        self._reported_worker_errors[process] = message
        raise AssertionError(message)

    def _last_worker_stage(self, side: User) -> str:
        """Read the worker's last published stage for a timeout report."""
        stage_file = self.shared / f'{side}.stage.json'
        return stage_file.read_text(encoding='utf-8') if stage_file.exists() else 'none'

    def _worker_exit(self,
                     side    : User,
                     process : subprocess.Popen[str],
                     ) -> str:
        """Describe an exit when the worker could not publish a traceback."""
        return (f'worker exited with code {process.returncode} '
                f'(PID {process.pid}, attempt {self.attempts[side]}). '
                f'Last worker stage: {self._last_worker_stage(side)}')

    def send(self,
             side     : User,
             action   : str,
             **values : object,
             ) -> str:
        """Atomically publish one controller instruction for the live worker."""
        self.command_number += 1

        command_id = str(self.command_number)
        path       = self.shared / f'{side}.command.json'
        writing    = path.with_suffix('.writing')

        writing.write_text(json.dumps({'id': command_id, 'action': action, **values}), encoding='utf-8')
        writing.replace(path)
        return command_id

    def wait_result(self,
                    side       : User,
                    command_id : str,
                    ) -> dict[str, str]:
        """Wait for both endpoint checks from the requested worker action."""
        deadline    = time.monotonic() + ACTION_TIMEOUT_SECONDS
        result_file = self.shared / f'{side}.result.json'
        while time.monotonic() < deadline:
            self.check_workers()
            if result_file.exists():
                result = json.loads(result_file.read_text(encoding='utf-8'))
                if result['id'] == command_id:
                    return result
            time.sleep(POLL_SECONDS)

        details         = self.shared / f'{side}.message_check.json'
        last_check      = details.read_text(encoding='utf-8') if details.exists() else 'none'
        history_details = self.shared / f'{side}.history_check.json'
        last_history    = history_details.read_text(encoding='utf-8') if history_details.exists() else 'none'
        file_details    = self.shared / f'{side}.file_check.json'
        last_file       = file_details.read_text(encoding='utf-8') if file_details.exists() else 'none'
        last_stage      = self._last_worker_stage(side)

        self.print_logs()
        raise AssertionError(f'Timed out waiting for {side} command {command_id}; '
                             f'last worker stage: {last_stage}; '
                             f'last message check: {last_check}; last history check: {last_history}; '
                             f'last file check: {last_file}')

    def close(self,
              *,
              check_exit             : bool,
              ignore_reported_errors : bool = False,
              ) -> None:
        """Ask the applications to close, then check that shutdown succeeded."""
        for side, process in self.processes.items():
            if process.poll() is None:
                self.send(side, 'shutdown')
        for side, process in self.processes.items():
            try:
                exit_code = process.wait(timeout=PROCESS_SHUTDOWN_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired as error:
                if check_exit:
                    stop_worker(process)
                    # Preserve the timeout when unittest later checks the forced exit.
                    self._reported_worker_errors[process] = f'{side}: {self._worker_exit(side, process)}'
                    self.print_logs()
                    raise AssertionError(f'{side} did not close within {PROCESS_SHUTDOWN_TIMEOUT_SECONDS} seconds. '
                                         f'Last worker stage: {self._last_worker_stage(side)}') from error
                continue
            if check_exit:
                self._check_shutdown(side, process, exit_code, ignore_reported_errors=ignore_reported_errors)
            # A closed GUI can leave backend children in its process group.
            # Stop them before restart replaces the only handle to that group.
            stop_worker(process)

    def _check_shutdown(self,
                        side                   : User,
                        process                : subprocess.Popen[str],
                        exit_code              : int,
                        *,
                        ignore_reported_errors : bool,
                        ) -> None:
        """Report a failed shutdown with the worker's traceback when available."""
        message = self._worker_error(side)
        if message is None:
            if exit_code == 0:
                return
            message = f'{side}: {self._worker_exit(side, process)}'

        # unittest invokes context cleanup without the exception that failed the test.
        if ignore_reported_errors and message == self._reported_worker_errors.get(process):
            return
        self.print_logs()
        self._raise_worker_error(process, message)

    def print_logs(self) -> None:
        """Show recent worker output when setup or an action fails."""
        logger = logging.getLogger(__name__)
        for side, side_logs in self.logs.items():
            for number, log in enumerate(side_logs, 1):
                # Read through a separate descriptor so the worker can keep writing.
                output = Path(log.name).read_text(encoding='utf-8', errors='replace')
                if output:
                    logger.warning('\n--- %s attempt %s output ---\n%s', side, number, output[-8000:])

    def cleanup(self, *, report_logs: bool = False) -> None:
        """Release worker groups and their temporary data."""
        for process in self.processes.values():
            stop_worker(process)
        if report_logs:
            self.print_logs()
        for side_logs in self.logs.values():
            for log in side_logs:
                log.close()
        self.router.close()
        self.profile_leases.close()
        self.temporary.cleanup()
