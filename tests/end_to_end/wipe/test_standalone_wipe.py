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
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from contextlib import ExitStack
from pathlib import Path

from src.common.statics import BufferFileDir, DataDir, ProgramID
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.common.utils.io_replay import FILE_CACHE_DIR_NAME, INCOMING_DIR_NAME, OUTGOING_DIR_NAME
from tests.end_to_end.common.e2e_settings import EXTENDED_PROCESS_SHUTDOWN_TIMEOUT_SECONDS, STANDALONE_SETUP_TIMEOUT_SECONDS
from tests.end_to_end.common.local_test_profiles import reserve_local_test_profiles
from tests.end_to_end.common.local_tor_router import LocalTorRouter
from tests.end_to_end.common.prepared_users import prepared_test_users
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import stop_worker


ROLES         = (ProgramID.TX, ProgramID.RP, ProgramID.RX)
OUTSIDE_BYTES = b'Unrelated data outside the TFC installation'


class TestStandaloneWipe(unittest.TestCase):
    """Wipe three independent role installations through the real launchers."""

    def test_transmitter_wipes_three_standalone_programs_and_each_reopens_fresh(self) -> None:
        """Verify each process stops, wipes its own stores, and relaunches into setup."""
        prepared = prepared_test_users()
        with (tempfile.TemporaryDirectory(prefix='tfc-standalone-wipe-') as directory,
              reserve_local_test_profiles(1) as profiles):
            root    = Path(directory).resolve()
            profile = profiles[0]
            router  = LocalTorRouter()
            self.addCleanup(router.close)
            wipe = root / 'before-wipe'
            wipe.mkdir()
            saved = self.prepare_installations(prepared / User.Alice, root, profile)
            with ExitStack() as workers:
                processes = self.launch_roles(workers, wipe, profile, router.port, 'wipe')
                self.wait_for_ready(wipe, processes)
                (wipe / 'wipe').touch()
                self.wait_for_exit(wipe, processes)

            for role in ROLES:
                with self.subTest(role=role):
                    working = root / role / f'.tfc{profile}'
                    self.assertTrue((wipe / f'{role}.wiped').is_file(), 'Launcher did not finish wiping')
                    self.assertFalse(any(path.exists() for path in saved[role]), 'Old role data survived wipe')
                    self.assertEqual((root / role / 'unrelated.txt').read_bytes(), OUTSIDE_BYTES)
                    if role is not ProgramID.RX:
                        self.assertFalse(working.exists(), 'Standalone wipe left the role installation')
            self.assertTrue((wipe / 'rx.poweroff').is_file(), 'Receiver did not request power-off after wiping')
            with router.lock:
                self.assertFalse(router.routes, 'Relay left an onion service published after wipe')

            fresh = root / 'after-wipe'
            fresh.mkdir()
            with ExitStack() as workers:
                processes = self.launch_roles(workers, fresh, profile, router.port, 'fresh')
                self.wait_for_exit(fresh, processes)
            for role in ROLES:
                self.assertTrue((fresh / f'{role}.fresh').is_file(), f'{role} did not reach fresh setup')

    @staticmethod
    def prepare_installations(source  : Path,
                              root    : Path,
                              profile : int,
                              ) -> dict[ProgramID, list[Path]]:
        """Copy each role's persisted data into its own disposable home."""
        saved: dict[ProgramID, list[Path]] = {}
        for role in ROLES:
            home      = root / role
            working   = home / f'.tfc{profile}'
            user_data = working / DataDir.USER_DATA
            user_data.mkdir(parents=True)
            (home / 'unrelated.txt').write_bytes(OUTSIDE_BYTES)
            for path in (source / DataDir.USER_DATA).iterdir():
                if path.is_file() and path.name.lstrip('.').startswith(f'{role}_'):
                    shutil.copy2(path, user_data / path.name)
            for cache in (OUTGOING_DIR_NAME, INCOMING_DIR_NAME, FILE_CACHE_DIR_NAME):
                if (source / cache / role).is_dir():
                    shutil.copytree(source / cache / role, working / cache / role)
            if role is ProgramID.RP:
                for buffer in (BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, BufferFileDir.RELAY_BUF_OUTGOING_FILES):
                    shutil.copytree(source / buffer, working / buffer)
            if role is ProgramID.RX:
                received = working / 'external_files' / 'received_files'
                received.mkdir(parents=True)
                (received / 'old-attachment.bin').write_bytes(b'Disposable received file')
            saved[role] = [path for path in working.rglob('*') if path.is_file()]
            if not saved[role]:
                raise AssertionError(f'Prepared installation had no stored data for {role}')
        return saved

    @staticmethod
    def launch_roles(workers     : ExitStack,
                     shared      : Path,
                     profile     : int,
                     router_port : int,
                     phase       : str,
                     ) -> dict[ProgramID, subprocess.Popen[str]]:
        """Start one process group per role with a separate disposable home."""
        processes: dict[ProgramID, subprocess.Popen[str]] = {}
        for role in ROLES:
            home = shared.parent / role
            env  = os.environ.copy()
            env['HOME']                = str(home)
            env['XDG_CONFIG_HOME']     = str(home / '.config')
            env['XDG_DATA_HOME']       = str(home / '.local' / 'share')
            env['XDG_CACHE_HOME']      = str(home / '.cache')
            env['TFC_E2E_EXT_BASE_DIR'] = str(home / f'.tfc{profile}' / 'external_files')
            env.pop(TFC_WORKING_DIR_ENV, None)
            with (shared / f'{role}.log').open('w') as log:
                process = subprocess.Popen(
                    [sys.executable, '-m', 'tests.end_to_end.wipe.standalone_wipe_worker',
                     role, str(shared), str(profile), str(router_port), phase],
                    cwd=Path(__file__).resolve().parents[3], env=env,
                    stdout=log, stderr=subprocess.STDOUT, text=True, start_new_session=True)
            workers.callback(stop_worker, process)
            processes[role] = process
        return processes

    def wait_for_ready(self, shared: Path, processes: dict[ProgramID, subprocess.Popen[str]]) -> None:
        """Wait for all three authenticated role backends to run before triggering wipe."""
        deadline = time.monotonic() + STANDALONE_SETUP_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            for role, process in processes.items():
                if process.poll() is not None:
                    self.fail(f'{role} exited before wipe:\n{self.worker_log(shared, role)}')
            if all((shared / f'{role}.ready').is_file() for role in ROLES):
                return
            time.sleep(0.1)
        self.fail('Standalone setup did not finish:\n' + '\n'.join(self.worker_log(shared, role) for role in ROLES))

    def wait_for_exit(self, shared: Path, processes: dict[ProgramID, subprocess.Popen[str]]) -> None:
        """Require each role to exit successfully without relying on cleanup to stop it."""
        deadline = time.monotonic() + EXTENDED_PROCESS_SHUTDOWN_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            statuses = {role: process.poll() for role, process in processes.items()}
            for role, status in statuses.items():
                if status is not None:
                    self.assertEqual(status, 0, self.worker_log(shared, role))
            if all(status is not None for status in statuses.values()):
                return
            time.sleep(0.1)
        self.fail('Standalone launchers did not exit:\n' + '\n'.join(self.worker_log(shared, role) for role in ROLES))

    @staticmethod
    def worker_log(shared: Path, program: ProgramID) -> str:
        """Include the last worker output when setup or shutdown fails."""
        return (shared / f'{program}.log').read_text()[-4000:]


if __name__ == '__main__':
    unittest.main()
