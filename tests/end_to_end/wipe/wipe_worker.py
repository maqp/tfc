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
import shlex
import subprocess
import sys

from collections.abc import Callable, Sequence
from multiprocessing import active_children
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from src.common.statics import DataDir, ProgramID
from src.common.utils.io import get_working_dir
from src.common.utils.security import shred_databases
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from tests.end_to_end.common.functionality_worker import main
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import User


def run_guarded(side    : User,
                shared  : Path,
                working : Path,
                profile : int,
                port    : int
                ) -> int:
    """Mock power-off commands and reject any wipe outside the test directory."""
    root   = shared.parent.resolve()
    target = working.resolve()
    if (not root.name.startswith('tfc-functionality-')
            or not target.is_relative_to(root)
            or target == root
            or target.is_relative_to(Path.home().resolve())):
        raise AssertionError('Wipe worker was not given an isolated temporary installation')

    mock_commands = root / 'mock-poweroff-bin'
    mock_commands.mkdir(exist_ok=True)
    for command_name in ('systemctl', 'poweroff', 'shutdown', 'halt', 'reboot'):
        mock = mock_commands / command_name
        mock.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        mock.chmod(0o700)

    real_run   : Callable[..., subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]] = subprocess.run
    real_popen : Callable[..., subprocess.Popen[str] | subprocess.Popen[bytes]]                       = subprocess.Popen

    # Keep interception of this deprecated API: callers can still use it to power off the host.
    real_system = os.system

    def is_poweroff(invocation: str | os.PathLike[str] | Sequence[str | os.PathLike[str]]) -> bool:
        """Recognize power-off commands in string and argument-vector forms."""
        parts: Sequence[str | os.PathLike[str]]
        if isinstance(invocation, (str, os.PathLike)):
            parts = [invocation]
        else:
            parts = invocation

        args = [token for part in parts for token in shlex.split(str(part))]
        if not args:
            return False
        return any(Path(token).name in ('systemctl', 'poweroff', 'shutdown', 'halt', 'reboot')
                   for arg in args for token in shlex.split(arg))

    def record_poweroff() -> None:
        """Record that the worker intercepted a shutdown attempt."""
        publish(shared / f'{side}.poweroff_mocked.json', {'mocked': 'true'})

    def safe_run(
            invocation : str | os.PathLike[str] | Sequence[str | os.PathLike[str]],
            *args      : object,
            **kwargs   : object,
            ) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
        """Return success for power-off commands and delegate all others."""
        if is_poweroff(invocation):
            record_poweroff()
            return subprocess.CompletedProcess[bytes](invocation, 0)
        return real_run(invocation, *args, **kwargs)

    def safe_popen(
            invocation : str | os.PathLike[str] | Sequence[str | os.PathLike[str]],
            *args      : object,
            **kwargs   : object,
            ) -> subprocess.Popen[str] | subprocess.Popen[bytes]:
        """Replace a launched power-off process with a successful mock."""
        if is_poweroff(invocation):
            record_poweroff()
            return real_popen(['/bin/true'])
        blocked = target / DataDir.USER_DATA / '.rx_00_wipe_blocked'
        if invocation == ['shred', '-n', '3', '-z', '-u', str(blocked)] and (shared / f'{side}.block_wipe').is_file():
            publish(shared / f'{side}.wipe_blocked.json', {'path': str(blocked)})
            raise PermissionError(f'Test blocked deletion of {blocked}')
        return real_popen(invocation, *args, **kwargs)

    def safe_system(invocation: str) -> int:
        """Intercept shell-based shutdown attempts before they reach the host."""
        if is_poweroff(invocation):
            record_poweroff()
            return 0
        return real_system(invocation)

    def guarded_shred(program: ProgramID) -> None:
        """Allow both endpoint wipes inside this test root and record full deletion."""
        configured = Path(get_working_dir()).resolve()
        received   = Path(DataDir.RECEIVED_FILES).resolve()
        if (configured != target or not received.is_relative_to(target)
                or program not in (ProgramID.RX, ProgramID.TX)):
            raise AssertionError('Wipe tried to remove data outside the test installation')
        if program is ProgramID.RX:
            for widget in QApplication.allWidgets():
                if isinstance(widget, ReceiverWindowShell):
                    backend = widget.backend
                    if backend is not None and any(process.is_alive() for process in backend.process_list):
                        raise AssertionError('Receiver wipe began before its workers stopped')
        if program is ProgramID.TX and active_children():
            raise AssertionError('Installation wipe began before all local-test workers stopped')
        shred_databases(program)
        if program is ProgramID.RX:
            publish(shared / f'{side}.receiver_wiped.json', {'workers_stopped_before_deletion': 'true'})
        if program is ProgramID.TX:
            if target.exists():
                raise AssertionError('Wipe did not remove the isolated installation')
            publish(shared / f'{side}.wipe_deleted.json', {'working': str(target)})

    safe_path = f'{mock_commands}{os.pathsep}{os.environ.get("PATH", "")}'
    with patch.dict(os.environ, {'PATH': safe_path}), \
         patch('subprocess.run', side_effect=safe_run) as run_mock, \
         patch('subprocess.Popen', side_effect=safe_popen) as popen_mock, \
         patch('os.system', side_effect=safe_system) as system_mock, \
         patch('src.gui.receiver.application_shell.window_shell.shred_databases', side_effect=guarded_shred), \
         patch('src.gui.local_testing.local_testing.shred_databases', side_effect=guarded_shred):
        # Exercise the installed mocks before any application or backend can start.
        if not is_poweroff('/bin/sh -c "systemctl poweroff"'):
            raise AssertionError('Shell shutdown recognition failed before mock verification')
        subprocess.run(['systemctl', 'poweroff'], check=True)
        subprocess.Popen(['/sbin/shutdown', '-h', 'now']).wait()
        # Verify the deprecated shell API is mocked too, before starting any application.
        os.system('/bin/sh -c "systemctl poweroff"')
        run_mock.assert_called_once()
        popen_mock.assert_called_once()
        system_mock.assert_called_once()
        (shared / f'{side}.poweroff_mocked.json').unlink()
        publish(shared / f'{side}.wipe_guard_ready.json', {'shutdown_mocked': 'true', 'working': str(target)})
        return main(side, shared, working, profile, port)


if __name__ == '__main__':
    sys.exit(run_guarded(User(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]),
                         int(sys.argv[4]), int(sys.argv[5])))
