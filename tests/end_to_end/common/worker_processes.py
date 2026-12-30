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
import select
import signal
import subprocess
import sys

from pathlib import Path
from typing import TextIO

from tests.end_to_end.common.e2e_settings import PROCESS_TERMINATION_TIMEOUT_SECONDS


def launch_worker(arguments : list[str],
                  cwd       : Path,
                  env       : dict[str, str],
                  log       : TextIO,
                  ) -> subprocess.Popen[str]:
    """Start an isolated worker whose group is stopped if the controller exits."""
    controller_fd = os.pidfd_open(os.getpid())
    try:
        return subprocess.Popen(
            [sys.executable, '-m', 'tests.end_to_end.common.worker_processes', str(controller_fd), *arguments],
            cwd               = cwd,
            env               = env,
            stdout            = log,
            stderr            = subprocess.STDOUT,
            text              = True,
            start_new_session = True,
            pass_fds          = (controller_fd,))
    finally:
        os.close(controller_fd)


def _run_worker(controller_fd: int, arguments: list[str]) -> None:
    """Fork a watchdog before loading Qt and keep the worker's PID across exec."""
    worker_pid = os.getpid()
    worker_fd  = os.pidfd_open(worker_pid)
    if os.fork() == 0:
        # During teardown, keep watching until the worker exits or the controller disappears.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        exits = select.poll()
        exits.register(controller_fd, select.POLLIN)
        exits.register(worker_fd, select.POLLIN)
        try:
            exits.poll()
        finally:
            os.killpg(worker_pid, signal.SIGKILL)
    else:
        os.close(controller_fd)
        os.close(worker_fd)
        os.execv(sys.executable, [sys.executable, '-u', '-X', 'faulthandler', *arguments])


def stop_worker(process: subprocess.Popen[str]) -> None:
    """Stop one isolated worker group, including its Tor and backend children."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=PROCESS_TERMINATION_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=PROCESS_TERMINATION_TIMEOUT_SECONDS)


if __name__ == '__main__':
    _run_worker(int(sys.argv[1]), sys.argv[2:])
