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

import subprocess
import sys

from PySide6.QtWidgets import QApplication

from src.common.launch_args import LaunchArgumentsTCB, process_arguments_tcb
from src.common.process import configure_multiprocessing_start_method
from src.common.statics import ProgramID, ShellCommand
from src.common.utils.io import setup_working_dir
from src.common.utils.security import shred_databases
from src.gui.common.launch_test import run_launch_test
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.icons import configure_application_identity
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def process_receiver_arguments() -> LaunchArgumentsTCB:
    """Parse launch arguments with the fixed Receiver identity."""
    return process_arguments_tcb(ProgramID.RX)


def run_receiver_program() -> int:
    """Run the Receiver Program GUI."""
    launch_arguments = process_receiver_arguments()
    setup_working_dir(launch_arguments.local_test_profile)
    configure_multiprocessing_start_method()

    app = QApplication([sys.argv[0]])
    configure_application_identity(app, 'tfc-receiver-qubes' if launch_arguments.qubes else 'tfc-receiver')
    apply_dark_theme(app)

    window = ReceiverWindowShell(launch_arguments)
    window.show()
    if launch_arguments.launch_test:
        return run_launch_test(app, window)

    wipe_requested = False

    def record_wipe_request() -> None:
        """Retain confirmed wipe intent before Qt releases the closed window."""
        nonlocal wipe_requested
        wipe_requested = window.wipe_requested

    app.aboutToQuit.connect(record_wipe_request)
    try:
        exit_code = app.exec()
    finally:
        app.aboutToQuit.disconnect(record_wipe_request)

    # The window has stopped its workers before the application quits.
    if wipe_requested:
        # noinspection unreachable-code
        backend = window.backend
        if backend is not None and any(process.is_alive() for process in backend.process_list):
            raise RuntimeError('Wipe failed: Receiver workers are still running.')
        shred_databases(ProgramID.RX)
        if not launch_arguments.local_test:
            subprocess.run(ShellCommand.POWEROFF.split(), check=True)

    return exit_code
