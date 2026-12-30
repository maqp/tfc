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
import sys

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

if TYPE_CHECKING:
    from PySide6.QtWidgets import QMainWindow


# Show E2E windows when the runner allows interactive tests.
SHOW_WINDOW: bool = False
E2E_INTERACTIVE_ENV = 'TFC_E2E_INTERACTIVE'

E2E_ERROR_LOG_PATH = Path('~/tfc-e2e-errors.txt')

RECEIVER_REFRESH_INTERVAL_MS = 150

# Budgets for complete setup attempts and multi-step journeys.
SETUP_TIMEOUT_SECONDS               = 10_800
STARTUP_TIMEOUT_SECONDS             = 2_400
WORKER_SESSION_TIMEOUT_SECONDS      = 14_280
KEY_EXCHANGE_WORKER_TIMEOUT_SECONDS = 10_680
MITM_SESSION_TIMEOUT_SECONDS        = 14_400
RELAY_BOOTSTRAP_TIMEOUT_SECONDS     = 600

# Individual controller actions and worker stages.
ACTION_TIMEOUT_SECONDS       = 600
STAGE_TIMEOUT_SECONDS        = 900
RESUME_LOGIN_TIMEOUT_SECONDS = 240

# Launcher setup, shutdown, and forced cleanup.
LAUNCH_TIMEOUT_SECONDS                    = 60
LOGGED_IN_LAUNCH_TIMEOUT_SECONDS          = 120
LAUNCH_SETUP_TIMEOUT_SECONDS              = 80
STANDALONE_SETUP_TIMEOUT_SECONDS          = 120
PROCESS_SHUTDOWN_TIMEOUT_SECONDS          = 60
EXTENDED_PROCESS_SHUTDOWN_TIMEOUT_SECONDS = 120
PROCESS_TERMINATION_TIMEOUT_SECONDS       = 20
WORKER_JOIN_TIMEOUT_SECONDS               = 10
WIPE_EXIT_TIMEOUT_SECONDS                 = 240

# GUI readiness and serial-device operations.
GUI_RENDER_TIMEOUT_SECONDS        = 6
GUI_LOCK_TIMEOUT_SECONDS          = 10
GUI_INACTIVITY_LOCK_MULTIPLIER    = 4
GUI_INACTIVITY_LOCK_SLACK_SECONDS = 20
GUI_UPDATE_TIMEOUT_SECONDS        = 30
GUI_DETAILS_TIMEOUT_SECONDS       = 40
GUI_UNLOCK_TIMEOUT_SECONDS        = 90
SERIAL_PORT_OPEN_TIMEOUT_SECONDS  = 20
SERIAL_READ_TIMEOUT_SECONDS       = 10

# Network requests, route changes, and delivery.
HTTP_REQUEST_TIMEOUT_SECONDS     = 20
HTTP_PROBE_TIMEOUT_SECONDS       = 10
NETWORK_STATE_TIMEOUT_SECONDS    = 60
NETWORK_RECOVERY_TIMEOUT_SECONDS = 90
REPEAT_REQUEST_TIMEOUT_SECONDS   = 20
DELIVERY_TIMEOUT_SECONDS         = 90
FILE_DELIVERY_TIMEOUT_SECONDS    = 60

# Key exchange, tool calls, and deliberate fault checkpoints.
PSK_ACCOUNT_TIMEOUT_SECONDS           = 900
PSK_SETUP_TIMEOUT_SECONDS             = 600
PSK_MESSAGE_TIMEOUT_SECONDS           = 900
PSK_IMPORT_REQUEST_RETRY_INTERVALS    = 4
PSK_WRITE_PAUSE_TIMEOUT_SECONDS       = 16
PSK_WRITE_CHECKPOINT_TIMEOUT_SECONDS  = 90
PDF_INSPECTION_TIMEOUT_SECONDS        = 20
PDF_IMPORT_TIMEOUT_SECONDS            = 60
DATABASE_CHECKPOINT_TIMEOUT_SECONDS   = 90
DATABASE_COMMIT_PAUSE_TIMEOUT_SECONDS = 120


def show_e2e_windows() -> bool:
    """Check whether the E2E runner requested visible windows."""
    return SHOW_WINDOW and os.environ.get(E2E_INTERACTIVE_ENV, '1') == '1'


def configure_qt_platform() -> None:
    """Apply visibility and the requested headless backend before Qt starts."""
    platform = os.environ.get('TFC_E2E_QT_PLATFORM', 'offscreen')
    if platform == 'minimal':
        # Native drag tests require an isolated screen even during interactive runs.
        # Their windows can exceed that screen, so keep drag coordinates unscaled.
        os.environ['QT_QPA_PLATFORM'] = platform
        os.environ['QT_ENABLE_HIGHDPI_SCALING'] = '0'
        os.environ.pop('QT_SCALE_FACTOR',         None)
        os.environ.pop('QT_SCREEN_SCALE_FACTORS', None)
    elif show_e2e_windows():
        # QtTest clicks do not supply Wayland's native input device for popup
        # grabs. Use X11/XWayland so visible menus survive event processing.
        if sys.platform == 'linux':
            os.environ['QT_QPA_PLATFORM'] = 'xcb'
        elif os.environ.get('QT_QPA_PLATFORM') == 'offscreen':
            os.environ.pop('QT_QPA_PLATFORM')
    else:
        os.environ['QT_QPA_PLATFORM'] = platform


def run_e2e_local_test_gui(on_window_ready: Callable[['QMainWindow'], None]) -> int:
    """Run the local GUI with faster Receiver refreshes for E2E journeys."""
    # The test controller imports these settings before configuring Qt.
    from src.gui.local_testing.local_testing import run_local_test_gui
    from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell

    with patch.object(ReceiverWindowShell, 'CONVERSATION_REFRESH_INTERVAL_MS', RECEIVER_REFRESH_INTERVAL_MS):
        return run_local_test_gui(on_window_ready=on_window_ready)
