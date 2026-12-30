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

import threading

from queue import Empty
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QMessageBox

from src.backend.relay.relay_program import RelayProgram
from src.common.exceptions import CriticalError, SerialInterfaceError
from src.common.statics import MonitorQueueSignal

if TYPE_CHECKING:
    from src.gui.common.serial_interface import SerialInterfaceMonitor
    from src.gui.relay.application_shell.window_shell import RelayMainWindow


class RelayStartupSignals(QObject):
    """Signals emitted by Relay backend startup outside the UI thread."""

    started       = Signal(object)
    failed        = Signal(str)
    serial_failed = Signal(str)


def _as_relay_window(runtime: 'RelayRuntimeMixin') -> 'RelayMainWindow':
    """Narrow the runtime mixin to its concrete Relay window host."""
    return cast('RelayMainWindow', cast(object, runtime))


class RelayRuntimeMixin:
    """Relay backend startup, polling, and shutdown logic."""

    _serial_monitor: 'SerialInterfaceMonitor'

    BACKEND_ACTIVATION_ERRORS = (CriticalError, OSError, RuntimeError, SystemExit, ValueError)

    def __init__(self) -> None:
        """Own Relay startup and shutdown state on the composed Qt window."""
        super().__init__()
        self._backend          : O[RelayProgram]        = None
        self._backend_starting : bool                   = False
        self._closing          : bool                   = False
        self._startup_signals  : O[RelayStartupSignals] = None

        self._wipe_requested: bool = False

    @property
    def wipe_requested(self) -> bool:
        """Return whether the Relay received a wipe command."""
        return self._wipe_requested

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Relay Backend Startup                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def start_backend(self) -> None:
        """Create and start the Relay runtime backend."""
        if self._closing or self._backend is not None or self._backend_starting:
            return

        # Retain Qt signals until the background creation thread reports its result.
        self._backend_starting = True
        self._serial_monitor.reset()
        startup_signals       = RelayStartupSignals()
        self._startup_signals = startup_signals
        startup_signals.started.connect(self._backend_started)
        startup_signals.failed.connect(self._backend_start_failed)
        startup_signals.serial_failed.connect(self._serial_monitor.show_error)

        # Keep blocking local-test socket setup outside Qt's event thread.
        thread = threading.Thread(target = self._create_backend_in_background,
                                  args   = (startup_signals,),
                                  daemon = True)
        thread.start()

    def _create_backend_in_background(self, signals: RelayStartupSignals) -> None:
        """Create Relay backend objects while local-test sockets are waiting."""
        try:
            backend = RelayProgram.create(_as_relay_window(self).launch_arguments)
        except self.BACKEND_ACTIVATION_ERRORS as error:
            if isinstance(error, SystemExit) and isinstance(error.__cause__, CriticalError):
                error = error.__cause__
            signals.failed.emit(str(error))
            if isinstance(error, SerialInterfaceError):
                signals.serial_failed.emit(str(error))
            return

        signals.started.emit(backend)

    def _backend_started(self, backend: RelayProgram) -> None:
        """Attach a created Relay backend to the UI and start worker processes."""
        window = _as_relay_window(self)

        # Discard a late startup result after the user has already closed the window.
        if self._closing:
            backend.stop_processes()
            self._backend_starting = False
            return

        # Start every worker before exposing this backend as authoritative GUI state.
        try:
            backend.start_processes()
            backend.check_processes()
        except self.BACKEND_ACTIVATION_ERRORS as error:
            window.report_backend_start_failure(str(error))
            backend.stop_processes()
            self._backend_starting = False
            return

        # Publish the backend only after every worker process has started successfully.
        window.activate_backend(backend)
        self._backend_starting = False

    def _backend_start_failed(self, message: str) -> None:
        """Report Relay backend startup failures."""
        self._backend_starting = False
        if self._closing:
            return

        _as_relay_window(self).report_backend_start_failure(message)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Relay Event Refresh                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _poll_backend(self) -> None:
        """Refresh Relay GUI state from worker process queues."""
        if self._closing or self._backend is None:
            return

        # Honor requested exit or wipe before treating worker exits as failures.
        self._poll_process_monitor()
        if self._closing:
            return

        backend = self._backend
        window  = _as_relay_window(self)

        try:
            backend.check_processes()
        except RuntimeError as error:
            window.stop_runtime_timers()
            self._serial_monitor.stop()
            self.stop_backend()
            try:
                QMessageBox.critical(window, 'Relay stopped',
                                     f'{error}\n\nRelay has stopped. Restart Relay to resume communication.')
            finally:
                window.close()
            return

        window.refresh_packet_tracking(backend)
        window.refresh_profile_state(backend)
        window.refresh_relay_content(backend)
        window.refresh_group_state(backend)

    def _poll_process_monitor(self) -> None:
        """Close the GUI when Relay worker processes receive exit or wipe."""
        if self._backend is None:
            return

        # Most polls have no exit or wipe request to read.
        try:
            command = self._backend.queues.to_process_monitor.get_nowait()
        except Empty:
            return

        if command in (MonitorQueueSignal.EXIT, MonitorQueueSignal.WIPE):
            if command is MonitorQueueSignal.WIPE:
                self._wipe_requested = True
            _as_relay_window(self).close()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Relay Shutdown                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def stop_backend(self) -> None:
        """Stop Relay worker processes while the window is closing."""
        self._closing = True
        if self._backend is not None:
            self._backend.stop_processes()
