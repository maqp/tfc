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

import multiprocessing
import sys

from collections.abc import Iterable
from dataclasses import replace
from functools import partial
from multiprocessing.managers import SyncManager
from multiprocessing.process import BaseProcess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Callable, cast, Optional as O, TypeAlias

from PySide6.QtCore import Qt, QTimer, SignalInstance
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication, QMainWindow, QSplitter, QVBoxLayout, QWidget

from src.common.launch_args import (
    LaunchArgumentsLocalTest,
    LaunchArgumentsRelay,
    LaunchArgumentsTCB,
    process_arguments_local_test,
)
from src.common.gateway.local_test import LocalTestDiodeLink
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.process import configure_multiprocessing_start_method
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolLocalTest, BoolQubes, BoolTestRun, IntLocalTestProfile
from src.common.utils.io import setup_working_dir
from src.common.utils.security import shred_databases
from src.gui.cli import print_terminal_banner
from src.gui.common.launch_test import run_launch_test
from src.gui.common.serial_interface import SerialInterfaceDialog
from src.gui.common.theme.colors import CONTROL_BORDER
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.dialogs import show_modeless_dialog
from src.gui.common.widgets.icons import application_icon, configure_application_identity
from src.gui.local_testing.data_diode_sim import (
    DataDiodePanel,
    DataDiodeSimulatorSettings,
    DIODE_COLUMN_WIDTH,
    diode_endpoints,
    diode_orientation_map,
    load_diode_settings,
    save_diode_settings,
)
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from src.gui.relay.application_shell.window_shell import RelayMainWindow
from src.gui.transmitter.application_shell.window_shell import TransmitterWindowShell


LocalTestProgram: TypeAlias = ReceiverWindowShell | RelayMainWindow | TransmitterWindowShell


def local_test_window_title(user: str) -> str:
    """Return the local-test wrapper window title."""
    title = 'TFC - Local Testing Mode'
    return f'{title} ({user})' if user else title


class LocalTestMainWindow(QMainWindow):
    """Manage program windows and shared runtime for GUI local testing."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, launch_arguments: LaunchArgumentsLocalTest) -> None:
        """Create the local-test window and embedded program panes."""
        super().__init__()
        local_test_profile = launch_arguments.local_test_profile
        use_data_diodes    = bool(launch_arguments.data_diode_sockets)
        mirrored_layout    = int(local_test_profile) % 2 == 0

        self.setWindowTitle(local_test_window_title(launch_arguments.local_test_user))
        self.setWindowIcon(application_icon())

        self._diode_panels      : list[DataDiodePanel]          = []
        self._diode_settings                                    = {} if use_data_diodes else load_diode_settings()
        self._diode_splitter    : O[QSplitter]                  = None
        self._closing           : bool                          = False
        self._shutdown_complete : bool                          = False
        self._diode_manager     : O[SyncManager]                = None
        self._diode_directory   : O[TemporaryDirectory[str]]    = None
        self._diode_links       : dict[str, LocalTestDiodeLink] = {}
        if use_data_diodes:
            diode_manager   = multiprocessing.Manager()
            diode_directory = TemporaryDirectory(prefix='tfc-diodes-')

            self._diode_manager   = diode_manager
            self._diode_directory = diode_directory
            for key in ('source_to_relay', 'relay_to_destination'):
                directory = Path(diode_directory.name) / key
                directory.mkdir()
                interfaces = diode_manager.list([SerialInterfaceSettings('/dev/ttyUSB0', '', True)])
                self._diode_links[key] = LocalTestDiodeLink(str(directory), interfaces)

        source_link      = self._diode_links.get('source_to_relay')
        destination_link = self._diode_links.get('relay_to_destination')
        self.receiver    = ReceiverWindowShell(replace(_receiver_args(launch_arguments), local_test_input=destination_link))
        self.transmitter = TransmitterWindowShell(replace(_transmitter_args(launch_arguments), local_test_output=source_link))
        self.relay       = RelayMainWindow(replace(_relay_args(launch_arguments),
                                                  local_test_input=source_link, local_test_output=destination_link))
        self.transmitter.exit_delivery_completed.connect(self.close)

        central = QWidget()
        layout  = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self._root_splitter = QSplitter(Qt.Orientation.Horizontal)
        self._left_splitter = QSplitter(Qt.Orientation.Vertical)
        self._root_splitter.setObjectName('localTestRootSplitter')
        self._left_splitter.setObjectName('localTestLeftSplitter')
        self._root_splitter.setHandleWidth(1)
        self._left_splitter.setHandleWidth(1)
        self._root_splitter.setStyleSheet(
            'QSplitter#localTestRootSplitter::handle, '
            'QSplitter#localTestLeftSplitter::handle, '
            'QSplitter#localTestDiodeSplitter::handle {'
            f'background: {CONTROL_BORDER};'
            '}'
        )

        self._left_splitter.addWidget(self.receiver)
        self._left_splitter.addWidget(self.transmitter)
        self._left_splitter.setChildrenCollapsible(False)
        self._left_splitter.setStretchFactor(0, 1)
        self._left_splitter.setStretchFactor(1, 1)

        if use_data_diodes:
            diode_splitter       = self._create_diode_splitter(local_test_profile, mirrored_layout)
            self._diode_splitter = diode_splitter
            self._left_splitter.splitterMoved.connect(self._sync_diode_from_left)
            splitter_moved_attribute: object = diode_splitter.splitterMoved
            splitter_moved                   = cast(SignalInstance, splitter_moved_attribute)
            splitter_moved.connect(self._sync_left_from_diode)

        if self._diode_splitter is not None:
            if mirrored_layout:
                self._root_splitter.addWidget(self.relay)
                self._root_splitter.addWidget(self._diode_splitter)
                self._root_splitter.addWidget(self._left_splitter)
            else:
                self._root_splitter.addWidget(self._left_splitter)
                self._root_splitter.addWidget(self._diode_splitter)
                self._root_splitter.addWidget(self.relay)
        elif mirrored_layout:
            self._root_splitter.addWidget(self.relay)
            self._root_splitter.addWidget(self._left_splitter)
        else:
            self._root_splitter.addWidget(self._left_splitter)
            self._root_splitter.addWidget(self.relay)

        self._root_splitter.setChildrenCollapsible(False)
        self._root_splitter.setStretchFactor(0, 1)

        if self._diode_splitter is not None:
            self._root_splitter.setStretchFactor(1, 0)
            self._root_splitter.setStretchFactor(2, 1)
        else:
            self._root_splitter.setStretchFactor(1, 1)

        layout.addWidget(self._root_splitter)
        self.setCentralWidget(central)

        self._program_liveness_timer = QTimer(self)
        self._program_liveness_timer.setInterval(250)
        self._program_liveness_timer.timeout.connect(self._close_when_programs_exit)
        self._program_liveness_timer.start()

        QTimer.singleShot(0, self, self._apply_initial_layout)
        if not launch_arguments.launch_test:
            QTimer.singleShot(0, self.relay, self.relay.start_backend)

    def _create_diode_splitter(self,
                               local_test_profile : IntLocalTestProfile,
                               mirrored_layout    : bool,
                               ) -> QSplitter:
        """Create the narrow simulator column between local-test program panes."""
        diode_splitter = QSplitter(Qt.Orientation.Vertical)
        diode_splitter.setObjectName('localTestDiodeSplitter')
        diode_splitter.setHandleWidth(1)
        diode_splitter.setFixedWidth(DIODE_COLUMN_WIDTH)
        diode_splitter.setChildrenCollapsible(False)
        diode_splitter.setStyleSheet(f'QSplitter#localTestDiodeSplitter::handle {{ background: {CONTROL_BORDER}; }}')

        top_panel    = self._create_diode_panel('relay_to_destination', 'Relay to Receiver', local_test_profile, mirrored_layout)
        bottom_panel = self._create_diode_panel('source_to_relay', 'Transmitter to Relay', local_test_profile, mirrored_layout)
        diode_splitter.addWidget(top_panel)
        diode_splitter.addWidget(bottom_panel)
        diode_splitter.setStretchFactor(0, 1)
        diode_splitter.setStretchFactor(1, 1)
        return diode_splitter

    def _create_diode_panel(self,
                            key                : str,
                            title              : str,
                            local_test_profile : IntLocalTestProfile,
                            mirrored_layout    : bool,
                            ) -> DataDiodePanel:
        """Create one simulator panel for the configured profile sockets."""
        orientations = diode_orientation_map(mirrored_layout)
        endpoints    = diode_endpoints(local_test_profile)

        input_socket, output_socket = endpoints[key]
        local_link = self._diode_links.get(key)

        settings = self._diode_settings.setdefault(key, DataDiodeSimulatorSettings())
        panel    = DataDiodePanel(key,
                                  title,
                                  orientations[key],
                                  input_socket,
                                  output_socket,
                                  settings,
                                  self._update_diode_settings,
                                  local_link=local_link)

        self._diode_panels.append(panel)
        return panel

    def _update_diode_settings(self, key: str, settings: DataDiodeSimulatorSettings) -> None:
        """Store updated simulator settings."""
        self._diode_settings[key] = settings
        if not self._diode_links:
            save_diode_settings(self._diode_settings)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def show_program_windows(self) -> None:
        """Show independent program windows while retaining shared runtime cleanup."""
        for program in (self.transmitter, self.relay, self.receiver):
            program.setParent(None)
            program.setWindowFlag(Qt.WindowType.Window, True)
            program.setScreen(self.screen())
            program.resize(1120, 720)
            program.show()

    def _sync_diode_from_left(self, *_args: object) -> None:
        """Keep the simulator row split aligned with Receiver/Transmitter panes."""
        # Connected only when the simulator splitter has been constructed.
        cast(QSplitter, self._diode_splitter).setSizes(self._left_splitter.sizes())

    def _sync_left_from_diode(self, *_args: object) -> None:
        """Keep Receiver/Transmitter panes aligned when the simulator split is moved."""
        self._left_splitter.setSizes(cast(QSplitter, self._diode_splitter).sizes())

    def _apply_initial_layout(self) -> None:
        """Split the local-test window into equal panes after show."""
        root_width  = max(2, self._root_splitter.width())
        left_height = max(2, self._left_splitter.height())

        if self._diode_splitter is not None:
            remaining_width = max(2, root_width - DIODE_COLUMN_WIDTH)
            first_width     = remaining_width // 2
            self._root_splitter.setSizes([first_width, DIODE_COLUMN_WIDTH, remaining_width - first_width])
        else:
            self._root_splitter.setSizes([root_width // 2, root_width - root_width // 2])

        vertical_sizes = [left_height // 2, left_height - left_height // 2]
        self._left_splitter.setSizes(vertical_sizes)
        if self._diode_splitter is not None:
            self._diode_splitter.setSizes(vertical_sizes)

    def _close_when_programs_exit(self) -> None:
        """Refresh mock diode selections and close after all programs exit."""
        senders: tuple[LocalTestProgram, ...] = (self.relay, self.transmitter)
        for panel, sender in zip(self._diode_panels, senders):
            if self._diode_links:
                try:
                    panel.refresh_local_diodes()
                except (EOFError, OSError) as error:
                    self._program_liveness_timer.stop()
                    message = (f'Local diode configuration connection failed: {error}\n'
                               'Local testing will close when this warning is dismissed.')
                    dialog = SerialInterfaceDialog(self, message)
                    dialog.finished.connect(self.close)
                    show_modeless_dialog(self, dialog)
                    return
                continue
            backend = sender.backend
            if backend is not None:
                panel.set_interfaces(backend.gateway.settings.serial_interfaces)

        if any(self._program_is_alive(program) for program in (self.transmitter, self.receiver, self.relay)):
            return

        self._program_liveness_timer.stop()
        self.close()

    @staticmethod
    def _program_is_alive(program: LocalTestProgram) -> bool:
        """Return True while an embedded program widget or worker process is alive."""
        backend = program.backend
        if backend is None:
            return program.isVisible() or program.backend_starting

        return any(process.is_alive() for process in backend.process_list)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Close embedded program panes and their worker processes."""
        if self._closing:
            event.accept()
            return

        self._closing = True
        self.shutdown_runtime()
        event.accept()
        application = cast(QApplication, QApplication.instance())
        QTimer.singleShot(0, application, application.quit)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Backend connection / shutdown                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def shutdown_runtime(self) -> None:
        """Stop all embedded local-test runtime state owned by the wrapper."""
        if self._shutdown_complete:
            return

        self._shutdown_complete = True
        self._closing           = True
        self._program_liveness_timer.stop()
        for program in (self.transmitter, self.receiver, self.relay):
            close_accepted = False
            try:
                close_accepted = program.close()
            except (Exception, KeyboardInterrupt):
                pass
            try:
                if not close_accepted:
                    self._force_close_program(program)
                else:
                    self._stop_program_backend(program)
            except (Exception, KeyboardInterrupt):
                pass

        for panel in self._diode_panels:
            try:
                panel.stop()
            except (Exception, KeyboardInterrupt):
                pass

        if self._diode_manager is not None:
            self._diode_manager.shutdown()
        if self._diode_directory is not None:
            self._diode_directory.cleanup()

        self.terminate_active_children()
        if self.transmitter.wipe_requested:
            shred_databases(ProgramID.RX)
            shred_databases(ProgramID.TX)

    @staticmethod
    def _force_close_program(program: LocalTestProgram) -> None:
        """Stop an embedded program that ignored close because it was mid-shutdown."""
        program.stop_runtime_timers()

        LocalTestMainWindow._stop_program_backend(program)
        program.hide()

    @staticmethod
    def _stop_program_backend(program: LocalTestProgram) -> None:
        """Stop and harden cleanup for one embedded program backend."""
        backend = program.backend
        if backend is not None:
            try:
                backend.stop_processes()
            except (Exception, KeyboardInterrupt):
                pass

            LocalTestMainWindow._terminate_process_list(backend.process_list)

    @staticmethod
    def _terminate_process_list(processes: Iterable[BaseProcess]) -> None:
        """Terminate, then kill if needed, multiprocessing children."""
        process_list = list(processes)

        for process in process_list:
            try:
                if process.pid is not None and process.is_alive():
                    process.terminate()
            except (Exception, KeyboardInterrupt):
                pass

        for process in process_list:
            try:
                if process.pid is not None:
                    process.join(timeout=0.5)
            except (Exception, KeyboardInterrupt):
                pass

        for process in process_list:
            try:
                if process.pid is not None and process.is_alive():
                    process.kill()
            except (Exception, KeyboardInterrupt):
                pass

        for process in process_list:
            try:
                if process.pid is not None:
                    process.join(timeout=0.5)
            except (Exception, KeyboardInterrupt):
                pass

    @classmethod
    def terminate_active_children(cls) -> None:
        """Reap active children, including any published during an earlier cleanup pass."""
        for _attempt in range(3):
            try:
                active_children = multiprocessing.active_children()
            except (Exception, KeyboardInterrupt):
                continue
            if not active_children:
                return
            cls._terminate_process_list(active_children)


def _transmitter_args(launch_arguments: LaunchArgumentsLocalTest) -> LaunchArgumentsTCB:
    """Return local-test launch arguments for Transmitter Program."""
    return LaunchArgumentsTCB(program_name       = ProgramName.TRANSMITTER,
                              program_id         = ProgramID.TX,
                              local_test         = BoolLocalTest(True),
                              data_diode_sockets = launch_arguments.data_diode_sockets,
                              qubes              = BoolQubes(False),
                              test_run           = BoolTestRun(False),
                              local_test_profile = launch_arguments.local_test_profile)


def _receiver_args(launch_arguments: LaunchArgumentsLocalTest) -> LaunchArgumentsTCB:
    """Return local-test launch arguments for Receiver Program."""
    return LaunchArgumentsTCB(program_name       = ProgramName.RECEIVER,
                              program_id         = ProgramID.RX,
                              local_test         = BoolLocalTest(True),
                              data_diode_sockets = launch_arguments.data_diode_sockets,
                              qubes              = BoolQubes(False),
                              test_run           = BoolTestRun(False),
                              local_test_profile = launch_arguments.local_test_profile)


def _relay_args(launch_arguments: LaunchArgumentsLocalTest) -> LaunchArgumentsRelay:
    """Return local-test launch arguments for Relay Program."""
    return LaunchArgumentsRelay(local_test           = BoolLocalTest(True),
                                data_diode_sockets   = launch_arguments.data_diode_sockets,
                                qubes                = BoolQubes(False),
                                test_run             = BoolTestRun(False),
                                local_test_profile   = launch_arguments.local_test_profile,
                                e2e_test_port_number = launch_arguments.e2e_test_port_number)


def run_local_test_gui(on_window_ready: O[Callable[[QMainWindow], None]] = None) -> int:
    """Run local-test GUIs together or in separate program windows."""
    launch_arguments = process_arguments_local_test()
    setup_working_dir(launch_arguments.local_test_profile)
    configure_multiprocessing_start_method()
    print_terminal_banner()

    app = cast(QApplication, QApplication.instance() or QApplication([sys.argv[0]]))
    configure_application_identity(app, 'tfc-local-test', 'tfc-dev')
    apply_dark_theme(app)

    window       = LocalTestMainWindow(launch_arguments)
    show_windows = window.show_program_windows if launch_arguments.separate_windows else window.showMaximized
    if launch_arguments.launch_test:
        show_windows()
        return run_launch_test(app, window)

    def finalize_local_test_runtime() -> None:
        """Clean up the UI once and always stop any remaining child processes."""
        try:
            window.shutdown_runtime()
        except (Exception, KeyboardInterrupt):
            pass
        finally:
            LocalTestMainWindow.terminate_active_children()

    app.aboutToQuit.connect(finalize_local_test_runtime)
    show_windows()
    if on_window_ready is not None:
        QTimer.singleShot(0, window, partial(on_window_ready, window))

    try:
        return app.exec()
    finally:
        finalize_local_test_runtime()
        app.aboutToQuit.disconnect(finalize_local_test_runtime)
