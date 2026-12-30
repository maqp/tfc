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

import runpy
import subprocess
import sys

from collections.abc import Callable
from dataclasses import replace
from multiprocessing import active_children
from multiprocessing.process import BaseProcess
from pathlib import Path
from types import SimpleNamespace
from typing import Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsRelay, LaunchArgumentsTCB, process_arguments_relay
from src.common.statics import DataDir, ProgramID, ShellCommand
from src.common.types_custom import BoolLocalTest
from src.common.utils.io import get_working_dir
# noinspection PyProtectedMember
from src.common.utils.security import _shred_file, shred_databases
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from src.gui.relay.application_shell.window_shell import RelayMainWindow
from src.gui.relay.main_window.address_panel import RelayProfileTabBar
from src.gui.transmitter.application_shell.window_shell import TransmitterWindowShell
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.e2e_settings import configure_qt_platform
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record


ProgramWindow = TransmitterWindowShell | RelayMainWindow | ReceiverWindowShell

SAVED_PASSWORD = 'test-only-hybrid-alice-password'

LAUNCHERS = {ProgramID.TX: 'tfc-transmitter.py', ProgramID.RP: 'tfc-relay.py', ProgramID.RX: 'tfc-receiver.py'}
WINDOWS   = {ProgramID.TX: TransmitterWindowShell, ProgramID.RP: RelayMainWindow, ProgramID.RX: ReceiverWindowShell}


# noinspection PyProtectedMember
class StandaloneWipe:
    """Observe one real launcher and restrict its destructive operations to its test home."""

    def __init__(self,
                 program : ProgramID,
                 shared  : Path,
                 profile : str,
                 *,
                 fresh   : bool,
                 ) -> None:
        """Bind the expected home and retain worker handles across the Qt event loop."""
        self.program = program
        self.shared  = shared
        self.fresh   = fresh

        root         = shared.parent.resolve()
        expected     = root / program
        self.working = expected / f'.tfc{profile}'
        if (not root.name.startswith('tfc-standalone-wipe-') or Path.home().resolve() != expected
                or self.working.resolve() != self.working
                or Path(DataDir.EXT_BASE_DIR).resolve() != self.working / 'external_files'):
            raise AssertionError('Standalone wipe requires a private home and attachments directory')

        self.error: O[Exception] = None
        self.workers: tuple[BaseProcess, ...] = ()
        self.login_submitted = False

    def observe_event_loop(self, exec_gui: Callable[[], int]) -> int:
        """Drive the visible standalone window while its real Qt event loop runs."""
        windows = [window for window in QApplication.topLevelWidgets() if window.isVisible()]
        if len(windows) != 1:
            raise AssertionError('Expected one visible standalone window')
        widget = windows[0]
        if not isinstance(widget, (TransmitterWindowShell, RelayMainWindow, ReceiverWindowShell)):
            raise AssertionError('The visible window was not a TFC program')
        window: ProgramWindow = widget
        if not isinstance(window, WINDOWS[self.program]):
            raise AssertionError(f'Unexpected window launched for {self.program}')

        def tick() -> None:
            """Fail the worker if a GUI observation or user action raises."""
            try:
                if self.fresh:
                    self.observe_fresh(window)
                else:
                    self.observe_saved(window)
            except Exception as error:
                self.error = error
                timer.stop()
                QApplication.exit(1)

        timer = QTimer()
        timer.setInterval(100)
        timer.timeout.connect(tick)
        timer.start()
        result = exec_gui()
        timer.stop()
        if self.error is not None:
            raise self.error
        return result

    def observe_fresh(self, window: ProgramWindow) -> None:
        """Confirm the role presents its initial setup after the wipe."""
        if isinstance(window, RelayMainWindow):
            backend = window.backend
            if backend is None and not window.backend_starting:
                raise AssertionError('Fresh Relay did not start its backend')
            if backend is not None and (backend.profiles or backend.buffer_key is not None):
                raise AssertionError('Fresh Relay loaded an old profile or buffer key')
            if window._profile_tabs.count() != RelayProfileTabBar.PROFILE_START_INDEX:
                raise AssertionError('Fresh Relay still displayed a profile tab')
        else:
            page = window._login_page
            if (window.backend is not None or window._stack.currentWidget() is not page
                    or not page._password_confirm.isVisible()):
                raise AssertionError(f'{self.program} did not return to first-time password registration')
        if not window.isVisible() or window.grab().isNull():
            raise AssertionError(f'{self.program} did not paint its setup window')
        self.record('fresh')
        window.close()

    def observe_saved(self, window: ProgramWindow) -> None:
        """Unlock the saved endpoint or wait for setup and authenticate the requested wipe."""
        if isinstance(window, RelayMainWindow):
            dialog = window._onion_status_dialog
            if dialog is not None and dialog._confirmation_code.isVisible():
                publish(self.shared / 'relay-confirmation.json', {'code': dialog._confirmation_code.text()})
            relay = window.backend
            if relay is None or not relay.profile_online_status.get(relay.active_profile_address, False):
                return
        else:
            if not self.login_submitted:
                self.unlock_endpoint(window)
                return
            if isinstance(window, TransmitterWindowShell) and window._stack.currentWidget() is window._relay_setup_page:
                record = read_record(self.shared / 'relay-confirmation.json')
                if record is not None and not window._relay_setup_page._confirmation_code.text():
                    QTest.keyClicks(window._relay_setup_page._confirmation_code, record['code'])
                return
            if window._stack.currentWidget() is not window._conversation_page:
                return

        if not self.workers:
            backend = window.backend
            if backend is None or not backend.process_list or not all(p.is_alive() for p in backend.process_list):
                raise AssertionError(f'{self.program} did not have running workers before wipe')
            self.workers = tuple(backend.process_list)
            self.record('ready')
        if isinstance(window, TransmitterWindowShell) and (self.shared / 'wipe').exists():
            (self.shared / 'wipe').unlink()
            self.confirm_wipe(window)

    def unlock_endpoint(self, window: TransmitterWindowShell | ReceiverWindowShell) -> None:
        """Unlock the saved role using its genuine login form."""
        page = window._login_page
        if not page.isVisible() or page._password_confirm.isVisible():
            raise AssertionError(f'{self.program} did not load an existing login')
        QTest.keyClicks(page._password, SAVED_PASSWORD)
        QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
        self.login_submitted = True

    @staticmethod
    def confirm_wipe(window: TransmitterWindowShell) -> None:
        """Start the wipe through the Transmitter menu and master-password prompt."""
        page = window._conversation_page
        QTest.mouseClick(page.main_menu_button, Qt.MouseButton.LeftButton)
        menu = page._main_menu
        if not isinstance(menu, HamburgerMenu) or not menu.isVisible():
            raise AssertionError('Transmitter wipe menu did not open')
        QTest.mouseClick(menu.wipe_item, Qt.MouseButton.LeftButton)
        prompt = page._action_authentication_popover
        if prompt is None or not prompt.isVisible():
            raise AssertionError('Transmitter wipe did not request the master password')
        QTest.keyClicks(prompt.password_input, SAVED_PASSWORD)
        QTest.mouseClick(prompt.authenticate_button, Qt.MouseButton.LeftButton)

    def record(self, event: str) -> None:
        """Publish a role event only after its checks succeed."""
        (self.shared / f'{self.program}.{event}').touch()

    def guard_wipe(self, program: ProgramID) -> None:
        """Check the target and worker shutdown before invoking the real wipe."""
        if (self.fresh or program is not self.program or Path(get_working_dir()).resolve() != self.working
                or Path.cwd().resolve() != self.working or self.working.resolve() != self.working):
            raise AssertionError('Launcher tried to wipe data outside its test installation')
        if not self.workers or any(process.is_alive() for process in self.workers) or active_children():
            raise AssertionError(f'{program} started deleting data before stopping its workers')
        shred_databases(program)
        self.record('wiped')

    def guard_file(self, path: Path) -> bool:
        """Allow the real file shred only when the file resolves inside this role's tree."""
        if not path.resolve().is_relative_to(self.working):
            raise AssertionError('Wipe attempted to shred a file outside the test installation')
        return _shred_file(path)

    def intercept_poweroff(self, command: list[str], *, check: bool) -> subprocess.CompletedProcess[bytes]:
        """Record Receiver's real power-off request after its data has been removed."""
        if (self.program is not ProgramID.RX or command != ShellCommand.POWEROFF.split() or not check
                or not (self.shared / 'rx.wiped').is_file()):
            raise AssertionError('Unexpected or premature power-off request')
        self.record('poweroff')
        return subprocess.CompletedProcess(command, 0)


def receiver_gateway(arguments: LaunchArgumentsTCB) -> Gateway:
    """Use loopback sockets for native Receiver's gateway only."""
    return Gateway(replace(arguments, local_test=BoolLocalTest(True)))


def main(program     : ProgramID,
         shared      : Path,
         profile     : str,
         router_port : int,
         phase       : str,
         ) -> None:
    """Launch the real role script with a Qt observer and guarded storage boundaries."""
    configure_qt_platform()
    journey  = StandaloneWipe(program, shared, profile, fresh=phase == 'fresh')
    launcher = Path(__file__).resolve().parents[3] / LAUNCHERS[program]
    sys.argv = [str(launcher), '-p', profile]
    if program is not ProgramID.RX:
        sys.argv.append('-l')

    original_exec = QApplication.exec

    def observe_exec() -> int:
        """Preserve the real Qt event loop while the observer is installed."""
        return journey.observe_event_loop(original_exec)

    def relay_arguments() -> LaunchArgumentsRelay:
        """Route Relay over the same test network as the other local E2E journeys."""
        return replace(process_arguments_relay(), e2e_test_port_number=router_port)

    poweroff = SimpleNamespace(run=journey.intercept_poweroff)
    with (small_argon2_costs(),
          patch.object(QApplication, 'exec', new=staticmethod(observe_exec)),
          patch('src.common.utils.security._shred_file', new=journey.guard_file),
          patch('src.gui.transmitter.application_shell.transmitter_entrypoint.shred_databases', new=journey.guard_wipe),
          patch('src.gui.relay.application_shell.window_shell.shred_databases', new=journey.guard_wipe),
          patch('src.gui.receiver.application_shell.receiver_entrypoint.shred_databases', new=journey.guard_wipe),
          patch('src.gui.receiver.application_shell.receiver_entrypoint.subprocess', new=poweroff),
          patch('src.gui.relay.application_shell.window_shell.process_arguments_relay', new=relay_arguments),
          patch('src.gui.receiver.backend_and_state.process_runtime.Gateway', new=receiver_gateway)):
        runpy.run_path(str(launcher), run_name='__main__')


if __name__ == '__main__':
    main(ProgramID(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5])
