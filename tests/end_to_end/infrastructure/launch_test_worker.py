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
import runpy
import sys
import time

from dataclasses import replace
from multiprocessing.process import BaseProcess
from pathlib import Path
from typing import cast, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QAbstractButton, QApplication, QMessageBox

from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsRelay, process_arguments_local_test, process_arguments_relay
from src.common.types_custom import BoolLocalTest
from src.gui.local_testing.local_testing import LocalTestMainWindow, run_local_test_gui
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from src.gui.relay.application_shell.window_shell import RelayMainWindow
from src.gui.transmitter.application_shell.window_shell import TransmitterWindowShell
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.e2e_settings import LAUNCH_SETUP_TIMEOUT_SECONDS, configure_qt_platform
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney
from tests.end_to_end.common.statics import User


# noinspection PyProtectedMember
def check_login_window(window: TransmitterWindowShell | ReceiverWindowShell) -> None:
    """Require a painted login page without an authenticated backend."""
    if (window.backend is not None or not window._login_page.isVisible()
            or window._stack.currentWidget() is not window._login_page):
        raise AssertionError('Launch test left the initial login page or started an endpoint backend')
    if window.grab().isNull():
        raise AssertionError('The visible login page could not be painted')


def check_relay_window(window: RelayMainWindow) -> None:
    """Require a painted Relay pane without a running or starting Tor backend."""
    if not window.isVisible() or window.backend is not None or window.backend_starting:
        raise AssertionError('Relay was hidden or started its backend during the launch test')
    if window.grab().isNull():
        raise AssertionError('The visible Relay pane could not be painted')


def observe_windows(program: str) -> None:
    """Check the real launcher windows after their initial Qt events have run."""
    windows = [window for window in QApplication.topLevelWidgets() if window.isVisible()]
    if program == 'local-test-separate-windows':
        by_title    = {window.windowTitle(): window for window in windows}
        transmitter = by_title.get('TFC - Transmitter')
        receiver    = by_title.get('TFC - Receiver')
        relay       = by_title.get('TFC - Relay')
        if (len(windows) != 3 or not isinstance(transmitter, TransmitterWindowShell)
                or not isinstance(receiver, ReceiverWindowShell) or not isinstance(relay, RelayMainWindow)):
            raise AssertionError(f'Expected three separate program windows, saw {list(by_title)}')
        check_login_window(transmitter)
        check_login_window(receiver)
        check_relay_window(relay)
    elif len(windows) != 1:
        raise AssertionError('Launch test did not show exactly one application window')
    else:
        window = windows[0]
        if program == 'local-test' and isinstance(window, LocalTestMainWindow):
            check_login_window(window.transmitter)
            check_login_window(window.receiver)
            check_relay_window(window.relay)
        elif program == 'transmitter' and isinstance(window, TransmitterWindowShell):
            check_login_window(window)
        elif program == 'receiver' and isinstance(window, ReceiverWindowShell):
            check_login_window(window)
        elif program == 'relay' and isinstance(window, RelayMainWindow):
            check_relay_window(window)
        else:
            raise AssertionError(f'The {program} launcher showed an unexpected application window')
    print('Launch-test windows painted without login or backend startup', flush=True)


# noinspection PyProtectedMember
class SeparateWindowsJourney(HybridJourney):
    """Complete local setup and close the three program windows through Qt."""

    window: LocalTestMainWindow

    def __init__(self, shared: Path) -> None:
        """Set a deadline for first-time setup and retain the workers seen before closing."""
        super().__init__(User.Alice, shared, time.monotonic() + LAUNCH_SETUP_TIMEOUT_SECONDS)
        self.workers: list[BaseProcess] = []

    def exchange_addresses(self) -> None:
        """Wait for the conversation screens after setup."""
        tx = self.window.transmitter
        rx = self.window.receiver

        def conversations_open() -> bool:
            """Wait for both endpoints to accept the local key and leave setup."""
            return (tx._stack.currentWidget() is tx._conversation_page
                    and rx._stack.currentWidget() is rx._conversation_page)

        self.wait('both conversation screens after local-key setup', conversations_open, self.close_program_windows)

    def close_program_windows(self) -> None:
        """Close each standalone window after observing its running workers."""
        programs = (self.window.transmitter, self.window.receiver, self.window.relay)
        for program in programs:
            backend = program.backend
            if not program.isWindow() or not program.isVisible():
                raise AssertionError(f'{program.windowTitle()} was not open as a separate window')
            if (backend is None or not backend.process_list
                    or not all(process.is_alive() for process in backend.process_list)):
                raise AssertionError(f'{program.windowTitle()} did not have a running backend before closing')
            self.workers.extend(backend.process_list)

        for program in programs:
            if not program.isVisible():
                raise AssertionError(f'{program.windowTitle()} closed before its window was closed individually')
            if not program.close() or program.isVisible():
                raise AssertionError(f'{program.windowTitle()} did not close')
        self.done = True


def observe_separate_windows_shutdown(launcher    : Path,
                                      profile     : str,
                                      router_port : int,
                                      ) -> None:
    """Open the separate-window layout with real workers and the loopback Relay router."""
    sys.argv  = [str(launcher), '--separate-windows', '-p', profile]
    arguments = replace(process_arguments_local_test(), e2e_test_port_number=router_port)

    journey = SeparateWindowsJourney(Path.home())

    with (small_argon2_costs(),
          patch('src.gui.local_testing.local_testing.process_arguments_local_test', return_value=arguments)):
        exit_code = run_local_test_gui(on_window_ready=journey.ready)

    if journey.error is not None:
        raise AssertionError(f'Local testing failed during {journey.stage}') from journey.error
    if exit_code != 0 or not journey.done:
        raise AssertionError(f'Local testing exited with status {exit_code} during {journey.stage}')
    if any(process.is_alive() for process in journey.workers) or multiprocessing.active_children():
        raise AssertionError('Local testing left workers running after all three windows closed')
    print('Transmitter, Receiver, and Relay closed with all workers stopped', flush=True)


def observe_relay_contact_requests(launcher    : Path,
                                   profile     : str,
                                   router_port : int,
                                   ) -> None:
    """Run the desktop Launch-Test and check both cards over the loopback transport."""
    sys.argv = [str(launcher), '-t', '-p', profile]
    original_exec = QApplication.exec

    def loopback_arguments() -> LaunchArgumentsRelay:
        """Route the real Relay clients to the test router instead of Tor."""
        arguments = process_arguments_relay()
        return replace(arguments, local_test=BoolLocalTest(True), e2e_test_port_number=router_port)

    def observed_event_loop() -> int:
        """Observe the two cards and close Relay through its normal shutdown path."""
        window = next(widget for widget in QApplication.topLevelWidgets() if isinstance(widget, RelayMainWindow))
        observer = QTimer(window)
        completed = False

        # noinspection PyProtectedMember
        def check_cards() -> None:
            """Check that each profile shows only the request from its peer."""
            nonlocal completed
            backend = window.backend
            if backend is None or len(backend.profiles) != 2:
                return

            first, second = (entry.address for entry in backend.profiles)
            cards = window._contact_request_cards_by_address
            if set(cards) != {(first, second), (second, first)}:
                return

            for owner, peer in ((first, second), (second, first)):
                window._profile_tabs.setCurrentIndex(window._profile_tabs.profile_index(owner))
                window._activate_scoped_tab(window.TAB_CONTACT_REQUESTS)
                if not cards[(owner, peer)].isVisible() or cards[(peer, owner)].isVisible():
                    return

            completed = True
            observer.stop()
            window.close()

        observer.timeout.connect(check_cards)
        observer.start(50)
        exit_code = original_exec()
        observer.stop()
        if not completed:
            raise AssertionError('Launch-Test did not display both reciprocal contact requests')
        if multiprocessing.active_children():
            raise AssertionError('Launch-Test left Relay workers running')
        print('Both Relay profiles displayed the contact request from their peer', flush=True)
        return exit_code

    with (patch.object(QApplication, 'exec', side_effect=observed_event_loop),
          patch('src.gui.relay.application_shell.window_shell.process_arguments_relay', side_effect=loopback_arguments),
          patch.object(Gateway, 'client_establish_socket'),
          patch.object(Gateway, 'server_establish_socket')):
        runpy.run_path(str(launcher), run_name='__main__')


def observe_tor_failure(launcher: Path, profile: str) -> None:
    """Open Relay, acknowledge its real restart warning, and observe orderly shutdown."""
    sys.argv = [str(launcher), '-t', '-p', profile]
    original_exec = QApplication.exec

    def observed_event_loop() -> int:
        """Watch the real dialog, including its nested Qt event loop."""
        observer = QTimer()
        observer.setInterval(50)
        relay: O[RelayMainWindow] = None
        warning = ''

        def dismiss_restart_warning() -> None:
            """Acknowledge the visible failure so Relay can finish closing."""
            nonlocal relay, warning
            dialog = QApplication.activeModalWidget()
            if not isinstance(dialog, QMessageBox):
                return
            observer.stop()
            parent = dialog.parentWidget()
            if isinstance(parent, RelayMainWindow):
                relay = parent
            warning = f'{dialog.windowTitle()}\n{dialog.text()}'
            button = cast(O[QAbstractButton], dialog.button(QMessageBox.StandardButton.Ok))
            if button is not None:
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)

        observer.timeout.connect(dismiss_restart_warning)
        observer.start()
        exit_code = original_exec()
        if (relay is None or not warning.startswith('Relay stopped\nRelay worker onion_service')
                or 'Restart Relay to resume communication.' not in warning):
            raise AssertionError(f'Relay exited without showing its Tor startup restart warning: {warning!r}')
        backend = relay.backend
        if relay.isVisible() or backend is None or any(process.is_alive() for process in backend.process_list):
            raise AssertionError('Relay did not close and stop all workers after Tor exited')
        print('Relay showed its restart warning and closed with all workers stopped', flush=True)
        return exit_code

    with patch.object(QApplication, 'exec', side_effect=observed_event_loop):
        runpy.run_path(str(launcher), run_name='__main__')


def main() -> None:
    """Run a command-line launcher and observe the requested startup workflow."""
    configure_qt_platform()
    program, profile, *worker_arguments = sys.argv[1:]
    root = Path(__file__).resolve().parents[3]
    if program == 'relay-contact-requests':
        observe_relay_contact_requests(root / 'tfc-relay.py', profile, int(worker_arguments[0]))
        return
    if program == 'relay-tor-failure':
        observe_tor_failure(root / 'tfc-relay.py', profile)
        return
    if program == 'local-test-logged-in':
        observe_separate_windows_shutdown(root / 'tfc-local-test.py', profile, int(worker_arguments[0]))
        return
    separate_windows = program == 'local-test-separate-windows'
    launcher = root / ('tfc-local-test.py' if separate_windows else f'tfc-{program}.py')
    sys.argv = [str(launcher), '--launch-test', '-p', profile]
    if separate_windows:
        sys.argv.append('--separate-windows')
    original_exec = QApplication.exec

    def observed_event_loop() -> int:
        """Add an observation after paint events without replacing launch-test timing or shutdown."""
        QTimer.singleShot(100, lambda: observe_windows(program))
        exit_code = original_exec()
        if separate_windows and any(window.isVisible() for window in QApplication.topLevelWidgets()):
            raise AssertionError('Launch test exited with visible program windows')
        return exit_code

    # Fail on worker/Tor startup rather than substituting a successful backend.
    with (patch.object(QApplication, 'exec', side_effect=observed_event_loop),
          patch.object(BaseProcess, 'start', side_effect=AssertionError('Launch test started a worker process')) as workers,
          patch('subprocess.Popen', side_effect=AssertionError('Launch test started an external process')) as external):
        try:
            runpy.run_path(str(launcher), run_name='__main__')
        finally:
            workers.assert_not_called()
            external.assert_not_called()


if __name__ == '__main__':
    main()
