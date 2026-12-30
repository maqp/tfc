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
import signal

from multiprocessing.process import BaseProcess
from pathlib import Path

from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.relay.application_shell.window_shell import RelayMainWindow
from tests.end_to_end.common.e2e_settings import WORKER_JOIN_TIMEOUT_SECONDS
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney
from tests.end_to_end.common.statics import User


# noinspection PyProtectedMember
class RelayRestartJourney(PreparedUsersJourney):
    """Replace only the serving Relay while the original endpoint workers stay live."""

    window: LocalTestMainWindow

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 working     : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Retain the endpoint worker identities across the Relay crash."""
        super().__init__(side, shared, working, deadline, router_port)
        self.endpoint_workers: tuple[BaseProcess, ...] = ()

    def run_command(self, command: dict[str, str]) -> None:
        """Run crash and restart steps alongside normal GUI actions."""
        actions = {'crash_serving_relay': self.crash_serving_relay,
                   'restart_serving_relay': self.restart_serving_relay,
                   'check_restarted_relay': self.check_restarted_relay}
        action = command['action']
        if action not in actions:
            super().run_command(command)
            return

        self.stage        = action
        self.last_command = command['id']
        self.pending_id   = command['id']
        actions[action]()

    def current_endpoint_workers(self) -> tuple[BaseProcess, ...]:
        """Return the Transmitter and Receiver workers in this installation."""
        transmitter = self.window.transmitter.backend
        receiver    = self.window.receiver.backend
        if transmitter is None or receiver is None:
            raise AssertionError('Relay restart requires both endpoint backends')
        return *transmitter.process_list, *receiver.process_list

    def check_endpoint_workers(self) -> None:
        """Require the original Transmitter and Receiver workers to stay live."""
        if not self.endpoint_workers:
            raise AssertionError('No endpoint workers were recorded before the Relay crash')

        for process in self.endpoint_workers:
            if not process.is_alive():
                raise AssertionError(f'Endpoint worker {process.name} (PID {process.pid}) '
                                     f'exited with code {process.exitcode} during {self.stage}')

        if self.current_endpoint_workers() != self.endpoint_workers:
            raise AssertionError(f'Endpoint workers were replaced during {self.stage}')

    def crash_serving_relay(self) -> None:
        """Kill Onion Service and its serving processes before closing the old Relay."""
        relay   = self.window.relay
        backend = relay.backend
        if backend is None:
            raise AssertionError('The serving Relay has no backend')
        self.endpoint_workers = self.current_endpoint_workers()
        self.check_endpoint_workers()

        onion_worker = next(process for process in backend.process_list if process.name == 'onion_service')
        pid          = onion_worker.pid
        if pid is None or not onion_worker.is_alive():
            raise AssertionError('The Onion Service worker was already stopped')

        children_path = Path(f'/proc/{pid}/task/{pid}/children')
        serving_pids  = [int(child) for child in children_path.read_text().split()]
        expected_count = 2 if relay.launch_arguments.e2e_test_port_number is None else 1
        if len(serving_pids) < expected_count:
            raise AssertionError('The serving Relay did not own its expected Flask and Tor processes')

        relay.stop_runtime_timers()
        onion_worker.kill()
        onion_worker.join(timeout=WORKER_JOIN_TIMEOUT_SECONDS)
        if onion_worker.exitcode != -signal.SIGKILL:
            raise AssertionError('The serving Relay did not stop abruptly')
        for child in serving_pids:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass

        relay.close()
        if any(process.is_alive() for process in backend.process_list):
            raise AssertionError('A worker from the old Relay was still running')
        self.check_endpoint_workers()
        self.finish_command()

    def restart_serving_relay(self) -> None:
        """Place a fresh Relay window on the existing test installation and diode links."""
        self.check_endpoint_workers()
        old_relay = self.window.relay
        link      = old_relay.launch_arguments.local_test_input
        if link is None:
            raise AssertionError('Relay restart requires the simulated Source link')

        # Its Unix listener can leave a socket file behind after process termination.
        panel = next(panel for panel in self.window._diode_panels if panel._key == 'source_to_relay')
        panel.stop()
        for interface in link.interfaces[:]:
            Path(link.address(interface.serial_interface, 'output')).unlink(missing_ok=True)
        panel.refresh_local_diodes()

        relay    = RelayMainWindow(old_relay.launch_arguments)
        splitter = self.window._root_splitter
        if splitter.replaceWidget(splitter.indexOf(old_relay), relay) is not old_relay:
            raise AssertionError('Could not replace the old Relay pane')
        self.window.relay = relay
        old_relay.deleteLater()
        relay.show()
        relay.start_backend()

        self.wait('fresh Relay workers to start', lambda: relay.backend is not None, self.finish_command)

    def check_restarted_relay(self) -> None:
        """Require the original endpoint workers and the restored online profile."""
        def restored_profile_online() -> bool:
            """Observe the original onion address online in the replacement Relay."""
            self.check_endpoint_workers()
            relay = self.window.relay.backend
            return relay is not None and relay.profile_online_status.get(self.own_address, False)

        self.wait('the original Relay profile returns online', restored_profile_online, self.finish_command)
