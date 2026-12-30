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

import unittest

from multiprocessing import Process
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.transmitter.process_control import ProcessControlBackend
from src.common.queues import TxQueue
from src.database.db_settings import Settings
from src.datagrams.tx_rp.command.change_setting import DatagramRelayRuntimeSettings


def process(*, name: str, pid: O[int], alive: bool, exitcode: O[int] = None) -> Mock:
    """Create a worker double with a predictable process state."""
    worker                       = Mock(spec=Process)
    worker.name                  = name
    worker.pid                   = pid
    worker.exitcode              = exitcode
    worker.is_alive.return_value = alive
    return worker


def backend(*workers: Mock) -> ProcessControlBackend:
    """Create a process controller directly for the worker tests."""
    controller               = ProcessControlBackend()
    controller.settings      = cast(Settings, object())
    controller.queues        = cast(TxQueue, object())
    controller.process_list  = cast(list[Process], list(workers))

    controller._reported_dead_processes = set()  # noqa: SLF001 - required facade state
    return controller


class TestProcessControlBackend(unittest.TestCase):
    """Test startup publication, shutdown, and one-shot failure reporting."""

    def test_start_publishes_runtime_settings_and_starts_only_unstarted_workers(self) -> None:
        """Publish Relay runtime settings without replaying Receiver profile state."""
        unstarted = process(name='sender', pid=None, alive=False)
        started   = process(name='logger', pid=12,   alive=True)
        controller = backend(unstarted, started)

        with patch('src.backend.transmitter.process_control.enqueue_initial_relay_runtime_settings') as enqueue, \
                patch('src.backend.transmitter.queue_packet.queue_packet.queue_command') as queue_command:
            controller.start_processes()

        enqueue      .assert_called_once_with(controller.settings, controller.queues)
        queue_command.assert_not_called()
        unstarted    .start.assert_called_once_with()
        started      .start.assert_not_called()

    def test_start_leaves_relay_warning_policy_at_defaults(self) -> None:
        """Queue only the Relay runtime snapshot even when warning values are saved."""
        controller = backend()
        settings  = Mock(spec                   = Settings,
                         allow_contact_requests = True,
                         require_resends        = False,
                         autoreplay_times       = 3,
                         get_setting_value      = Mock(side_effect=[3, 2]))
        controller.settings = cast(Settings, settings)

        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_relay_datagram') as queue:
            controller.start_processes()

        queue.assert_called_once()
        self.assertIsInstance(queue.call_args.args[1], DatagramRelayRuntimeSettings)

    def test_stop_terminates_live_workers_and_joins_every_started_worker(self) -> None:
        """Terminate only active processes but reap all workers that acquired a PID."""
        live      = process(name='sender', pid=11,   alive=True)
        stopped   = process(name='logger', pid=12,   alive=False)
        unstarted = process(name='noise',  pid=None, alive=False)

        backend(live, stopped, unstarted).stop_processes()

        live.terminate.assert_called_once_with()
        stopped.terminate.assert_not_called()
        unstarted.terminate.assert_not_called()
        live.join.assert_called_once_with(timeout=1.0)
        stopped.join.assert_called_once_with(timeout=1.0)
        unstarted.join.assert_not_called()

    def test_failure_drain_filters_running_unstarted_and_previously_reported_workers(self) -> None:
        """Describe each newly dead worker once with its available exit status."""
        unstarted = process(name='unstarted', pid=None, alive=False)
        running   = process(name='running',   pid=2,    alive=True)
        reported  = process(name='reported',  pid=3,    alive=False, exitcode=1)
        stopped   = process(name='stopped',   pid=4,    alive=False)
        failed    = process(name='failed',    pid=5,    alive=False, exitcode=-9)
        controller = backend(unstarted, running, reported, stopped, failed)
        controller._reported_dead_processes.add('reported')  # noqa: SLF001 - seed prior GUI drain state

        messages = controller.drain_process_failures()

        self.assertEqual(messages, ['Transmitter worker stopped stopped.',
                                    'Transmitter worker failed exited with code -9.'])
        self.assertEqual(controller._reported_dead_processes,  # noqa: SLF001 - observable one-shot state
                         {'reported', 'stopped', 'failed'})
        self.assertEqual(controller.drain_process_failures(), [])


if __name__ == '__main__':
    unittest.main()
