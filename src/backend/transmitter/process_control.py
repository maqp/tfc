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

from multiprocessing import Process
from typing import TYPE_CHECKING

from src.backend.transmitter.commands.management.manage_settings_system import enqueue_initial_relay_runtime_settings

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_settings import Settings


class ProcessControlBackend:
    """Own startup, shutdown, and failure reporting for Transmitter workers."""
    settings     : 'Settings'
    queues       : 'TxQueue'
    process_list : list[Process]

    _reported_dead_processes : set[str]

    def start_processes(self) -> None:
        """Publish startup state and start each configured worker once."""
        # Relay starts with its default interface warning policy. Saving settings updates the live policy.
        enqueue_initial_relay_runtime_settings(self.settings, self.queues)

        for process in self.process_list:
            if process.pid is None:
                process.start()

    def stop_processes(self) -> None:
        """Terminate active workers and reap every process that was started."""
        for process in self.process_list:
            if process.is_alive():
                process.terminate()

        for process in self.process_list:
            if process.pid is not None:
                process.join(timeout=1.0)

    def drain_process_failures(self) -> list[str]:
        """Return one status message for each newly stopped worker."""
        messages: list[str] = []
        for process in self.process_list:
            if (process.pid is None
                    or process.is_alive()
                    or process.name in self._reported_dead_processes):
                continue

            self._reported_dead_processes.add(process.name)
            status = ('stopped' if process.exitcode is None
                      else f'exited with code {process.exitcode}')
            messages.append(f'Transmitter worker {process.name} {status}.')

        return messages
