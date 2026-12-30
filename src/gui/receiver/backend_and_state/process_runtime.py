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

from dataclasses import dataclass
from multiprocessing import Process

from src.backend.receiver.process_gateway_dispatcher_rx import process_dispatcher
from src.backend.receiver.process_output import process_output
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsTCB
from src.common.process import process_gateway_reader, process_serial_gateway_reader
from src.common.queues import RxQueue
from src.common.types_custom import BoolUnitTesting, IntStdInFD
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class ReceiverRuntimeBundle:
    """Receiver queues, gateway, and worker processes created as one runtime."""
    queues       : RxQueue
    gateway      : Gateway
    process_list : list[Process]


class ReceiverProcessRuntime:
    """Receiver worker startup, shutdown, gateway, and queues."""

    process_list: list[Process]

    @classmethod
    def _create_process_runtime(cls,
                                launch_arguments : LaunchArgumentsTCB,
                                settings         : Settings,
                                contact_list     : ContactList,
                                key_store        : KeyStore,
                                local_key_db     : LocalKeyDB,
                                group_list       : GroupList,
                                master_key       : MasterKey,
                                message_log      : MessageLog,
                                profiles         : ProfileDirectory,
                                ) -> ReceiverRuntimeBundle:
        """Create Receiver queues, gateway, and worker process objects."""
        queues = RxQueue()
        queues.serial_replay_count.value = int(settings.autoreplay_times)

        gateway = Gateway(launch_arguments)
        gateway.configure_serial_notifications(settings)

        stdin_fd = cls._stdin_fd()

        # Bind each worker to the narrow dependency tuple expected by its process entry point.
        gateway_args    = (queues, gateway)
        dispatcher_args = (queues, gateway)
        output_args     = (queues, gateway, settings, contact_list, key_store, local_key_db,
                           group_list, master_key, message_log, profiles, stdin_fd,
                           BoolUnitTesting(False), queues.receiver_system_messages, queues.receiver_gui_messages)

        if (launch_arguments.local_test_input is not None
                or (not launch_arguments.local_test and not launch_arguments.qubes and not launch_arguments.test_run
                    and gateway.settings.serial_interfaces)):
            gateway_reader = Process(name   = 'serial_gateway_reader',
                                     target = process_serial_gateway_reader,
                                     args   = gateway_args)
        else:
            gateway_reader = Process(target=process_gateway_reader, args=gateway_args)

        process_list = [gateway_reader,
                        Process(target=process_dispatcher,     args=dispatcher_args),
                        Process(target=process_output,         args=output_args)]

        return ReceiverRuntimeBundle(queues       = queues,
                                     gateway      = gateway,
                                     process_list = process_list)

    def start_processes(self) -> None:
        """Start Receiver workers and reject a runtime with an exited worker."""
        for process in self.process_list:
            if process.pid is None:
                process.start()

        self.check_processes()

    def check_processes(self) -> None:
        """Raise when any required Receiver worker is no longer running."""
        for process in self.process_list:
            if not process.is_alive():
                raise RuntimeError(f'Receiver worker {process.name} is not running (exit code: {process.exitcode}).')

    def stop_processes(self) -> None:
        """Terminate Receiver worker processes."""
        # Request termination before joining so no worker can stall sequential shutdown.
        for process in self.process_list:
            if process.is_alive():
                process.terminate()

        # Reap every process that reached a started state.
        for process in self.process_list:
            if process.pid is not None:
                process.join(timeout=10.0 if process.name == 'serial_gateway_reader' else 1.0)

    @staticmethod
    def _stdin_fd() -> IntStdInFD:
        """Return a readable stdin fd for the Receiver output process."""
        try:
            return IntStdInFD(sys.stdin.fileno())
        except (OSError, ValueError):
            return IntStdInFD(os.open(os.devnull, os.O_RDONLY))
