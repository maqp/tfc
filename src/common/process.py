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
import signal
import sys
import time

from datetime import datetime
from queue import Full
from typing import TYPE_CHECKING

from src.common.exceptions import ignored, SoftError
from src.common.queues import RxQueue
from src.common.statics import Delay, OSIdentifier, ReplayLimits
from src.common.types_custom import BoolUnitTesting

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue


def process_gateway_reader(queues       : 'RxQueue|RelayQueue',
                           gateway      : 'Gateway',
                           unit_testing : BoolUnitTesting = BoolUnitTesting(False)
                           ) -> None:
    """Load data from serial interface or socket into a queue.

    Also place the current timestamp to queue to be delivered to the
    Receiver Program. The timestamp is used both to notify when the sent
    message was received by the Relay Program, and as part of a
    commitment scheme: For more information, see the section on 'Covert
    channel based on user interaction' under TFC's Security Design wiki
    article.
    """
    queue = queues.from_gwr_to_dispatcher_datagrams

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            if gateway.test_run:
                time.sleep(0.1)
            else:
                try:
                    data = gateway.read()
                except SoftError as error:
                    if error.output:
                        messages = (queues.receiver_system_messages if isinstance(queues, RxQueue)
                                    else queues.relay_gui_log_messages)
                        with ignored(Full):
                            messages.put_nowait((datetime.now(), error.message))
                    continue
                queue.put((datetime.now(), data))
            if unit_testing:
                break


def process_serial_gateway_reader(queues: 'RxQueue|RelayQueue', gateway: 'Gateway') -> None:
    """Run the supervised serial receiver against the application dispatcher queue.

    Use half the shared inter-packet delay for grouping and the existing packet
    history bound for retained deliveries. The collector adds receipt
    timestamps and publishes directly to the caller-owned dispatcher queue.

    SIGTERM requests cooperative shutdown so the scheduler can reap its children.
    Disabled configurations wait for shutdown without opening ports. The caller
    monitors this process; it owns the readers, collector, and internal copy queue.
    """
    stop_requested = False

    def request_stop(_signum: int, _frame: object) -> None:
        """Request shutdown without interrupting process and queue cleanup."""
        nonlocal stop_requested
        stop_requested = True

    def should_stop() -> bool:
        """Read the signal flag without locks or inter-process notification."""
        return stop_requested

    previous_handler = signal.signal(signal.SIGTERM, request_stop)
    try:
        # Release the inherited Relay output descriptor in this receive process.
        gateway.close_serial_outputs()
        gateway.close_local_outputs()
        if gateway.tx_serial is not None:
            gateway.tx_serial.close()
        gateway.tx_serial = gateway.rx_serial = None

        if gateway.local_test_input is None and not any(interface.enabled for interface in gateway.settings.serial_interfaces):
            while not stop_requested:
                time.sleep(0.1)
            # noinspection unreachable-code
            return

        packet_delay = (Delay.LOCAL_TESTING_PACKET_DELAY if gateway.local_test_input is not None
                        else gateway.settings.tx_inter_packet_delay)
        gateway.run_serial_receiver(queues.from_gwr_to_dispatcher_datagrams,
                                    should_stop,
                                    queues.serial_replay_count,
                                    grouping_window_ns    = int(packet_delay * 500_000_000),
                                    delivery_history_size = ReplayLimits.HASH_WINDOW_SIZE)
    finally:
        signal.signal(signal.SIGTERM, previous_handler)


def configure_multiprocessing_start_method() -> None:
    """Use `fork` on Linux to preserve TFC's process initialization model.

    Python 3.14 changed Linux's default start method from `fork` to
    `forkserver`. TFC spawns worker processes with pre-initialized
    gateway and database objects. Workers inherit those objects through
    `fork`. Starting them with `forkserver` or `spawn` requires serialization.
    """
    if not sys.platform.startswith('linux'):
        return
    if 'fork' not in multiprocessing.get_all_start_methods():
        return
    if multiprocessing.get_start_method(allow_none=True) == 'fork':
        return

    multiprocessing.set_start_method('fork', force=True)


def platform_is_tails() -> bool:
    """Return True when the OS metadata identifies Tails."""
    try:
        with open('/etc/os-release') as f:
            data = f.read()
    except FileNotFoundError:
        # Build sandboxes can omit OS metadata.
        return False

    return OSIdentifier.TAILS in data
