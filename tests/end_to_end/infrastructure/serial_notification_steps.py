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

import multiprocessing.connection
import os
import pty
import select
import signal
import time

from contextlib import ExitStack
from datetime import datetime
from multiprocessing import Event, Pipe, Process, Queue, Value
from queue import Empty
from typing import TYPE_CHECKING
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from src.common.gateway.gateway import Gateway
from src.common.gateway.serial_receive import SerialPacketDelivery
from src.common.statics import FieldLength, ProgramID
from src.database.db_settings_gateway import GatewaySettings
from src.gui.common.serial_interface import SerialInterfaceMonitor
from src.gui.local_testing.local_testing import LocalTestMainWindow
from tests.end_to_end.common.e2e_settings import SERIAL_READ_TIMEOUT_SECONDS, WORKER_JOIN_TIMEOUT_SECONDS
from tests.end_to_end.settings.data_diode_steps import (
    add_interface,
    click_button,
    close_diode_page,
    open_diode_page,
    remove_interface,
    type_custom_interface,
    wait_for_diode,
)


if TYPE_CHECKING:
    from tests.end_to_end.infrastructure.redundant_serial_steps import RedundantSerialJourney


def check_notification_settings(window        : LocalTestMainWindow,
                                *,
                                relay_restart : bool = False,
                                ) -> None:
    """Require the saved warning policy to reach the live workers of all three programs."""
    def notification_settings_match() -> bool:
        """Read the shared values used by already running transport workers."""
        for shell in (window.transmitter, window.relay, window.receiver):
            backend = shell.backend
            if backend is None:
                raise AssertionError('Interface warning checks require all three running programs')
            gateway = backend.gateway
            relay_default = relay_restart and gateway.settings.program_id == ProgramID.RP
            threshold     = 10 if relay_default else 2
            interval      = 600 if relay_default else 3
            if (gateway.dead_interface_packet_thld.value != threshold
                    or gateway.dead_interface_notification_delay_s.value != interval):
                return False
        return True

    try:
        wait_for_diode('warning threshold and interval on all three programs', notification_settings_match)
    except AssertionError as error:
        values = [(shell.backend.gateway.settings.program_id,
                   shell.backend.gateway.dead_interface_packet_thld.value,
                   shell.backend.gateway.dead_interface_notification_delay_s.value)
                  for shell in (window.transmitter, window.relay, window.receiver) if shell.backend is not None]
        raise AssertionError(f'Unexpected warning policy (program, threshold, interval): {values}') from error


# noinspection PyProtectedMember
def check_named_warning(monitor   : SerialInterfaceMonitor,
                         direction : str,
                         device    : str,
                         name      : str,
                         ) -> None:
    """Require exactly one visible warning that identifies the failed lane and direction."""
    key = (direction, device)
    wait_for_diode('named interface failure warning', lambda: key in monitor._notifications)
    if set(monitor._notifications) != {key}:
        raise AssertionError('A healthy or disabled interface also produced a failure warning')
    notification = monitor._notifications[key]
    text = ' '.join(label.text() for label in notification.findChildren(QLabel))
    if not notification.isVisible() or f'{direction} interface {name} ({device})' not in text:
        raise AssertionError(f'The visible warning did not identify {direction} interface {name}')
    if 'Click to dismiss.' not in text:
        raise AssertionError('The interface warning omitted its dismissal instruction')


# noinspection PyProtectedMember
def dismiss_warnings(monitor: SerialInterfaceMonitor) -> None:
    """Dismiss every current interface overlay with the advertised click action."""
    for notification in tuple(monitor._notifications.values()):
        QTest.mouseClick(notification, Qt.MouseButton.LeftButton)
    if monitor._notifications:
        raise AssertionError('Clicking the interface warning did not dismiss it')


# noinspection PyProtectedMember
def exercise_input_notifications(journey: 'RedundantSerialJourney') -> None:
    """Fail one real socket lane, retain chat delivery, then recover and disable that lane."""
    window   = journey.window
    monitors = (window.relay._serial_monitor, window.receiver._serial_monitor)
    key      = ('Input', '/dev/ttyUSB0')
    journey.set_serial_faults('notification')
    journey.queue_message('First message while one diode fails')
    QTest.qWait(900)
    if any(monitor._notifications for monitor in monitors):
        raise AssertionError('Three automatic copies counted as multiple failed logical packets')
    for fault in journey.lane_faults:
        if fault.mode == 'drop':
            with fault.lock:
                if not fault.seen or max(fault.seen.values()) < 3:
                    raise AssertionError('The failed input lane did not receive all three automatic copies')
    journey.queue_message('Second message while one diode fails')
    for monitor in monitors:
        check_named_warning(monitor, 'Input', key[1], 'Redundant diode 1')
        dismiss_warnings(monitor)
    dismissed_at = time.monotonic()
    QTest.qWait(700)
    if any(monitor._notifications for monitor in monitors):
        raise AssertionError('A dismissed warning returned before the saved reminder interval')
    for monitor in monitors:
        check_named_warning(monitor, 'Input', key[1], 'Redundant diode 1')
    if time.monotonic() - dismissed_at > 4:
        raise AssertionError('The three-second reminder arrived later than one second after its due time')
    notices = [monitor._notifications[key] for monitor in monitors]
    QTest.qWait(3300)
    if any(monitor._notifications.get(key) is not notice for monitor, notice in zip(monitors, notices, strict=True)):
        raise AssertionError('An undismissed warning was replaced instead of remaining visible')
    for monitor in monitors:
        dismiss_warnings(monitor)
    journey.fault_patches.close()
    journey.queue_message('A repaired diode carries messages again')
    wait_for_diode('both receiving programs to recognize recovery',
                   lambda: all(key not in monitor._failed_interfaces for monitor in monitors))
    QTest.qWait(3300)
    if any(monitor._notifications for monitor in monitors):
        raise AssertionError('A repaired interface continued reminding the user of an old failure')

    journey.set_serial_faults('notification')
    journey.queue_message('First message after the diode fails again')
    QTest.qWait(900)
    if any(monitor._notifications for monitor in monitors):
        raise AssertionError('Recovery did not reset the consecutive logical failure count')
    journey.queue_message('Second message after the diode fails again')
    for monitor in monitors:
        check_named_warning(monitor, 'Input', key[1], 'Redundant diode 1')
        dismiss_warnings(monitor)
    journey.fault_patches.close()
    journey.queue_message('Repair before disabling the spare interface')
    wait_for_diode('second failure episode to recover',
                   lambda: all(key not in monitor._failed_interfaces for monitor in monitors))
    for shell in (window.transmitter, window.relay):
        page = open_diode_page(shell)
        QTest.mouseClick(page._interface_cards[0]._enabled, Qt.MouseButton.LeftButton)
        click_button(page, 'Save')
        close_diode_page(shell)
    for panel in window._diode_panels:
        wait_for_diode('disabled lane to leave the simulator', lambda: len(panel._bridges) == 1)
    journey.queue_message('Messages still arrive with the broken diode disabled')
    journey.queue_message('A disabled diode does not count as a failed delivery')
    QTest.qWait(3500)
    if any(monitor._notifications or monitor._failed_interfaces for monitor in monitors):
        raise AssertionError('Disabled interfaces counted as failures or produced reminders')


def send_output_probes(gateway    : Gateway,
                       connection : multiprocessing.connection.Connection,
                       terminals  : list[int],
                       ) -> None:
    """Write probe commands in a forked worker using the production serial sender."""
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    for descriptor in terminals:
        os.close(descriptor)
    try:
        while True:
            packet = connection.recv()
            if packet is None:
                return
            if not isinstance(packet, bytes):
                raise TypeError('Expected output probe bytes')
            for _ in range(3):
                gateway.send_serial_copies(gateway.add_error_correction(packet))
            gateway.finish_serial_send()
            connection.send(gateway.serial_failure_counts)
    finally:
        gateway.close_serial_outputs()
        connection.close()


# noinspection PyProtectedMember
def exercise_output_notifications(journey          : 'RedundantSerialJourney',
                                  *,
                                  unplug_open_port : bool,
                                  ) -> None:
    """Unplug and reconnect a real serial output while a second device continues carrying probes."""
    for shell in (journey.window.transmitter, journey.window.relay):
        backend = shell.backend
        if backend is None:
            raise AssertionError('Output warning checks require a running backend')
        arguments = journey.production_arguments(shell)
        settings = GatewaySettings(arguments)
        monitor = shell._serial_monitor
        original_gateway: Gateway = backend.gateway
        with ExitStack() as devices:
            masters   = []
            paths     = []
            terminals: list[int] = []
            for _ in range(2):
                master, slave = pty.openpty()
                terminals.extend((master, slave))
                devices.callback(os.close, slave)
                masters.append(master)
                paths.append(os.ttyname(slave))
            # Keep the configured path stable while replacing the unplugged adapter.
            device = journey.installation / f'{settings.program_id}-notification-adapter'
            device.symlink_to(paths[0])
            with patch.object(original_gateway, 'settings', settings):
                page = open_diode_page(shell)
                type_custom_interface(page._interface_cards[0], str(device), 'Desk diode')
                card = add_interface(page)
                type_custom_interface(card, paths[1], 'Backup diode')
                click_button(page, 'Save')
                close_diode_page(shell)
            if not unplug_open_port:
                os.close(masters[0])
            gateway = Gateway(arguments)
            gateway.dead_interface_packet_thld.value = original_gateway.dead_interface_packet_thld.value
            gateway.dead_interface_notification_delay_s.value = original_gateway.dead_interface_notification_delay_s.value
            monitor.watch(gateway, configured_interfaces=True)
            devices.callback(gateway.serial_events.close)
            devices.callback(gateway.serial_health_events.close)
            devices.callback(gateway.close_serial_outputs)
            devices.callback(os.close, masters[1])
            connection, worker_connection = Pipe()
            devices.callback(connection.close)
            devices.callback(worker_connection.close)
            if not unplug_open_port:
                terminals.remove(masters[0])
            writer = Process(target=send_output_probes, args=(gateway, worker_connection, terminals))
            writer.start()
            devices.callback(gateway.stop_serial_readers, [writer])

            def send_probe() -> dict[str, int]:
                """Wait for one logical send while the GUI monitors its forked worker."""
                connection.send(b'Interface notification probe')
                wait_for_diode('serial output worker to finish its logical probe',
                               lambda: connection.poll() or not writer.is_alive())
                if not connection.poll():
                    raise AssertionError(f'Serial output worker exited with code {writer.exitcode}')
                failures: dict[str, int] = connection.recv()
                return failures

            try:
                if unplug_open_port:
                    os.close(masters[0])
                counts = send_probe()
                QTest.qWait(600)
                if monitor._notifications or counts[str(device)] != 1:
                    raise AssertionError('Automatic copies triggered an output failure warning too early')
                send_probe()
                check_named_warning(monitor, 'Output', str(device), 'Desk diode')
                if (not select.select([masters[1]], [], [], SERIAL_READ_TIMEOUT_SECONDS)[0]
                        or not os.read(masters[1], 65536)):
                    raise AssertionError('The healthy serial output stopped carrying traffic')
                if unplug_open_port:
                    with patch.object(original_gateway, 'settings', gateway.settings):
                        page = open_diode_page(shell)
                        remove_interface(page, page._interface_cards[0], cancel=False)
                        click_button(page, 'Save')
                        close_diode_page(shell)
                    wait_for_diode('removed output warning to close', lambda: not monitor._notifications)
                else:
                    dismiss_warnings(monitor)

                master, slave = pty.openpty()
                devices.callback(os.close, master)
                devices.callback(os.close, slave)
                device.unlink()
                device.symlink_to(os.ttyname(slave))
                if unplug_open_port:
                    counts = send_probe()
                    if str(device) in counts or select.select([master], [], [], 0.2)[0]:
                        raise AssertionError('The running writer still used the removed output device')
                    if (not select.select([masters[1]], [], [], SERIAL_READ_TIMEOUT_SECONDS)[0]
                            or not os.read(masters[1], 65536)):
                        raise AssertionError('Removing one output interrupted the healthy serial output')
                    with patch.object(original_gateway, 'settings', gateway.settings):
                        page = open_diode_page(shell)
                        card = add_interface(page)
                        type_custom_interface(card, str(device), 'Desk diode')
                        click_button(page, 'Save')
                        close_diode_page(shell)
                counts = send_probe()
                wait_for_diode('output warning to recover after reconnection',
                               lambda: not monitor._failed_interfaces)
                if (not select.select([master], [], [], SERIAL_READ_TIMEOUT_SECONDS)[0] or not os.read(master, 65536)
                        or counts[str(device)] != 0):
                    raise AssertionError('Reconnecting the named output did not restore delivery and reset its failures')
                QTest.qWait(3300)
                if monitor._notifications:
                    raise AssertionError('The reconnected serial output kept showing failure reminders')
            finally:
                dismiss_warnings(monitor)
                monitor.watch(original_gateway, configured_interfaces=True)


# noinspection PyProtectedMember
def exercise_live_input_removal(journey: 'RedundantSerialJourney') -> None:
    """Remove and restore real input devices while an already running scheduler keeps its healthy lane."""
    shell = journey.window.receiver
    backend = shell.backend
    if backend is None:
        raise AssertionError('Input removal requires a running Receiver')
    original_gateway: Gateway = backend.gateway
    arguments = journey.production_arguments(shell)
    settings  = GatewaySettings(arguments)
    with ExitStack() as devices:
        masters = []
        paths   = []
        for _ in range(2):
            master, slave = pty.openpty()
            devices.callback(os.close, master)
            devices.callback(os.close, slave)
            masters.append(master)
            paths.append(os.ttyname(slave))
        with patch.object(original_gateway, 'settings', settings):
            page = open_diode_page(shell)
            type_custom_interface(page._interface_cards[0], paths[0], 'Desk diode')
            card = add_interface(page)
            type_custom_interface(card, paths[1], 'Backup diode')
            click_button(page, 'Save')
            close_diode_page(shell)
        gateway = Gateway(arguments)
        devices.callback(gateway.serial_events.close)
        devices.callback(gateway.serial_health_events.close)
        packets: Queue[tuple[datetime, bytes | SerialPacketDelivery]] = Queue()
        stop = Event()
        scheduler = Process(target=gateway.run_serial_receiver,
                            args=(packets, stop.is_set, Value('i', 1)),
                            kwargs={'grouping_window_ns': 1_000_000, 'delivery_history_size': 16})
        scheduler.start()
        try:
            number = 0

            def check_inputs(expected: set[str]) -> None:
                """Deliver each enabled lane's probe and reject traffic from removed inputs."""
                nonlocal number
                for descriptor, path in zip(masters, paths, strict=True):
                    number += 1
                    payload = number.to_bytes(FieldLength.ENCODED_INTEGER) + b'Live input removal probe'
                    wire = gateway.add_error_correction(payload)
                    received = False
                    deadline = time.monotonic() + (SERIAL_READ_TIMEOUT_SECONDS if path in expected else 0.5)
                    while time.monotonic() < deadline:
                        os.write(descriptor, wire)
                        QTest.qWait(100)
                        while True:
                            try:
                                _, packet = packets.get_nowait()
                            except Empty:
                                break
                            if (path not in expected or not isinstance(packet, SerialPacketDelivery)
                                    or packet.packet != payload):
                                raise AssertionError('A removed input was read or its serial probe changed')
                            received = True
                        if received:
                            break
                        if not scheduler.is_alive():
                            raise AssertionError(f'Serial input scheduler exited with code {scheduler.exitcode}')
                    if path in expected and not received:
                        raise AssertionError('An enabled input stopped carrying serial probes')

            check_inputs(set(paths))
            with patch.object(original_gateway, 'settings', gateway.settings):
                page = open_diode_page(shell)
                remove_interface(page, page._interface_cards[0], cancel=False)
                click_button(page, 'Save')
                close_diode_page(shell)
                QTest.qWait(500)
                check_inputs({paths[1]})
                page = open_diode_page(shell)
                card = add_interface(page)
                type_custom_interface(card, paths[0], 'Desk diode')
                click_button(page, 'Save')
                close_diode_page(shell)
                check_inputs(set(paths))
        finally:
            stop.set()
            scheduler.join(timeout=WORKER_JOIN_TIMEOUT_SECONDS)
            exited = not scheduler.is_alive() and scheduler.exitcode == 0
            gateway.stop_serial_readers([scheduler])
            packets.close()
            packets.join_thread()
            if not exited:
                raise AssertionError('The live input scheduler failed to stop cleanly')
