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

import io
import os
import threading
import unittest

from contextlib import ExitStack, redirect_stdout
from dataclasses import replace
from multiprocessing import Process
from unittest.mock import Mock, patch

from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication

from src.common.exceptions import SerialInterfaceError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolRequireResends, IntLocalTestProfile
from src.database.db_masterkey import MasterKey
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.startup_flow import backend_startup
from src.gui.transmitter.startup_flow.backend_startup import BackendStartup, TransmitterStartupSignals


class TestBackendStartup(unittest.TestCase):
    """Verify background result delivery and exact database and process ownership."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt while background startup emits its results."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Use the expected Transmitter launch arguments and distinct result signals."""
        self.arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX,
                                           BoolLocalTest(True), BoolDataDiodeSockets(True), BoolQubes(False))
        self.signals = TransmitterStartupSignals()
        self.started = QSignalSpy(self.signals.started)
        self.failed = QSignalSpy(self.signals.failed)
        self.serial_failed = QSignalSpy(self.signals.serial_failed)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_daemon_thread_delivers_exact_backend_once_without_gui_thread_work(self) -> None:
        """Compose outside the caller thread and emit the exact created backend over Qt."""
        startup = BackendStartup(self.arguments)
        master_key = Mock(spec=MasterKey)
        backend = Mock(spec=TransmitterBackend)
        workers: list[threading.Thread] = []
        caller = threading.current_thread()

        def compose(received_key: MasterKey) -> TransmitterBackend:
            """Record the real worker identity at the backend composition boundary."""
            self.assertIs(received_key, master_key)
            workers.append(threading.current_thread())
            return backend

        with patch.object(startup, '_compose_backend', side_effect=compose) as compose_backend:
            startup.start(master_key, self.signals)
            if self.started.count() == 0:
                self.assertTrue(self.started.wait(1000))
            self.assertEqual(self.started.count(), 1)
            self.assertIs(self.started.at(0)[0], backend)
            self.assertEqual(self.failed.count(), 0)
            self.assertEqual(len(workers), 1)
            workers[0].join(timeout=1)
            self.assertFalse(workers[0].is_alive())
            self.assertIsNot(workers[0], caller)
            self.assertTrue(workers[0].daemon)
            compose_backend.assert_called_once_with(master_key)

    def test_composition_failures_emit_one_failure_and_never_success(self) -> None:
        """Report resource errors and CLI dependency exits, including empty error messages."""
        for error, message in ((OSError('database unavailable'), 'OSError: database unavailable'),
                               (RuntimeError(), 'RuntimeError'),
                               (SystemExit('gateway unavailable'), 'SystemExit: gateway unavailable')):
            with self.subTest(error=error):
                signals = TransmitterStartupSignals()
                started, failed = QSignalSpy(signals.started), QSignalSpy(signals.failed)
                startup = BackendStartup(self.arguments)
                master_key = Mock(spec=MasterKey)
                with patch.object(startup, '_compose_backend', side_effect=error) as compose_backend:
                    startup._create_backend_in_background(master_key, signals)
                self.assertEqual(started.count(), 0)
                self.assertEqual(failed.count(), 1)
                self.assertEqual(failed.at(0), [message])
                compose_backend.assert_called_once_with(master_key)

    def test_missing_serial_hardware_reports_reason_instead_of_exit_code(self) -> None:
        """Exercise real gateway setup without relying on attached serial hardware."""
        arguments = replace(self.arguments, local_test=BoolLocalTest(False))
        startup = BackendStartup(arguments)
        with (patch.multiple(backend_startup, TxQueue=Mock()),
              patch('src.database.db_settings_gateway.ensure_dir'),
              patch.object(os.path, os.path.isfile.__name__, return_value=False),
              patch('src.database.db_settings_gateway.os.listdir', return_value=[]),
              redirect_stdout(io.StringIO())):
            startup._create_backend_in_background(Mock(spec=MasterKey), self.signals)

        self.assertEqual(self.started.count(), 0)
        self.assertEqual(self.failed.count(), 1)
        self.assertEqual(self.failed.at(0), [f'SerialInterfaceError: {SerialInterfaceError.DISCONNECTED}'])
        self.assertEqual(self.serial_failed.count(), 1)
        self.assertEqual(self.serial_failed.at(0), [SerialInterfaceError.DISCONNECTED])

    def test_each_launch_binds_its_own_master_key_stores_queues_and_unstarted_processes(self) -> None:
        """Database and process dependencies retain the same profile and never leak across launches."""
        other_arguments = replace(self.arguments, local_test_profile=IntLocalTestProfile(2))
        previous_backend = None
        for arguments, saved_resends in ((self.arguments, BoolRequireResends(True)),
                                         (other_arguments, BoolRequireResends(False))):
            with self.subTest(profile=arguments.local_test_profile):
                master_key = Mock(spec=MasterKey)
                with ExitStack() as boundaries:
                    constructors = {}
                    for name in ('TxQueue', 'Gateway', 'Settings', 'OnionService', 'ContactList', 'KeyStore',
                                 'LocalKeyDB', 'GroupList', 'MessageLog', 'PendingKeys', 'EmojiFavorites', 'TxWindow',
                                 'ScheduledMessages', 'TransmitterBackend'):
                        constructors[name] = boundaries.enter_context(patch.object(backend_startup, name))
                    processes = [Mock(), Mock(), Mock(), Mock(), Mock()]
                    process_factory = boundaries.enter_context(patch.object(backend_startup, Process.__name__,
                                                                            side_effect=processes))
                    gateway  = constructors['Gateway'].return_value
                    settings = constructors['Settings'].return_value
                    gateway.settings.require_resends = saved_resends

                    backend = BackendStartup(arguments)._compose_backend(master_key)
                    queues = constructors['TxQueue'].return_value
                    onion = constructors['OnionService'].return_value
                    contacts = constructors['ContactList'].return_value
                    keys = constructors['KeyStore'].return_value
                    local_key = constructors['LocalKeyDB'].return_value
                    groups = constructors['GroupList'].return_value
                    log = constructors['MessageLog'].return_value
                    pending = constructors['PendingKeys'].return_value
                    scheduled = constructors['ScheduledMessages'].return_value
                    window = constructors['TxWindow'].return_value

                    constructors['TxQueue'].assert_called_once_with()
                    constructors['Gateway'].assert_called_once_with(arguments)
                    constructors['Settings'].assert_called_once_with(master_key, arguments)
                    self.assertIs(settings.require_resends, saved_resends)
                    settings.store_settings.assert_not_called()
                    constructors['OnionService'].assert_called_once_with(master_key, settings)
                    constructors['ContactList'].assert_called_once_with(master_key, settings, onion.profiles)
                    constructors['KeyStore'].assert_called_once_with(master_key, settings, onion.profiles)
                    constructors['LocalKeyDB'].assert_called_once_with(master_key, settings)
                    constructors['GroupList'].assert_called_once_with(master_key, settings, contacts, onion.profiles)
                    constructors['MessageLog'].assert_called_once_with(master_key, settings)
                    constructors['PendingKeys'].assert_called_once_with(master_key, settings.program_id, onion.profiles, settings=settings)
                    constructors['EmojiFavorites'].assert_called_once_with(master_key, settings.program_id)
                    constructors['ScheduledMessages'].assert_called_once_with(master_key)
                    constructors['TxWindow'].assert_called_once_with(contacts, groups)
                    constructors['TransmitterBackend'].assert_called_once_with(
                        queues=queues, settings=settings, gateway=gateway, contact_list=contacts, key_store=keys,
                        local_key_db=local_key, group_list=groups, window=window, message_log=log, pending_keys=pending,
                        emoji_favorites=constructors['EmojiFavorites'].return_value,
                        scheduled_messages=scheduled,
                        master_key=master_key, onion_service=onion, process_list=processes,
                        _relay_setup_accent_color=settings.accent_color)
                    expected_processes = (
                        ('sender', backend_startup.process_sender, (queues, settings, gateway, keys, local_key)),
                        ('log_writer', backend_startup.process_log_writer, (queues, settings, log)),
                        ('noise_message_generator', backend_startup.process_noise_message_generator, (queues,)),
                        ('noise_command_generator', backend_startup.process_noise_command_generator, (queues,)),
                        ('scheduled_messages', backend_startup.process_scheduled_messages,
                         (queues.scheduled_message_deadline, queues.scheduled_messages_due, scheduled.next_send_at.return_value)))
                    self.assertEqual(process_factory.call_count, 5)
                    for call, (name, target, process_arguments) in zip(process_factory.call_args_list, expected_processes):
                        self.assertEqual(call.args, ())
                        self.assertEqual(call.kwargs, dict(name=name, target=target, args=process_arguments))
                    for process in processes:
                        process.start.assert_not_called()
                    self.assertIs(backend, constructors['TransmitterBackend'].return_value)
                    self.assertIsNot(backend, previous_backend)
                    previous_backend = backend


if __name__ == '__main__':
    unittest.main()
