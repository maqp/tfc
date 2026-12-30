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

import threading
import unittest

from multiprocessing.queues import Queue as ProcessQueue
from queue import Queue
from typing import cast
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication

from src.backend.relay.relay_program import RelayProgram
from src.common.exceptions import CriticalError, SerialInterfaceError
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsRelay
from src.common.queues import RelayQueue
from src.common.statics import MonitorQueueSignal, ProgramID
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun
from src.database.db_settings_relay import RelaySettings
from src.gui.relay.application_shell.runtime import RelayStartupSignals
from src.gui.relay.application_shell.window_shell import RelayMainWindow


class TestRelayRuntime(unittest.TestCase):
    """Exercise startup threads, native signals and polling on the real Relay window."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the GUI application for queued worker results."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a real shell and a backend with isolated process/IPC boundaries."""
        self.arguments = LaunchArgumentsRelay(BoolLocalTest(True), BoolDataDiodeSockets(False),
                                              BoolQubes(False), BoolTestRun(False))
        with patch('src.gui.relay.application_shell.window_shell.load_cached_accent_color', return_value='#cc6699'):
            self.window = RelayMainWindow(self.arguments)
        self.window.show()
        self.backend = Mock(spec=RelayProgram)
        self.backend.gateway = Mock(spec=Gateway)
        self.backend.gateway.settings = Mock(program_id=ProgramID.RP, settings_reset_warning='')
        self.backend.relay_settings = Mock(spec=RelaySettings, require_resends=False)
        self.backend.queues = Mock(spec=RelayQueue)
        self.monitor: Queue[object] = Queue()
        self.backend.queues.to_process_monitor = cast('ProcessQueue[MonitorQueueSignal]', cast(object, self.monitor))
        self.backend.contact_circuits = {}
        self.backend.active_profile_address = ''
        self.backend.configure_mock(**{
            'drain_packet_tracking_events.return_value': [], 'drain_packet_tracking_history_clear.return_value': False,
            'drain_accent_colors.return_value': [], 'drain_profiles.return_value': False,
            'drain_profile_statuses.return_value': False, 'drain_onion_circuits.return_value': False,
            'drain_tor_status.return_value': [], 'drain_address.return_value': False,
            'drain_relay_setup_completed.return_value': False, 'drain_confirmation_code_consumed.return_value': False,
            'drain_log_events.return_value': [], 'drain_process_failures.return_value': [],
            'drain_buffer_key.return_value': [], 'drain_contact_updates.return_value': [],
            'drain_contact_requests.return_value': [], 'drain_partial_tfc_addresses.return_value': [],
            'drain_migration_requests.return_value': [], 'drain_migration_responses.return_value': [],
            'drain_migration_request_closures.return_value': [], 'drain_migration_response_closures.return_value': [],
            'drain_partial_address_changes.return_value': [],
            'drain_public_keys.return_value': [], 'drain_deleted_public_keys.return_value': [],
            'drain_partial_public_keys.return_value': [], 'drain_fingerprints.return_value': [],
            'drain_group_events.return_value': [], 'drain_group_refresh_events.return_value': [],
        })
        self.workers: list[threading.Thread] = []
        self.cache_patch = patch('src.gui.common.packet_tracking.page.load_persisted_packet_tracking_rows', return_value=[])
        self.cache_patch.start()
        self.addCleanup(self.cache_patch.stop)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Stop native polling and ensure no startup thread outlives its shell."""
        for worker in self.workers:
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
        self.window.stop_runtime_timers()
        self.window._backend = None
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def create_backend(self, arguments: LaunchArgumentsRelay) -> RelayProgram:
        """Record the actual worker thread at the backend construction boundary."""
        self.assertIs(arguments, self.arguments)
        self.workers.append(threading.current_thread())
        return cast(RelayProgram, self.backend)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Asynchronous startup and activation               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_start_is_single_flight_and_activates_only_after_process_start(self) -> None:
        """Build off the UI thread and publish the backend only after starting workers."""
        caller = threading.current_thread()

        def start_processes() -> None:
            """Check that worker activation precedes authoritative GUI publication."""
            self.assertIsNone(self.window.backend)
            self.assertIs(threading.current_thread(), caller)

        self.backend.start_processes.side_effect = start_processes
        with patch.object(RelayProgram, 'create', side_effect=self.create_backend) as create:
            self.window.start_backend()
            signals = self.window._startup_signals
            self.assertIsInstance(signals, RelayStartupSignals)
            started = QSignalSpy(signals.started)
            self.window.start_backend()
            self.app.processEvents()
            if self.window.backend is None:
                started.wait(1000)
            self.app.processEvents()
            self.assertIs(self.window.backend, self.backend)
            self.assertFalse(self.window.backend_starting)
            self.assertTrue(self.window._poll_timer.isActive())
            self.window.stop_runtime_timers()
            self.window.start_backend()
            create.assert_called_once_with(self.arguments)
        self.backend.start_processes.assert_called_once_with()
        self.assertEqual(len(self.workers), 1)
        self.assertIsNot(self.workers[0], caller)
        self.assertTrue(self.workers[0].daemon)

    def test_construction_errors_emit_failure_and_leave_runtime_unpublished(self) -> None:
        """Report startup boundary errors including dependency exits without starting processes."""
        with patch('src.common.exceptions.graceful_exit'):
            critical = CriticalError('Critical startup error')
        for error in (critical, OSError('Socket unavailable'), RuntimeError('Setup failed'),
                      SystemExit('Dependency exited'), ValueError('Invalid launch')):
            with self.subTest(error=type(error).__name__):
                signals = RelayStartupSignals(self.window)
                failed = QSignalSpy(signals.failed)
                started = QSignalSpy(signals.started)
                signals.failed.connect(self.window._backend_start_failed)
                with patch.object(RelayProgram, 'create', side_effect=error):
                    self.window._create_backend_in_background(signals)
                self.assertEqual(failed.count(), 1)
                self.assertEqual(failed.at(0), [str(error)])
                self.assertEqual(started.count(), 0)
                self.assertIsNone(self.window.backend)
                self.assertFalse(self.window.backend_starting)
                self.assertIn('Relay backend startup failed: ' + str(error), self.window._log.toPlainText())
        self.backend.start_processes.assert_not_called()

    def test_real_serial_exit_opens_shared_popup_without_publishing_backend(self) -> None:
        completed = threading.Event()

        def fail_create(_arguments):
            """Simulate a serial startup failure on the background thread."""
            self.workers.append(threading.current_thread())
            try:
                raise SerialInterfaceError(SerialInterfaceError.DISCONNECTED)
            finally:
                completed.set()

        with (patch.object(RelayProgram, 'create', side_effect=fail_create), patch('builtins.print')):
            self.window.start_backend()
            self.assertTrue(completed.wait(3))
            self.workers[0].join(timeout=3)
            self.assertFalse(self.workers[0].is_alive())
            self.app.processEvents()
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.backend_starting)
        dialog = self.window._serial_monitor._dialog
        assert dialog is not None
        self.assertEqual(dialog.message.text(), SerialInterfaceError.DISCONNECTED)

    def test_process_start_failure_stops_partial_workers_without_publication(self) -> None:
        """Retire partially started processes and keep startup failure visible."""
        self.backend.start_processes.side_effect = OSError('Process unavailable')
        self.window._backend_started(cast(RelayProgram, self.backend))
        self.backend.start_processes.assert_called_once_with()
        self.backend.stop_processes.assert_called_once_with()
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.backend_starting)
        self.assertIn('Relay backend startup failed: Process unavailable', self.window._log.toPlainText())
        self.assertFalse(self.window._poll_timer.isActive())

    def test_close_during_creation_discards_late_backend_and_failure(self) -> None:
        """A startup result arriving after native close cannot activate workers or append late errors."""
        entered = threading.Event()
        release = threading.Event()

        def create(arguments: LaunchArgumentsRelay) -> RelayProgram:
            """Hold real background creation until the GUI has closed."""
            backend = self.create_backend(arguments)
            entered.set()
            self.assertTrue(release.wait(2))
            return backend

        with patch.object(RelayProgram, 'create', side_effect=create):
            self.window.start_backend()
            self.assertTrue(entered.wait(1))
            try:
                self.window.close()
            finally:
                release.set()
            self.workers[0].join(timeout=2)
            self.app.processEvents()
        self.backend.start_processes.assert_not_called()
        self.backend.stop_processes.assert_called_once_with()
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.backend_starting)
        previous_log = self.window._log.toPlainText()
        self.window._backend_start_failed('Late failure')
        self.assertEqual(self.window._log.toPlainText(), previous_log)
        with patch.object(RelayProgram, 'create') as create_again:
            self.window.start_backend()
        create_again.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Runtime refresh and shutdown                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_poll_consumes_backend_views_in_dependency_order(self) -> None:
        """Keep real view refreshes while isolating backend queue drains."""
        self.window._backend = cast(RelayProgram, self.backend)
        self.window._poll_backend()
        calls = [invocation[0] for invocation in self.backend.mock_calls]
        self.assertLess(calls.index('drain_packet_tracking_events'), calls.index('drain_profiles'))
        self.assertLess(calls.index('drain_profiles'), calls.index('drain_log_events'))
        self.assertLess(calls.index('drain_log_events'), calls.index('drain_group_events'))
        self.assertIn('drain_group_refresh_events', calls)
        self.backend.stop_processes.assert_not_called()

    def test_monitor_ignores_empty_and_unrelated_commands_but_closes_for_exit_or_wipe(self) -> None:
        """Read each exit or wipe command once and ignore unrelated queue values."""
        self.window._poll_backend()
        self.window._poll_process_monitor()
        self.window._backend = cast(RelayProgram, self.backend)
        self.window._poll_process_monitor()
        self.assertTrue(self.window.isVisible())
        self.monitor.put('unrelated')
        self.window._poll_process_monitor()
        self.assertTrue(self.window.isVisible())
        for command in (MonitorQueueSignal.EXIT, MonitorQueueSignal.WIPE):
            with self.subTest(command=command):
                self.window.show()
                self.monitor.put(command)
                self.window._poll_process_monitor()
                self.assertFalse(self.window.isVisible())
        self.assertEqual(self.backend.stop_processes.call_count, 2)

    def test_stop_marks_runtime_closed_and_stops_current_workers(self) -> None:
        """Stop the exact active backend and reject any subsequent startup result."""
        self.window._backend = cast(RelayProgram, self.backend)
        self.window.stop_backend()
        self.assertTrue(self.window._closing)
        self.backend.stop_processes.assert_called_once_with()

    def test_poll_honors_exit_and_wipe_before_checking_worker_health(self) -> None:
        """Close on exit or wipe and treat the resulting worker exits as expected."""
        self.window._backend = cast(RelayProgram, self.backend)
        for command in (MonitorQueueSignal.EXIT, MonitorQueueSignal.WIPE):
            with self.subTest(command=command):
                self.window._closing = False
                self.window.show()
                self.monitor.put(command)
                self.window._poll_backend()
                self.assertFalse(self.window.isVisible())
                self.assertTrue(self.window._closing)
                self.assertEqual(self.window.wipe_requested, command is MonitorQueueSignal.WIPE)
        self.backend.check_processes.assert_not_called()
        self.assertEqual(self.backend.stop_processes.call_count, 2)

    def test_worker_failure_stops_polling_and_closes_even_when_the_error_dialog_fails(self) -> None:
        """Stop failed workers before reporting the error and always close the shell."""
        self.window._backend = cast(RelayProgram, self.backend)
        self.backend.check_processes.side_effect = RuntimeError('Worker exited')

        for dialog_error in (None, RuntimeError('Dialog failed')):
            with self.subTest(dialog_error=dialog_error):
                self.window._closing = False
                self.window.show()
                self.window._poll_timer.start()
                self.window._packet_warning_blink_timer.start()

                def show_error(window  : RelayMainWindow,
                               title   : str,
                               message : str,
                               ) -> None:
                    """Check that polling and worker shutdown precede the modal error report."""
                    self.assertIs(window, self.window)
                    self.assertEqual(title, 'Relay stopped')
                    self.assertEqual(message, 'Worker exited\n\nRelay has stopped. Restart Relay to resume communication.')
                    self.assertFalse(window._poll_timer.isActive())
                    self.assertFalse(window._packet_warning_blink_timer.isActive())
                    self.assertTrue(window._closing)
                    self.backend.stop_processes.assert_called()
                    if dialog_error is not None:
                        raise dialog_error

                with patch('src.gui.relay.application_shell.runtime.QMessageBox.critical',
                           side_effect=show_error) as critical:
                    if dialog_error is None:
                        self.window._poll_backend()
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'Dialog failed'):
                            self.window._poll_backend()
                critical.assert_called_once()
                self.assertFalse(self.window.isVisible())
                self.backend.drain_packet_tracking_events.assert_not_called()
                self.backend.drain_profiles.assert_not_called()


if __name__ == '__main__':
    unittest.main()
