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
import unittest

from dataclasses import replace
from multiprocessing import Process
from multiprocessing.process import BaseProcess
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, SignalInstance
from PySide6.QtGui import QIcon
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QSplitter

from src.common.launch_args import LaunchArgumentsLocalTest
from src.common.statics import MonitorQueueSignal, ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, IntLocalTestProfile
from src.gui.common.serial_interface import SerialInterfaceDialog
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.common.widgets.buttons import ActionButton
from src.gui.local_testing import local_testing as local
from src.gui.local_testing.data_diode_sim import DataDiodePanel, DataDiodeSimulatorSettings, DIODE_COLUMN_WIDTH
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend


class TestLocalTesting(unittest.TestCase):
    """Exercise the real three-program composition with process and storage boundaries isolated."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one native application for the embedded program pages."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prevent actual database access, socket binding, backend launch and child termination."""
        self.windows: list[local.LocalTestMainWindow] = []
        self.arguments = LaunchArgumentsLocalTest(local_test_user='Alice', e2e_test_port_number=23456)
        self.start_relay_backend = Mock()
        for target, kwargs in (
                ('src.gui.common.master_key_login.MasterKey.login_database_exists', {'return_value': False}),
                ('src.gui.local_testing.data_diode_sim.DataDiodeBridge.start', {}),
                ('src.gui.local_testing.local_testing.RelayMainWindow.start_backend', {'new': self.start_relay_backend}),
                ('src.gui.local_testing.local_testing.load_diode_settings', {'return_value': {}}),
                ('src.gui.local_testing.local_testing.multiprocessing.active_children', {'return_value': []}),
                ('src.gui.local_testing.local_testing.shred_databases', {}),
                ('PySide6.QtWidgets.QApplication.quit', {})):
            boundary = patch(target, **kwargs)
            boundary.start()
            self.addCleanup(boundary.stop)

    def tearDown(self) -> None:
        """Stop each owned runtime before retiring its Qt children and callbacks."""
        for window in self.windows:
            window.shutdown_runtime()
            window.close()
            window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def window(self,
               *,
               diodes      : bool = False,
               profile     : int  = 1,
               launch_test : bool = False,
               ) -> local.LocalTestMainWindow:
        """Construct the actual program shells under one visible wrapper."""
        arguments = replace(self.arguments, data_diode_sockets=BoolDataDiodeSockets(diodes),
                            local_test_profile=IntLocalTestProfile(profile), launch_test=launch_test)
        window = local.LocalTestMainWindow(arguments)
        self.windows.append(window)
        window.resize(1600, 1000)
        window.show()
        self.app.processEvents()
        return window

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profiles_preserve_program_order_diode_direction_and_equal_panes(self) -> None:
        """Mirroring changes positions and diode orientations, never the socket identities."""
        self.assertEqual(local.local_test_window_title(''), 'TFC - Local Testing Mode')

        for diodes in (False, True):
            for profile in (1, 2):
                with self.subTest(diodes=diodes, profile=profile):
                    window = self.window(diodes=diodes, profile=profile)
                    left = window._left_splitter
                    self.assertEqual(window.windowTitle(), 'TFC - Local Testing Mode (Alice)')
                    self.assertIs(left.widget(0), window.receiver)
                    self.assertIs(left.widget(1), window.transmitter)
                    expected = [left, window.relay]
                    if diodes:
                        diode = cast(QSplitter, window._diode_splitter)
                        expected.insert(1, diode)
                        self.assertEqual(diode.width(), DIODE_COLUMN_WIDTH)
                        for panel, key in zip(window._diode_panels, ('relay_to_destination', 'source_to_relay')):
                            link = window._diode_links[key]
                            self.assertEqual((panel._bridge._input_socket, panel._bridge._output_socket),
                                             (link.address('/dev/ttyUSB0', 'input'),
                                              link.address('/dev/ttyUSB0', 'output')))
                        self.assertEqual(diode.sizes(), left.sizes())
                    if profile == 2:
                        expected.reverse()
                    self.assertEqual([window._root_splitter.widget(i) for i in range(len(expected))], expected)
                    self.assertLessEqual(abs(left.sizes()[0] - left.sizes()[1]), 1)
                    self.assertTrue(window._program_liveness_timer.isActive())
                    self.assertEqual(window._program_liveness_timer.interval(), 250)
                    window.shutdown_runtime()

    def test_missing_logo_preserves_the_complete_local_test_workspace(self) -> None:
        """An unavailable optional icon cannot prevent construction of the embedded programs."""
        with patch('src.gui.local_testing.local_testing.application_icon', return_value=QIcon()):
            window = self.window()
        self.assertTrue(window.windowIcon().isNull())
        self.assertEqual(window.windowTitle(), 'TFC - Local Testing Mode (Alice)')
        self.assertTrue(window.receiver.isVisible())
        self.assertTrue(window.transmitter.isVisible())
        self.assertTrue(window.relay.isVisible())

    def test_launch_arguments_bind_exact_program_profile_and_forward_relay_port_only(self) -> None:
        """All embedded programs share local settings, while only Relay receives its integration port."""
        tx = local._transmitter_args(self.arguments)
        rx = local._receiver_args(self.arguments)
        relay = local._relay_args(self.arguments)
        self.assertEqual((tx.program_name, tx.program_id), (ProgramName.TRANSMITTER, ProgramID.TX))
        self.assertEqual((rx.program_name, rx.program_id), (ProgramName.RECEIVER, ProgramID.RX))
        self.assertEqual(relay.e2e_test_port_number, 23456)
        for arguments in (tx, rx, relay):
            self.assertTrue(arguments.local_test)
            self.assertFalse(arguments.qubes)
            self.assertFalse(arguments.test_run)
            self.assertEqual(arguments.local_test_profile, self.arguments.local_test_profile)
            self.assertIs(arguments.data_diode_sockets, self.arguments.data_diode_sockets)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_show_program_windows_detaches_all_program_panes(self) -> None:
        """Show each program in an independent window on the wrapper's screen."""
        window   = self.window()
        programs = (window.transmitter, window.relay, window.receiver)
        window.hide()

        self.addCleanup(QCoreApplication.sendPostedEvents, None, QEvent.Type.DeferredDelete)
        for program in programs:
            self.addCleanup(program.deleteLater)

        window.show_program_windows()

        self.assertFalse(window.isVisible())
        for program in programs:
            self.assertIsNone(program.parentWidget())
            self.assertTrue(program.isWindow())
            self.assertTrue(program.isVisible())
            self.assertIs(program.screen(), window.screen())

    def test_native_splitter_moves_align_rows_without_recursive_move_signals(self) -> None:
        """Both draggable handles update the other column with one user-move notification."""
        window = self.window(diodes=True)
        left, diode = window._left_splitter, cast(QSplitter, window._diode_splitter)
        left_moves, diode_moves = QSignalSpy(left.splitterMoved), QSignalSpy(cast(SignalInstance, cast(object, diode.splitterMoved)))
        left.moveSplitter(650, 1)
        self.assertEqual(left.sizes(), diode.sizes())
        self.assertEqual((left_moves.count(), diode_moves.count()), (1, 0))
        diode.moveSplitter(450, 1)
        self.assertEqual(left.sizes(), diode.sizes())
        self.assertEqual((left_moves.count(), diode_moves.count()), (1, 1))

    def test_settings_updates_preserve_the_other_direction(self) -> None:
        """The panel-bound sink retains independent settings without writing JSON."""
        window = self.window(diodes=True)
        other = window._diode_settings['source_to_relay']
        draft = DataDiodeSimulatorSettings(packet_drop_rate=25)
        with patch('src.gui.local_testing.local_testing.save_diode_settings') as save:
            window._diode_panels[0]._settings_sink('relay_to_destination', draft)
        self.assertIs(window._diode_settings['relay_to_destination'], draft)
        self.assertIs(window._diode_settings['source_to_relay'], other)
        save.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_liveness_addresses_for_widgets_startup_and_workers_then_closes_the_wrapper(self) -> None:
        """Hidden windows remain alive during startup or while a backend worker exists."""
        window = self.window()
        window._close_when_programs_exit()
        self.assertTrue(window.isVisible())
        for program in (window.receiver, window.transmitter, window.relay):
            program.hide()
        window.transmitter._backend_starting = True
        self.assertTrue(window._program_is_alive(window.transmitter))
        window.transmitter._backend_starting = False
        backend = Mock(spec=TransmitterBackend)
        worker = Mock(spec=BaseProcess)
        worker.is_alive.return_value = True
        backend.process_list = [cast(Process, cast(object, worker))]
        window.transmitter._backend = backend
        self.assertTrue(window._program_is_alive(window.transmitter))
        window.transmitter._backend = None
        window._close_when_programs_exit()
        self.assertFalse(window.isVisible())
        self.assertFalse(window._program_liveness_timer.isActive())
        window.close()

    def test_shutdown_forces_declined_closes_and_continues_after_independent_failures(self) -> None:
        """One failing widget, backend or diode cannot prevent sibling cleanup and a requested Receiver wipe."""
        window = self.window(diodes=True)
        backend = Mock(spec=TransmitterBackend)
        backend.process_list = []
        backend.queues = Mock()
        backend.queues.to_process_monitor.get_nowait.return_value = MonitorQueueSignal.WIPE
        window.transmitter._backend = backend
        window.transmitter.exit_delivery_completed.disconnect(window.close)
        window.transmitter._poll_exit_delivery()
        self.assertTrue(window.transmitter.wipe_requested)
        backend.stop_processes.side_effect = OSError('worker unavailable')
        window.transmitter._wait_for_exit_delivery()
        # Raise before Qt enters closeEvent because an escaping exception can corrupt later Qt callbacks.
        # noinspection PyUnresolvedReferences
        with patch.object(window.receiver, 'close', side_effect=KeyboardInterrupt), \
                patch.object(window._diode_panels[0], 'stop', side_effect=OSError('closed socket')), \
                patch.object(window._diode_panels[1], 'stop') as stop_other, \
                patch('src.gui.local_testing.local_testing.shred_databases') as shred:
            window.shutdown_runtime()
            window.shutdown_runtime()
        self.assertFalse(window.receiver.isVisible())
        self.assertFalse(window.transmitter.isVisible())
        self.assertFalse(window.transmitter._exit_timer.isActive())
        stop_other.assert_called_once_with()
        self.assertEqual(shred.call_args_list, [call(ProgramID.RX), call(ProgramID.TX)])
        self.assertTrue(window._shutdown_complete)

    def test_shutdown_continues_when_forced_program_cleanup_fails(self) -> None:
        """Close the remaining programs and reap child processes after a forced close fails."""
        window = self.window()

        # PyCharm does not resolve the methods on the embedded Transmitter window.
        # noinspection PyUnresolvedReferences
        with (patch.object(window.transmitter, 'close', return_value=False),
              patch.object(window.transmitter, 'stop_runtime_timers', side_effect=OSError('timer unavailable')) as stop,
              patch.object(window, 'terminate_active_children') as reap_children):
            window.shutdown_runtime()

        stop.assert_called_once_with()
        self.assertFalse(window.receiver.isVisible())
        self.assertFalse(window.relay.isVisible())
        reap_children.assert_called_once_with()

    def test_process_cleanup_skips_unstarted_workers_and_kills_only_survivors(self) -> None:
        """Termination precedes joins and escalation; unstarted processes receive no process operations."""
        fresh, stopped, stubborn = (Mock(spec=BaseProcess) for _ in range(3))
        fresh.pid = None
        stopped.pid, stubborn.pid = 11, 12
        stopped.is_alive.return_value = False
        stubborn.is_alive.return_value = True
        local.LocalTestMainWindow._terminate_process_list([fresh, stopped, stubborn])
        fresh.is_alive.assert_not_called()
        fresh.join.assert_not_called()
        stopped.terminate.assert_not_called()
        stopped.kill.assert_not_called()
        stubborn.terminate.assert_called_once_with()
        stubborn.kill.assert_called_once_with()
        self.assertEqual(stubborn.join.call_args_list, [call(timeout=0.5), call(timeout=0.5)])

    def test_process_cleanup_tolerates_os_failures_and_rechecks_new_active_children(self) -> None:
        """A failed operation cannot strand later workers or interrupt the bounded final sweep."""
        worker = Mock(spec=BaseProcess)
        worker.pid = 12
        worker.is_alive.return_value = True
        worker.terminate.side_effect = OSError('terminate failed')
        worker.kill.side_effect = KeyboardInterrupt
        worker.join.side_effect = OSError('join failed')
        with patch('src.gui.local_testing.local_testing.multiprocessing.active_children', side_effect=[OSError('enumeration failed'), [worker], []]) as active:
            local.LocalTestMainWindow.terminate_active_children()
        self.assertEqual(active.call_count, 3)
        self.assertEqual(worker.join.call_count, 2)
        worker.kill.assert_called_once_with()
        worker.reset_mock()
        with patch('src.gui.local_testing.local_testing.multiprocessing.active_children',
                   return_value=[worker]) as active:
            local.LocalTestMainWindow.terminate_active_children()
        self.assertEqual(active.call_count, 3)
        self.assertEqual(worker.join.call_count, 6)

    def test_launch_test_shows_workspace_without_starting_relay_or_ready_callback(self) -> None:
        """Delegate launch checking with all program panes visible and no backend startup."""
        window = self.window(launch_test=True)
        self.start_relay_backend.assert_not_called()

        ready = Mock()
        with (patch('src.gui.local_testing.local_testing.process_arguments_local_test',
                    return_value=replace(self.arguments, launch_test=True)),
              patch('src.gui.local_testing.local_testing.setup_working_dir'),
              patch('src.gui.local_testing.local_testing.configure_multiprocessing_start_method'),
              patch('src.gui.local_testing.local_testing.print_terminal_banner'),
              patch('src.gui.local_testing.local_testing.configure_application_identity'),
              patch('src.gui.local_testing.local_testing.apply_dark_theme'),
              patch('src.gui.local_testing.local_testing.LocalTestMainWindow', return_value=window),
              patch('src.gui.local_testing.local_testing.run_launch_test', return_value=23) as launch_test,
              patch('PySide6.QtWidgets.QApplication.exec') as execute):
            self.assertEqual(local.run_local_test_gui(ready), 23)

        launch_test.assert_called_once_with(self.app, window)
        self.assertTrue(window.isMaximized())
        ready.assert_not_called()
        execute.assert_not_called()

    def test_entrypoint_owns_ready_callback_and_always_finalizes_after_event_loop(self) -> None:
        """A reused application receives one ready callback and retains no stale quit finalizer."""
        for fail in (False, True):
            with self.subTest(fail=fail):
                window = self.window()
                ready = Mock()
                def execute() -> int:
                    """Deliver scheduled GUI callbacks before the event loop returns or fails."""
                    self.app.processEvents()
                    if fail:
                        raise KeyboardInterrupt
                    return 7
                with patch('src.gui.local_testing.local_testing.process_arguments_local_test', return_value=self.arguments), \
                        patch('src.gui.local_testing.local_testing.setup_working_dir') as setup, \
                        patch('src.gui.local_testing.local_testing.configure_multiprocessing_start_method'), \
                        patch('src.gui.local_testing.local_testing.print_terminal_banner'), \
                        patch('src.gui.local_testing.local_testing.configure_application_identity') as identity, \
                        patch('src.gui.local_testing.local_testing.apply_dark_theme'), \
                        patch('src.gui.local_testing.local_testing.LocalTestMainWindow', wraps=local.LocalTestMainWindow) as factory, \
                        patch('PySide6.QtWidgets.QApplication.exec', side_effect=execute):
                    factory.return_value = window
                    if fail:
                        # The factory patch confuses PyCharm; window remains a real Qt owner.
                        # noinspection PyUnresolvedReferences
                        with patch.object(window, 'shutdown_runtime', side_effect=RuntimeError('cleanup failed')):
                            with self.assertRaises(KeyboardInterrupt):
                                local.run_local_test_gui()
                    else:
                        self.assertEqual(local.run_local_test_gui(ready), 7)
                        ready.assert_called_once_with(window)
                        self.assertTrue(window._shutdown_complete)
                identity.assert_called_once_with(self.app, 'tfc-local-test', 'tfc-dev')
                setup.assert_called_once_with(self.arguments.local_test_profile)

    def test_legacy_settings_persist_and_refresh_uses_sender_interfaces(self) -> None:
        """Save socket simulator edits and read each sender's current configured interfaces."""
        window = self.window()
        draft  = DataDiodeSimulatorSettings(packet_drop_rate=25)
        with patch('src.gui.local_testing.local_testing.save_diode_settings') as save:
            window._update_diode_settings('source_to_relay', draft)
        save.assert_called_once_with(window._diode_settings)
        self.assertIs(window._diode_settings['source_to_relay'], draft)
        panel   = Mock(spec=DataDiodePanel)
        other   = Mock(spec=DataDiodePanel)
        backend = Mock(spec=TransmitterBackend)

        backend.gateway = Mock()
        backend.gateway.settings.serial_interfaces = []
        backend.process_list = []
        window.transmitter._backend = backend
        window._diode_panels = [other, panel]
        window._close_when_programs_exit()
        panel.set_interfaces.assert_called_once_with([])
        other.set_interfaces.assert_not_called()
        window.transmitter._backend = None

    def test_mock_diode_refresh_failure_closes_the_workspace(self) -> None:
        """Contain manager disconnections and close after the warning is dismissed."""
        for error in (EOFError('manager closed'), OSError('connection lost')):
            with self.subTest(error=error):
                window = self.window(diodes=True)
                window._close_when_programs_exit()
                with patch('src.gui.local_testing.local_testing.DataDiodePanel.refresh_local_diodes', side_effect=error), \
                        patch('builtins.print') as report:
                    window._close_when_programs_exit()
                report.assert_not_called()
                dialog = window.findChild(SerialInterfaceDialog)
                assert dialog is not None
                self.assertTrue(dialog.isVisible())
                self.assertEqual(dialog.message.text(),
                                 f'Local diode configuration connection failed: {error}\n'
                                 'Local testing will close when this warning is dismissed.')
                self.assertIn(TEXT_CAUTION, dialog.message.styleSheet())
                self.assertTrue(window.isVisible())
                self.assertFalse(window._program_liveness_timer.isActive())
                close = dialog.findChild(ActionButton)
                assert close is not None
                self.assertEqual(close.text(), 'Close')
                close.click()
                self.assertFalse(window.isVisible())
                self.assertTrue(window._shutdown_complete)
