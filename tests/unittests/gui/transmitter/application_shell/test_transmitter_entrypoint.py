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

import sys
import unittest

from dataclasses import replace
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QMainWindow

from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, IntLocalTestProfile
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.transmitter.application_shell import transmitter_entrypoint


class TestTransmitterEntrypoint(unittest.TestCase):
    """Exercise launch orchestration with real Qt surfaces and isolated process boundaries."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the process's single GUI application."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a real shell surface without starting worker processes."""
        self.window = QMainWindow()
        self.previous_theme = self.app.styleSheet()
        self.arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX, BoolLocalTest(True),
                                            BoolDataDiodeSockets(True), BoolQubes(False),
                                            local_test_profile=IntLocalTestProfile(17))

    def tearDown(self) -> None:
        """Release the shell and its native Qt resources."""
        self.window.close()
        self.app.setStyleSheet(self.previous_theme)
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_and_process_setup_precede_themed_shell_and_event_loop(self) -> None:
        """Preserve parsed launch flags and show a themed surface before entering Qt."""
        calls = Mock()

        def enter_event_loop() -> int:
            """Observe the real themed shell at Qt's process-blocking boundary."""
            self.assertTrue(self.window.isVisible())
            self.assertTrue(self.app.styleSheet())
            return 23

        with patch('src.gui.transmitter.application_shell.transmitter_entrypoint.process_arguments_tcb', return_value=self.arguments) as parse, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.setup_working_dir') as directory, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_multiprocessing_start_method') as processes, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.QApplication', return_value=self.app) as application, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_application_identity') as identity, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.apply_dark_theme', wraps=apply_dark_theme) as theme, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.TransmitterWindowShell', return_value=self.window) as shell, \
                patch.object(self.app, 'exec', side_effect=enter_event_loop) as event_loop, \
                patch.object(sys, 'argv', ['transmitter.py', '-l', '-d', '-p', '17']):
            for name, boundary in (('parse', parse), ('directory', directory), ('processes', processes),
                                   ('application', application), ('identity', identity), ('theme', theme), ('shell', shell),
                                   ('event_loop', event_loop)):
                calls.attach_mock(boundary, name)
            result = transmitter_entrypoint.run_transmitter_program()
        self.assertEqual(result, 23)
        self.assertEqual(calls.mock_calls,
                         [call.parse(ProgramID.TX), call.directory(IntLocalTestProfile(17)), call.processes(),
                          call.application(['transmitter.py']), call.identity(self.app, 'tfc-transmitter'), call.theme(self.app), call.shell(self.arguments),
                          call.event_loop()])
        self.assertTrue(self.window.isVisible())
        self.assertTrue(self.app.styleSheet())
        self.assertIs(shell.call_args.args[0], self.arguments)

    def test_launch_test_delegates_after_showing_window_without_entering_normal_event_loop(self) -> None:
        """Return the launch-test result without installing normal shutdown behavior."""
        arguments = replace(self.arguments, launch_test=True)
        app       = Mock()

        def run_launch_test(application: QApplication, window: QMainWindow) -> int:
            """Require the shell to be visible before the launch probe starts."""
            self.assertIs(application, app)
            self.assertIs(window, self.window)
            self.assertTrue(window.isVisible())
            return 19

        with (patch('src.gui.transmitter.application_shell.transmitter_entrypoint.process_arguments_tcb', return_value=arguments),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.setup_working_dir'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_multiprocessing_start_method'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.QApplication', return_value=app),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_application_identity'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.apply_dark_theme'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.TransmitterWindowShell', return_value=self.window) as shell,
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.run_launch_test', side_effect=run_launch_test) as launch_test,
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.shred_databases') as shred):
            self.assertEqual(transmitter_entrypoint.run_transmitter_program(), 19)

        shell.assert_called_once_with(arguments)
        launch_test.assert_called_once_with(app, self.window)
        app.exec.assert_not_called()
        app.aboutToQuit.connect.assert_not_called()
        shred.assert_not_called()

    def test_unavailable_profile_directory_prevents_process_and_gui_creation(self) -> None:
        """Fail before constructing a GUI in an unintended profile directory."""
        with patch('src.gui.transmitter.application_shell.transmitter_entrypoint.process_arguments_tcb', return_value=self.arguments), \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.setup_working_dir', side_effect=OSError('Profile unavailable')), \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_multiprocessing_start_method') as processes, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.QApplication') as application, \
                patch('src.gui.transmitter.application_shell.transmitter_entrypoint.TransmitterWindowShell') as shell:
            with self.assertRaisesRegex(OSError, 'Profile unavailable'):
                transmitter_entrypoint.run_transmitter_program()
        processes.assert_not_called()
        application.assert_not_called()
        shell.assert_not_called()

    def test_quit_preserves_wipe_intent_and_requires_workers_to_stop_before_shredding(self) -> None:
        """Shred only after a confirmed wipe and refuse destruction while a worker lives."""
        stopped = Mock()
        running = Mock()
        stopped.is_alive.return_value = False
        running.is_alive.return_value = True

        arguments = replace(self.arguments, qubes=BoolQubes(True))
        for name, wipe_requested, backend in (
                ('normal', False, Mock(process_list=[running])),
                ('absent', True, None),
                ('empty', True, Mock(process_list=[])),
                ('stopped', True, Mock(process_list=[stopped])),
                ('running', True, Mock(process_list=[stopped, running]))):
            with self.subTest(shutdown=name):
                app    = Mock()
                window = Mock(backend=backend, wipe_requested=wipe_requested)

                def quit_event_loop() -> int:
                    """Record wipe intent before the closed window releases its state."""
                    callback = app.aboutToQuit.connect.call_args.args[0]
                    callback()
                    window.wipe_requested = False
                    return 23

                def shred_databases(program_id: ProgramID) -> None:
                    """Require event-loop completion and callback release before destruction."""
                    self.assertIs(program_id, ProgramID.TX)
                    self.assertFalse(window.wipe_requested)
                    app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])

                app.exec.side_effect = quit_event_loop
                with (patch('src.gui.transmitter.application_shell.transmitter_entrypoint.process_arguments_tcb', return_value=arguments),
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.setup_working_dir'),
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_multiprocessing_start_method'),
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.QApplication', return_value=app),
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_application_identity') as identity,
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.apply_dark_theme'),
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.TransmitterWindowShell', return_value=window),
                      patch('src.gui.transmitter.application_shell.transmitter_entrypoint.shred_databases', side_effect=shred_databases) as shred):
                    if name == 'running':
                        with self.assertRaisesRegex(RuntimeError, 'Wipe failed: Transmitter workers are still running.'):
                            transmitter_entrypoint.run_transmitter_program()
                        shred.assert_not_called()
                    else:
                        self.assertEqual(transmitter_entrypoint.run_transmitter_program(), 23)
                        if wipe_requested:
                            shred.assert_called_once_with(ProgramID.TX)
                        else:
                            shred.assert_not_called()

                identity.assert_called_once_with(app, 'tfc-transmitter-qubes')
                app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])

    def test_event_loop_failure_disconnects_quit_callback_without_shredding(self) -> None:
        """Release the shutdown callback, preserve local data, and raise the event-loop error."""
        app = Mock()
        app.exec.side_effect = RuntimeError('Event loop failed')
        window = Mock(wipe_requested=True)
        with (patch('src.gui.transmitter.application_shell.transmitter_entrypoint.process_arguments_tcb', return_value=self.arguments),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.setup_working_dir'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_multiprocessing_start_method'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.QApplication', return_value=app),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.configure_application_identity'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.apply_dark_theme'),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.TransmitterWindowShell', return_value=window),
              patch('src.gui.transmitter.application_shell.transmitter_entrypoint.shred_databases') as shred):
            with self.assertRaisesRegex(RuntimeError, 'Event loop failed'):
                transmitter_entrypoint.run_transmitter_program()

        app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])
        shred.assert_not_called()


if __name__ == '__main__':
    unittest.main()
