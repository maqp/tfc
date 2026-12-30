"""Test Receiver launch identity and process/application startup ordering.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from dataclasses import replace
from unittest.mock import call, Mock, patch

from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import ProgramID, ProgramName, ShellCommand
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun, IntLocalTestProfile
from src.gui.receiver.application_shell.receiver_entrypoint import process_receiver_arguments, run_receiver_program


class TestReceiverEntrypoint(unittest.TestCase):
    """Intercept process-global startup boundaries without changing directories or entering the GUI event loop."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_receiver_arguments_request_fixed_identity_and_preserve_profile_flags(self) -> None:
        """Receiver startup cannot accidentally bind to Transmitter databases or another local profile."""
        for profile, enabled in ((1, False), (17, True)):
            with self.subTest(profile=profile):
                parsed = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(enabled),
                                             BoolDataDiodeSockets(not enabled), BoolQubes(enabled),
                                             BoolTestRun(not enabled), IntLocalTestProfile(profile))
                with patch('src.gui.receiver.application_shell.receiver_entrypoint.process_arguments_tcb',
                           return_value=parsed) as parse:
                    actual = process_receiver_arguments()
                parse.assert_called_once_with(ProgramID.RX)
                self.assertIs(actual.program_name, ProgramName.RECEIVER)
                self.assertIs(actual.program_id, ProgramID.RX)
                self.assertEqual((actual.local_test, actual.data_diode_sockets, actual.qubes,
                                  actual.test_run, actual.local_test_profile),
                                 (parsed.local_test, parsed.data_diode_sockets, parsed.qubes,
                                  parsed.test_run, parsed.local_test_profile))
                self.assertIs(parsed.program_id, ProgramID.RX)

    def test_startup_uses_selected_profile_before_gui_and_returns_event_loop_status(self) -> None:
        """Working-directory/process setup precedes construction, styling, showing, and execution."""
        arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(True),
                                       BoolDataDiodeSockets(False), BoolQubes(False), local_test_profile=IntLocalTestProfile(17))
        app, window = Mock(), Mock(wipe_requested=False)
        calls = Mock()

        def quit_event_loop() -> int:
            """Emit normal application shutdown without a wipe request."""
            callback = app.aboutToQuit.connect.call_args.args[0]
            callback()
            return 23

        app.exec.side_effect = quit_event_loop
        with patch('src.gui.receiver.application_shell.receiver_entrypoint.process_receiver_arguments',
                   return_value=arguments) as parse, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.setup_working_dir') as working_dir, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_multiprocessing_start_method') as processes, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.QApplication', return_value=app) as application, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_application_identity') as identity, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.apply_dark_theme') as theme, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.ReceiverWindowShell', return_value=window) as shell, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.shred_databases') as shred, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.sys.argv', ['receiver.py', '-l', '-p', '17']):
            for name, boundary in (('parse', parse), ('directory', working_dir), ('processes', processes),
                                   ('application', application), ('identity', identity), ('theme', theme), ('shell', shell),
                                   ('show', window.show), ('exec', app.exec)):
                calls.attach_mock(boundary, name)
            result = run_receiver_program()
        self.assertEqual(result, 23)
        app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])
        shred.assert_not_called()
        self.assertEqual(calls.mock_calls, [call.parse(), call.directory(IntLocalTestProfile(17)), call.processes(),
                                           call.application(['receiver.py']), call.identity(app, 'tfc-receiver'), call.theme(app), call.shell(arguments),
                                           call.show(), call.exec()])

    def test_launch_test_returns_status_without_entering_normal_event_loop(self) -> None:
        """Show the unauthenticated Receiver and delegate launch checking before wipe setup."""
        arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(False),
                                       BoolDataDiodeSockets(False), BoolQubes(False), launch_test=True)
        app    = Mock()
        window = Mock()
        with (patch('src.gui.receiver.application_shell.receiver_entrypoint.process_receiver_arguments',
                    return_value=arguments),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.setup_working_dir'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_multiprocessing_start_method'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.QApplication', return_value=app),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_application_identity'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.apply_dark_theme'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.ReceiverWindowShell', return_value=window),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.run_launch_test', return_value=23) as launch_test,
              patch('src.gui.receiver.application_shell.receiver_entrypoint.shred_databases') as shred,
              patch('src.gui.receiver.application_shell.receiver_entrypoint.subprocess.run') as poweroff):
            self.assertEqual(run_receiver_program(), 23)

        window.show.assert_called_once_with()
        launch_test.assert_called_once_with(app, window)
        app.exec.assert_not_called()
        app.aboutToQuit.connect.assert_not_called()
        shred.assert_not_called()
        poweroff.assert_not_called()

    def test_confirmed_wipe_requires_all_workers_stopped_after_event_loop_exit(self) -> None:
        """Retain quit-time wipe intent and refuse destruction while any worker remains alive."""
        arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(False),
                                       BoolDataDiodeSockets(False), BoolQubes(True))
        stopped = Mock()
        running = Mock()
        stopped.is_alive.return_value = False
        running.is_alive.return_value = True

        for name, backend in (('local', None), ('absent', None), ('empty', Mock(process_list=[])),
                              ('stopped', Mock(process_list=[stopped])),
                              ('running', Mock(process_list=[stopped, running]))):
            with self.subTest(backend=name):
                arguments = replace(arguments, local_test=BoolLocalTest(name == 'local'))
                app    = Mock()
                window = Mock(backend=backend, wipe_requested=True)

                def quit_event_loop() -> int:
                    """Emit the quit callback before the closed window loses its wipe state."""
                    callback = app.aboutToQuit.connect.call_args.args[0]
                    callback()
                    window.wipe_requested = False
                    return 23

                app.exec.side_effect = quit_event_loop
                with (patch('src.gui.receiver.application_shell.receiver_entrypoint.process_receiver_arguments',
                            return_value=arguments),
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.setup_working_dir'),
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_multiprocessing_start_method'),
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.QApplication', return_value=app),
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_application_identity') as identity,
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.apply_dark_theme'),
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.ReceiverWindowShell', return_value=window),
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.subprocess.run') as poweroff,
                      patch('src.gui.receiver.application_shell.receiver_entrypoint.shred_databases') as shred):
                    if name == 'running':
                        with self.assertRaisesRegex(RuntimeError, 'Wipe failed: Receiver workers are still running.'):
                            run_receiver_program()
                        shred.assert_not_called()
                        poweroff.assert_not_called()
                    else:
                        self.assertEqual(run_receiver_program(), 23)
                        shred.assert_called_once_with(ProgramID.RX)
                        if name == 'local':
                            poweroff.assert_not_called()
                        else:
                            poweroff.assert_called_once_with(ShellCommand.POWEROFF.split(), check=True)

                identity.assert_called_once_with(app, 'tfc-receiver-qubes')
                app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])

    def test_event_loop_failure_disconnects_quit_callback_without_wiping(self) -> None:
        """Release the callback, preserve the databases, and raise the event-loop error."""
        arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(False),
                                       BoolDataDiodeSockets(False), BoolQubes(False))
        app = Mock()
        app.exec.side_effect = RuntimeError('event loop failed')
        window = Mock(wipe_requested=True)
        with (patch('src.gui.receiver.application_shell.receiver_entrypoint.process_receiver_arguments',
                    return_value=arguments),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.setup_working_dir'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_multiprocessing_start_method'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.QApplication', return_value=app),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.configure_application_identity'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.apply_dark_theme'),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.ReceiverWindowShell', return_value=window),
              patch('src.gui.receiver.application_shell.receiver_entrypoint.shred_databases') as shred):
            with self.assertRaisesRegex(RuntimeError, 'event loop failed'):
                run_receiver_program()

        app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])
        shred.assert_not_called()

    def test_unavailable_profile_directory_stops_startup_before_gui_creation(self) -> None:
        """A failed directory change cannot start the Receiver in an unintended database directory."""
        arguments = Mock(spec=LaunchArgumentsTCB)
        arguments.local_test_profile = IntLocalTestProfile(17)
        with patch('src.gui.receiver.application_shell.receiver_entrypoint.process_receiver_arguments', return_value=arguments), \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.setup_working_dir',
                      side_effect=OSError('Profile unavailable')), \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.QApplication') as application, \
                patch('src.gui.receiver.application_shell.receiver_entrypoint.ReceiverWindowShell') as shell:
            with self.assertRaisesRegex(OSError, 'Profile unavailable'):
                run_receiver_program()
        application.assert_not_called()
        shell.assert_not_called()


if __name__ == '__main__':
    unittest.main()
