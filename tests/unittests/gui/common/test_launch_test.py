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

from unittest.mock import Mock, patch

from PySide6.QtWidgets import QApplication, QMainWindow

from src.gui.common.launch_test import run_launch_test


class TestLaunchTest(unittest.TestCase):
    """Exercise launch status, Qt callback failures, and unconditional cleanup."""

    def test_launch_status_and_callback_failure(self) -> None:
        """Preserve event-loop status unless a callback reports an exception."""
        for callback_failed, exit_code in ((False, 0), (False, 23), (True, 0)):
            with self.subTest(callback_failed=callback_failed, exit_code=exit_code):
                app    = Mock(spec=QApplication)
                window = Mock(spec=QMainWindow)
                timer  = Mock()

                previous_hook = Mock()
                failure       = RuntimeError('callback failed')

                def execute() -> int:
                    """Simulate delivery of a Qt callback failure during startup."""
                    self.assertIsNot(sys.excepthook, previous_hook)
                    if callback_failed:
                        sys.excepthook(type(failure), failure, None)
                    return exit_code

                app.exec.side_effect = execute
                with (patch('src.gui.common.launch_test.QTimer', return_value=timer) as timer_class,
                      patch('sys.excepthook', previous_hook)):
                    self.assertEqual(run_launch_test(app, window), 1 if callback_failed else exit_code)
                    self.assertIs(sys.excepthook, previous_hook)

                timer_class.assert_called_once_with(window)
                timer.setSingleShot.assert_called_once_with(True)
                timer.timeout.connect.assert_called_once_with(window.close)
                timer.start.assert_called_once_with(1000)
                timer.stop.assert_called_once_with()
                window.close.assert_called_once_with()
                if callback_failed:
                    previous_hook.assert_called_once_with(RuntimeError, failure, None)
                    app.exit.assert_called_once_with(1)
                else:
                    previous_hook.assert_not_called()
                    app.exit.assert_not_called()

    def test_startup_failure_still_restores_hook_and_closes_window(self) -> None:
        """Stop the timer and restore global state when starting or executing fails."""
        for boundary in ('timer', 'event loop'):
            with self.subTest(boundary=boundary):
                app    = Mock(spec=QApplication)
                window = Mock(spec=QMainWindow)
                timer  = Mock()

                previous_hook = sys.excepthook
                failure       = RuntimeError('startup failed')
                if boundary == 'timer':
                    timer.start.side_effect = failure
                else:
                    app.exec.side_effect = failure

                with patch('src.gui.common.launch_test.QTimer', return_value=timer):
                    with self.assertRaisesRegex(RuntimeError, 'startup failed'):
                        run_launch_test(app, window)

                self.assertIs(sys.excepthook, previous_hook)
                timer.stop.assert_called_once_with()
                window.close.assert_called_once_with()
                if boundary == 'timer':
                    app.exec.assert_not_called()
