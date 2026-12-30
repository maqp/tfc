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
import unittest

from contextlib import redirect_stdout
from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

from src.common.exceptions import (
    CheckInputError,
    CriticalError,
    graceful_exit,
    ignored,
    InvalidPassword,
    raise_if_traffic_masking,
    SoftError,
    ValidationError,
)
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import RxWindow


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Exception Types                              │
# └───────────────────────────────────────────────────────────────────────────┘

class TestExceptionTypes(unittest.TestCase):
    """Test lightweight exception classes."""

    def test_validation_related_exceptions_preserve_their_messages(self) -> None:
        """Keep each domain error distinguishable while retaining its message."""
        for exception_type in (ValidationError, CheckInputError, InvalidPassword):
            with self.subTest(exception_type=exception_type):
                error = exception_type('invalid input')
                self.assertEqual(str(error), 'invalid input')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                Soft Errors                                │
# └───────────────────────────────────────────────────────────────────────────┘

class TestSoftError(unittest.TestCase):
    """Test recoverable error state and window delivery."""

    def test_default_state_preserves_the_message_without_window_output(self) -> None:
        """Expose default presentation flags for a plain recoverable error."""
        error = SoftError('Recoverable failure')

        self.assertEqual(error.message, 'Recoverable failure')
        self.assertTrue(error.output)
        self.assertFalse(error.bold)
        self.assertFalse(error.clear_before)
        self.assertFalse(error.clear_after)
        self.assertEqual(error.clear_delay, 0.0)
        self.assertEqual(error.padding_top, 1)
        self.assertEqual(error.padding_bottom, 1)

    def test_window_receives_the_requested_message_and_timestamp(self) -> None:
        """Deliver system messages to a supplied Receiver window."""
        window    = SimpleNamespace(add_new_system_message=unittest.mock.Mock())
        timestamp = datetime(2026, 1, 2, 3, 4, 5)

        SoftError('Window failure', window=cast(RxWindow, cast(object, window)), output=False, ts=timestamp)

        window.add_new_system_message.assert_called_once_with(timestamp, 'Window failure')

    def test_clear_after_enforces_the_minimum_visible_duration(self) -> None:
        """Keep messages visible long enough when they are cleared afterwards."""
        self.assertEqual(SoftError('Soon hidden', clear_after=True).clear_delay, 0.5)
        self.assertEqual(SoftError('Long enough', clear_after=True, clear_delay=1.25).clear_delay, 1.25)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Error Handling                                │
# └───────────────────────────────────────────────────────────────────────────┘

class TestErrorHandling(unittest.TestCase):
    """Test exception suppression and traffic-masking guards."""

    def test_ignored_suppresses_keyboard_interrupt_only_when_requested(self) -> None:
        """Handle explicitly ignored BaseExceptions without swallowing unrelated interrupts."""
        with ignored(KeyboardInterrupt):
            raise KeyboardInterrupt

        # The preceding context suppresses the interrupt raised inside it.
        # noinspection PyUnreachableCode
        with self.assertRaises(KeyboardInterrupt):
            with ignored(ValueError):
                raise KeyboardInterrupt

    def test_ignored_suppresses_only_requested_exceptions(self) -> None:
        """Suppress matching errors while preserving unrelated failures."""
        with ignored(ValueError):
            raise ValueError('expected')

        # noinspection PyUnreachableCode
        with self.assertRaisesRegex(KeyError, 'other'):
            with ignored(ValueError):
                raise KeyError('other')

    def test_traffic_masking_guard_honors_enabled_state_and_extra_condition(self) -> None:
        """Block only commands that would reveal active traffic masking."""
        disabled = SimpleNamespace(traffic_masking=False)
        enabled  = SimpleNamespace(traffic_masking=True)

        raise_if_traffic_masking(cast(Settings, cast(object, disabled)))
        raise_if_traffic_masking(cast(Settings, cast(object, enabled)), only_if=False)

        with self.assertRaisesRegex(SoftError, 'disabled during traffic masking') as context:
            raise_if_traffic_masking(cast(Settings, cast(object, enabled)), only_if=True)
        self.assertTrue(context.exception.clear_before)

    @patch('src.common.exceptions.graceful_exit')
    def test_critical_error_reports_the_calling_function_and_exit_code(self, mock_exit: unittest.mock.Mock) -> None:
        """Escalate fatal errors through the common shutdown boundary."""
        CriticalError('Storage unavailable', exit_code=9)

        message = mock_exit.call_args.args[0]
        self.assertIn("Critical error in function 'test_critical_error_reports_the_calling_function_and_exit_code'", message)
        self.assertIn('Storage unavailable', message)
        self.assertEqual(mock_exit.call_args.kwargs, {'clear': False, 'exit_code': 9})

    def test_critical_exit_preserves_reason_and_numeric_exit_code(self) -> None:
        """Allow GUI callers to recover the fatal reason while CLI callers still exit."""
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as context:
            CriticalError('No serial interface was found.', exit_code=9)

        self.assertEqual(context.exception.code, 9)
        self.assertIsInstance(context.exception.__cause__, CriticalError)
        self.assertEqual(str(context.exception.__cause__), 'No serial interface was found.')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Shutdown                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestGracefulExit(unittest.TestCase):
    """Test terminal shutdown presentation."""

    @patch('src.gui.cli.clear_screen')
    def test_graceful_exit_clears_and_prints_a_message(self, mock_clear: unittest.mock.Mock) -> None:
        """Print the supplied reason and the standard termination notice."""
        output = io.StringIO()

        with redirect_stdout(output), self.assertRaises(SystemExit) as context:
            graceful_exit('Goodbye', exit_code=4)

        self.assertEqual(context.exception.code, 4)
        mock_clear.assert_called_once_with()
        self.assertEqual(output.getvalue(), '\nGoodbye\nExiting TFC.\n\n')

    @patch('src.gui.cli.clear_screen')
    def test_graceful_exit_can_skip_screen_clearing_and_message(self, mock_clear: unittest.mock.Mock) -> None:
        """Retain only the termination notice when no message is supplied."""
        output = io.StringIO()

        with redirect_stdout(output), self.assertRaises(SystemExit) as context:
            graceful_exit(clear=False)

        self.assertEqual(context.exception.code, 0)
        mock_clear.assert_not_called()
        self.assertEqual(output.getvalue(), '\nExiting TFC.\n\n')
