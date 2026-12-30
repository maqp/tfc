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

import unittest

from datetime import datetime
from typing import cast
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QStackedWidget, QWidget

from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import ACCENT, accent_palette
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.onion_service_setup.relay_setup_startup import RelaySetupPage, RelaySetupStartup


class TestRelaySetupStartup(unittest.TestCase):
    """Drive the real startup page while isolating authenticated setup transport."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the shared application for native controls and timers."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a setup page in its actual startup-stack arrangement."""
        self.stack = QStackedWidget()
        self.other_page = QWidget()
        self.page = RelaySetupPage()
        self.stack.addWidget(self.other_page)
        self.stack.addWidget(self.page)
        self.stack.setCurrentWidget(self.page)
        self.stack.resize(800, 600)
        self.stack.show()
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.complete_relay_setup.return_value = False
        self.completed = QSignalSpy(self.page.completed)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy the stack, page and their owned timers."""
        self.stack.close()
        self.stack.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def enter_code(self, code: str) -> None:
        """Replace the displayed code through native keyboard input."""
        self.page._confirmation_code.setFocus()
        self.page._confirmation_code.selectAll()
        QTest.keyClicks(self.page._confirmation_code, code)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_view_and_live_accent_keep_setup_content_stable(self) -> None:
        """Show a neutral initial state and apply user accents only to presentation."""
        self.assertEqual(self.page._progress.value(), 0)
        self.assertEqual(self.page._progress.format(), 'Not started')
        self.assertEqual(self.page._confirmation_code.text(), '')
        self.assertTrue(self.page._confirmation_code.isEnabled())
        self.assertEqual(self.page._status.text(), '')
        self.assertEqual(self.page._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.page._resend_status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.page._resend_button.text(), 'Resend Relay Setup Data')
        self.assertEqual(self.page._resend_button.property('role'), 'neutralAction')
        self.assertEqual(self.page._progress.property('role'), 'onionStatus')
        self.assertIn(ACCENT, self.page._progress.styleSheet())
        accent, highlight, muted = accent_palette('#cc6699')
        self.page.set_accent_color(accent)
        self.assertIn(accent, self.page._progress.styleSheet())
        self.assertIn(highlight, self.page._confirmation_code.styleSheet())
        self.assertIn(muted, self.page._confirmation_code.styleSheet())
        self.assertIn(accent, self.page._resend_button.styleSheet())
        self.assertIn(highlight, self.page._resend_button.styleSheet())
        self.backend.begin_relay_setup.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Interaction / state transitions                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unstarted_actions_never_send_or_report_success(self) -> None:
        """Native resend and complete-code input require an authenticated backend."""
        QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.page._status.text(), 'Relay setup has not started.')
        self.enter_code('aa')
        self.assertEqual(self.page._status.text(), 'Relay setup has not started.')
        self.assertEqual(self.completed.count(), 0)
        self.backend.resend_relay_setup.assert_not_called()
        self.backend.complete_relay_setup.assert_not_called()

    def test_partial_input_never_reaches_backend(self) -> None:
        """Let the shared constrained input establish complete-code shape before submission."""
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.enter_code('a')
        QTest.keyClick(self.page._confirmation_code, Qt.Key.Key_Return)
        self.backend.complete_relay_setup.assert_not_called()
        self.assertEqual(self.completed.count(), 0)

    def test_invalid_code_selects_input_and_success_completes_once_after_feedback(self) -> None:
        """Require the backend's True verdict before disabling controls and advancing startup."""
        self.backend.complete_relay_setup.side_effect = [False, True]
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.enter_code('11')
        self.backend.complete_relay_setup.assert_called_once_with('11')
        self.assertEqual(self.page._status.text(), 'Incorrect confirmation code')
        self.assertEqual(self.page._confirmation_code.selectedText(), '11')
        self.assertTrue(self.page._confirmation_code.hasFocus())
        self.assertEqual(self.completed.count(), 0)
        self.enter_code('22')
        self.backend.complete_relay_setup.assert_called_with('22')
        self.assertEqual(self.page._progress.value(), 100)
        self.assertEqual(self.page._progress.format(), 'Complete')
        self.assertEqual(self.page._status.text(), 'Confirmation Code OK')
        self.assertFalse(self.page._confirmation_code.isEnabled())
        self.assertFalse(self.page._resend_button.isEnabled())
        self.assertEqual(self.completed.count(), 0)
        # A late complete-input signal must not consume the accepted snapshot twice.
        self.page._confirmation_code.completed.emit('22')
        self.assertEqual(self.backend.complete_relay_setup.call_count, 2)
        self.assertTrue(self.completed.wait(1000))
        self.assertEqual(self.completed.count(), 1)

    def test_restarting_setup_retires_previous_completion_and_binds_new_backend(self) -> None:
        """An accepted old exchange cannot advance a newly presented startup exchange."""
        self.backend.complete_relay_setup.return_value = True
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.enter_code('aa')
        other_backend = Mock(spec=TransmitterBackend)
        other_backend.complete_relay_setup.return_value = True
        self.page.start_setup(cast(TransmitterBackend, other_backend))
        self.assertEqual(self.page._confirmation_code.text(), '')
        self.assertEqual(self.page._status.text(), '')
        self.assertTrue(self.page._confirmation_code.isEnabled())
        self.assertTrue(self.page._resend_button.isEnabled())
        self.assertEqual(self.page._progress.value(), 80)
        self.assertFalse(self.completed.wait(600))
        self.enter_code('bb')
        other_backend.complete_relay_setup.assert_called_once_with('bb')
        self.backend.complete_relay_setup.assert_called_once_with('aa')
        self.assertTrue(self.completed.wait(1000))
        self.assertEqual(self.completed.count(), 1)

    def test_successful_resend_clears_old_code_and_restarts_same_second_flash(self) -> None:
        """Replace the pending projection and retire stale input and flash callbacks together."""
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.enter_code('11')
        fixed_time = datetime(2026, 10, 2, 12, 34, 56)
        with patch('src.gui.transmitter.onion_service_setup.relay_setup_startup.datetime') as clock:
            clock.now.return_value = fixed_time
            QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
            self.assertEqual(self.page._confirmation_code.text(), '')
            self.assertEqual(self.page._status.text(), '')
            self.assertEqual(self.page._progress.value(), 80)
            self.assertEqual(self.page._progress.format(), 'Relay setup resent')
            self.assertEqual(self.page._resend_status.text(), '12:34:56 Relay setup data resent')
            flash_timeout = QSignalSpy(self.page._resend_timer.timeout)
            self.assertFalse(flash_timeout.wait(100))
            QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
            self.assertTrue(self.page._resend_timer.isActive())
        self.assertEqual(self.backend.resend_relay_setup.call_count, 2)
        self.assertTrue(flash_timeout.wait(2500))
        self.assertEqual(flash_timeout.count(), 1)
        self.assertEqual(self.page._resend_status.text(), '')
        self.assertEqual(self.completed.count(), 0)

    def test_deleting_page_cancels_success_and_flash_delivery(self) -> None:
        """Pending timer callbacks cannot use deleted labels or advance startup after destruction."""
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
        self.backend.complete_relay_setup.return_value = True
        self.enter_code('aa')
        self.stack.removeWidget(self.page)
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(self.completed.wait(600))
        self.assertEqual(self.completed.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_startup_shows_authenticated_accent_before_transmitting_with_exact_backend(self) -> None:
        """Present the setup page before transmission and preserve its backend binding."""
        self.stack.setCurrentWidget(self.other_page)
        startup = RelaySetupStartup(self.stack, self.page)
        self.backend.settings.accent_color = '#cc6699'

        def begin_setup() -> None:
            """Observe the live page at the backend transport boundary."""
            self.assertIs(self.stack.currentWidget(), self.page)
            self.assertIn('#cc6699', self.page._progress.styleSheet())
            self.assertEqual(self.page._progress.value(), 0)

        self.backend.begin_relay_setup.side_effect = begin_setup
        startup.start(cast(TransmitterBackend, self.backend))
        self.backend.begin_relay_setup.assert_called_once_with()
        self.assertIs(self.page._backend, self.backend)
        self.assertEqual(self.page._progress.value(), 80)
        self.assertEqual(self.page._progress.format(), 'Waiting for Relay confirmation')
        self.assertEqual(self.completed.count(), 0)

    def test_start_failures_render_literal_feedback_and_allow_retry(self) -> None:
        """Transport and validation failures cannot report setup as transmitted."""
        errors = (OSError('<b>Transport unavailable</b>'), RuntimeError('No pending setup'),
                  SoftError('Relay busy'), ValidationError('Invalid projection'), ValueError('Invalid data'))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.backend.begin_relay_setup.side_effect = error
                self.page.start_setup(cast(TransmitterBackend, self.backend))
                self.assertEqual(self.page._status.text(), str(error))
                self.assertEqual(self.page._progress.value(), 0)
                self.assertEqual(self.page._progress.format(), 'Failed')
                self.assertTrue(self.page._confirmation_code.isEnabled())
                self.assertEqual(self.completed.count(), 0)
        self.backend.begin_relay_setup.side_effect = None
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.assertEqual(self.page._status.text(), '')
        self.assertEqual(self.page._progress.value(), 80)

    def test_resend_failures_preserve_pending_input_and_allow_retry(self) -> None:
        """Only a successful replay may discard the existing pending-code display."""
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.enter_code('a')
        errors = (OSError('<b>Transport unavailable</b>'), RuntimeError('No pending setup'),
                  SoftError('Relay busy'), ValidationError('Invalid projection'), ValueError('Invalid data'))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.backend.resend_relay_setup.side_effect = error
                QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.page._status.text(), str(error))
                self.assertEqual(self.page._confirmation_code.text(), 'a')
                self.assertEqual(self.page._progress.format(), 'Waiting for Relay confirmation')
                self.assertEqual(self.page._resend_status.text(), '')
                self.assertEqual(self.completed.count(), 0)
        self.backend.resend_relay_setup.side_effect = None
        QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.page._confirmation_code.text(), '')
        self.assertEqual(self.page._status.text(), '')

    def test_confirmation_transport_failures_keep_page_retryable(self) -> None:
        """Completion failures cannot consume the code or advance startup without confirmation."""
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        for error in (OSError('<b>Transport unavailable</b>'), RuntimeError('Relay unavailable'), SoftError('Relay busy')):
            with self.subTest(error=type(error).__name__):
                self.backend.complete_relay_setup.side_effect = error
                self.enter_code('aa')
                self.assertEqual(self.page._status.text(), str(error))
                self.assertTrue(self.page._confirmation_code.isEnabled())
                self.assertEqual(self.page._progress.value(), 80)
                self.assertEqual(self.completed.count(), 0)
        self.backend.complete_relay_setup.side_effect = None
        self.backend.complete_relay_setup.return_value = True
        QTest.keyClick(self.page._confirmation_code, Qt.Key.Key_Return)
        self.assertEqual(self.page._status.text(), 'Confirmation Code OK')
        self.assertTrue(self.completed.wait(1000))

    def test_confirmation_value_error_uses_incorrect_code_feedback(self) -> None:
        """Treat a backend code-validation rejection as invalid input without accepting the page."""
        self.page.start_setup(cast(TransmitterBackend, self.backend))
        self.backend.complete_relay_setup.side_effect = ValueError('Code rejected')
        self.enter_code('aa')
        self.backend.complete_relay_setup.assert_called_once_with('aa')
        self.assertEqual(self.page._status.text(), 'Incorrect confirmation code')
        self.assertEqual(self.page._confirmation_code.selectedText(), 'aa')
        self.assertEqual(self.completed.count(), 0)


if __name__ == '__main__':
    unittest.main()
