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
from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QStyle, QStyleOptionFrame, QWidget

from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import accent_palette, TEXT_CAUTION, TEXT_MUTED, TEXT_NEW
from src.gui.common.theme.qss import status_label_qss
from src.gui.transmitter.complete_migration_popover import CompleteMigrationPopover
from tests.factories import nick_to_profile_pub_key


class TestCompleteMigrationPopover(unittest.TestCase):
    """Require backend confirmation before completing either migration stage."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt running for input, popover signals, and timers."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a real confirmation popover with isolated backend callbacks."""
        self.owner = QWidget()
        self.owner.resize(1000, 600)
        self.owner.show()
        self.owner.activateWindow()

        self.resend   = Mock()
        self.complete = Mock(return_value=False)
        self.profile  = nick_to_profile_pub_key('New Work')
        self.nick     = '<b>Alice</b>'

        self.popover = CompleteMigrationPopover(self.owner, self.resend, self.complete,
                                                self.nick, self.profile, '#123456')
        self.popover.resize(950, 400)
        self.popover.show()
        self.accepted = QSignalSpy(self.popover.confirmation_accepted)
        self.rejected = QSignalSpy(self.popover.rejected)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy the owner and cancel all timers owned by its popovers."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def enter_code(self, code: str) -> None:
        """Replace the current code through the actual hexadecimal input control."""
        self.popover._confirmation_code.setFocus()
        self.popover._confirmation_code.selectAll()
        QTest.keyClicks(self.popover._confirmation_code, code)

    def test_initial_relay_stage_names_contact_destination_and_code_source(self) -> None:
        """Show Relay response instructions without calling either backend action."""
        self.assertEqual(self.popover.windowTitle(), f'Complete Migration for {self.nick}')
        instructions = next(label for label in self.popover.findChildren(QLabel)
                            if label.text().startswith('Enter the confirmation code'))
        self.assertEqual(instructions.text(),
                         f"Enter the confirmation code from {self.nick}'s Migration Response\n"
                         f'to complete migration of contact to profile U:{self.profile.short_address}')
        self.assertEqual(instructions.textFormat(), Qt.TextFormat.PlainText)
        self.assertFalse(instructions.wordWrap())
        labels = [label.text() for label in self.popover.findChildren(QLabel)]
        self.assertIn('Confirmation Code (from Relay)', labels)
        self.assertNotIn('Confirmation Code (from Receiver)', labels)
        self.assertEqual(self.popover._resend_button.text(), 'Resend Migration Request')
        field = self.popover._confirmation_code
        self.assertEqual(field.objectName(), 'migrationOverlayConfirmationCode')
        self.assertEqual(field.text(), '')
        self.assertEqual(field.placeholderText(), 'fff')
        self.assertTrue(field.isEnabled())

        # QLineEdit reserves two pixels on each side inside the styled contents.
        option = QStyleOptionFrame()
        field.initStyleOption(option)
        contents = field.style().subElementRect(QStyle.SubElement.SE_LineEditContents, option, field)
        self.assertLessEqual(field.fontMetrics().horizontalAdvance('fff'), contents.width() - 4)

        self.assertTrue(self.popover._resend_button.isEnabled())
        self.assertEqual(self.popover._status.text(), 'Ready')
        self.assertEqual(self.popover._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertFalse(self.popover._closing_after_confirm)
        self.assertTrue(self.popover._confirmation_timer.isSingleShot())
        self.assertEqual(self.popover._confirmation_timer.interval(), 500)
        self.assertFalse(self.popover._confirmation_timer.isActive())
        self.resend.assert_not_called()
        self.complete.assert_not_called()
        self.assertEqual(self.accepted.count(), 0)

    def test_receiver_stage_uses_receiver_instructions_and_resends_its_command(self) -> None:
        """Keep Receiver confirmation distinct from the Relay response stage."""
        receiver = CompleteMigrationPopover(self.owner, self.resend, self.complete,
                                             self.nick, self.profile, '#123456', from_receiver=True)
        receiver.resize(950, 400)
        receiver.show()
        self.app.processEvents()
        instructions = next(label for label in receiver.findChildren(QLabel)
                            if label.text().startswith('Enter the confirmation code'))
        self.assertEqual(instructions.text(),
                         'Enter the confirmation code from Receiver Program\n'
                         f'to complete migration of {self.nick} to profile U:{self.profile.short_address}')
        self.assertEqual(instructions.textFormat(), Qt.TextFormat.PlainText)
        labels = [label.text() for label in receiver.findChildren(QLabel)]
        self.assertIn('Confirmation Code (from Receiver)', labels)
        self.assertNotIn('Confirmation Code (from Relay)', labels)
        self.assertTrue(receiver._resend_button.isHidden())
        self.assertFalse(receiver._resend_button.isEnabled())
        countdown = receiver._receiver_delivery_countdown
        self.assertTrue(countdown.isVisible())
        receiver._confirmation_code.setText('a')
        receiver._confirmation_code.deselect()
        with patch('src.gui.common.widgets.resend_countdown.QElapsedTimer.elapsed', return_value=5000):
            self.assertTrue(QSignalSpy(countdown.resend_requested).wait(1000))
        self.assertEqual(receiver._confirmation_code.text(), 'a')
        self.assertEqual(receiver._confirmation_code.selectedText(), '')
        self.resend.assert_called_once_with()
        self.complete.assert_not_called()
        self.assertEqual(self.accepted.count(), 0)

        self.resend.side_effect = OSError('Receiver unavailable')
        countdown.resend_requested.emit()
        self.assertEqual(receiver._status.text(), 'Receiver unavailable')
        self.assertTrue(countdown._timer.isActive())
        self.complete.return_value = False
        receiver._confirmation_code.setText('0aa')
        self.assertTrue(countdown._timer.isActive())
        self.complete.return_value = True
        receiver._confirmation_code.setText('0ab')
        self.assertFalse(countdown._timer.isActive())
        self.assertTrue(countdown.isHidden())

    def test_receiver_countdown_stops_on_close_and_disabled_popover_cannot_resend(self) -> None:
        """Retire automatic migration delivery on cancellation and ignore blocked actions."""
        receiver = CompleteMigrationPopover(self.owner, self.resend, self.complete,
                                             self.nick, self.profile, '#123456', from_receiver=True)
        receiver.show()
        receiver.setEnabled(False)
        receiver._receiver_delivery_countdown.resend_requested.emit()
        self.resend.assert_not_called()
        receiver.setEnabled(True)
        receiver.reject()
        self.assertFalse(receiver._receiver_delivery_countdown._timer.isActive())

    def test_partial_and_non_hex_input_cannot_reach_backend(self) -> None:
        """Let the shared input reject non-hex characters and incomplete codes."""
        self.enter_code('z')
        self.assertEqual(self.popover._confirmation_code.text(), '')
        self.enter_code('a')
        QTest.keyClick(self.popover._confirmation_code, Qt.Key.Key_Return)
        self.assertEqual(self.popover._confirmation_code.text(), 'a')
        self.complete.assert_not_called()
        self.assertEqual(self.popover._status.text(), 'Ready')
        self.assertEqual(self.accepted.count(), 0)
        self.assertFalse(self.popover._confirmation_timer.isActive())

    def test_incorrect_code_selects_exact_input_and_allows_return_retry(self) -> None:
        """Keep an unconfirmed migration open and pass the typed code unchanged."""
        self.enter_code('0aF')
        self.complete.assert_called_once_with('0aF')
        self.assertEqual(self.popover._status.text(), 'Incorrect confirmation code')
        self.assertEqual(self.popover._status.styleSheet(), status_label_qss(TEXT_CAUTION))
        self.assertEqual(self.popover._confirmation_code.selectedText(), '0aF')
        self.assertTrue(self.popover._confirmation_code.hasFocus())
        self.assertTrue(self.popover._confirmation_code.isEnabled())
        self.assertTrue(self.popover._resend_button.isEnabled())
        self.assertFalse(self.popover._closing_after_confirm)
        self.assertFalse(self.popover._confirmation_timer.isActive())
        self.assertEqual(self.accepted.count(), 0)
        QTest.keyClick(self.popover._confirmation_code, Qt.Key.Key_Return)
        self.assertEqual(self.complete.call_count, 2)
        self.complete.assert_called_with('0aF')
        self.assertEqual(self.accepted.count(), 0)

    def test_backend_value_error_uses_incorrect_code_feedback(self) -> None:
        """Treat a rejected code value as invalid input without consuming the stage."""
        self.complete.side_effect = ValueError('Invalid confirmation encoding')
        self.enter_code('000')
        self.complete.assert_called_once_with('000')
        self.assertEqual(self.popover._status.text(), 'Incorrect confirmation code')
        self.assertEqual(self.popover._confirmation_code.selectedText(), '000')
        self.assertTrue(self.popover._confirmation_code.hasFocus())
        self.assertFalse(self.popover._confirmation_timer.isActive())
        self.assertEqual(self.accepted.count(), 0)

    def test_confirmation_failures_show_literal_feedback_and_remain_retryable(self) -> None:
        """Keep code and controls available after recoverable backend failures."""
        errors = (OSError('<b>Transport unavailable</b>'), RuntimeError('No pending migration'),
                  SoftError('Receiver unavailable'), ValidationError('Invalid destination'))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.complete.side_effect = error
                self.enter_code('0aa')
                self.assertEqual(self.popover._status.text(), str(error))
                self.assertEqual(self.popover._status.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(self.popover._status.styleSheet(), status_label_qss(TEXT_CAUTION))
                self.assertEqual(self.popover._confirmation_code.text(), '0aa')
                self.assertTrue(self.popover._confirmation_code.isEnabled())
                self.assertTrue(self.popover._resend_button.isEnabled())
                self.assertFalse(self.popover._closing_after_confirm)
                self.assertFalse(self.popover._confirmation_timer.isActive())
                self.assertEqual(self.accepted.count(), 0)
        self.assertEqual(self.complete.call_count, len(errors))
        self.complete.side_effect = None
        QTest.keyClick(self.popover._confirmation_code, Qt.Key.Key_Return)
        self.complete.assert_called_with('0aa')
        self.assertEqual(self.complete.call_count, len(errors) + 1)
        self.assertEqual(self.popover._status.text(), 'Incorrect confirmation code')
        self.assertEqual(self.accepted.count(), 0)

    def test_success_closes_once_after_feedback_and_ignores_late_actions(self) -> None:
        """Accept only the backend's success and block duplicate completion or resend."""
        self.complete.side_effect = [False, True]
        accepted = QSignalSpy(self.popover.accepted)
        finished = QSignalSpy(self.popover.finished)
        self.enter_code('011')
        self.assertEqual(self.accepted.count(), 0)
        self.enter_code('022')
        self.complete.assert_called_with('022')
        self.assertEqual(self.complete.call_count, 2)
        self.assertTrue(self.popover._closing_after_confirm)
        self.assertFalse(self.popover._confirmation_code.isEnabled())
        self.assertFalse(self.popover._resend_button.isEnabled())
        self.assertEqual(self.popover._status.text(), 'Confirmation Code OK')
        self.assertEqual(self.popover._status.styleSheet(), status_label_qss(TEXT_NEW))
        self.assertTrue(self.popover._confirmation_timer.isActive())
        self.assertTrue(self.popover.isVisible())
        self.assertEqual(self.accepted.count(), 0)

        # A queued input signal or resend must not consume a confirmed stage twice.
        self.popover._confirmation_code.completed.emit('0ff')
        self.popover._resend()
        self.assertEqual(self.complete.call_count, 2)
        self.resend.assert_not_called()
        self.assertEqual(self.popover._status.text(), 'Confirmation Code OK')
        self.assertTrue(self.accepted.wait(1500))
        self.assertEqual(self.accepted.count(), 1)
        self.assertEqual(accepted.count(), 1)
        self.assertEqual(self.rejected.count(), 0)
        self.assertEqual(finished.at(0), [int(QDialog.DialogCode.Accepted)])

    def test_resend_preserves_input_and_reports_timestamp_for_each_attempt(self) -> None:
        """Repeat only the scoped resend callback while preserving the current code."""
        self.enter_code('a')
        timestamp = datetime(2026, 10, 8, 12, 34, 56)
        with patch('src.gui.transmitter.complete_migration_popover.datetime') as clock:
            clock.now.return_value = timestamp
            for attempt in range(1, 3):
                with self.subTest(attempt=attempt):
                    QTest.mouseClick(self.popover._resend_button, Qt.MouseButton.LeftButton)
                    self.assertEqual(self.resend.call_count, attempt)
                    self.resend.assert_called_with()
                    self.assertEqual(self.popover._status.text(), '12:34:56 - Migration data sent')
                    self.assertEqual(self.popover._status.styleSheet(), status_label_qss(TEXT_MUTED))
                    self.assertEqual(self.popover._confirmation_code.text(), 'a')
                    self.assertTrue(self.popover._confirmation_code.hasFocus())
                    self.assertEqual(self.accepted.count(), 0)
        self.complete.assert_not_called()
        self.assertFalse(self.popover._confirmation_timer.isActive())

    def test_resend_failures_keep_input_and_allow_a_successful_retry(self) -> None:
        """Render recoverable resend failures without discarding confirmation information."""
        self.enter_code('b')
        errors = (OSError('<b>Transport unavailable</b>'), RuntimeError('No pending migration'),
                  SoftError('Relay unavailable'), ValidationError('Invalid destination'), ValueError('Invalid data'))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.resend.side_effect = error
                QTest.mouseClick(self.popover._resend_button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.popover._status.text(), str(error))
                self.assertEqual(self.popover._status.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(self.popover._status.styleSheet(), status_label_qss(TEXT_CAUTION))
                self.assertEqual(self.popover._confirmation_code.text(), 'b')
                self.assertTrue(self.popover._confirmation_code.isEnabled())
                self.assertTrue(self.popover._resend_button.isEnabled())
                self.assertFalse(self.popover._closing_after_confirm)
                self.assertEqual(self.accepted.count(), 0)
        self.resend.side_effect = None
        QTest.mouseClick(self.popover._resend_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.resend.call_count, len(errors) + 1)
        self.assertRegex(self.popover._status.text(), r'^\d{2}:\d{2}:\d{2} - Migration data sent$')
        self.assertEqual(self.popover._status.styleSheet(), status_label_qss(TEXT_MUTED))
        self.assertEqual(self.popover._confirmation_code.text(), 'b')
        self.complete.assert_not_called()
        self.assertEqual(self.accepted.count(), 0)

    def test_close_button_rejects_without_calling_backend_or_accepting(self) -> None:
        """Let the user leave confirmation without completing or resending migration."""
        self.enter_code('a')
        finished = QSignalSpy(self.popover.finished)
        close    = next(button for button in self.popover.findChildren(QPushButton) if button.text() == 'Close')
        QTest.mouseClick(close, Qt.MouseButton.LeftButton)
        self.assertEqual(self.rejected.count(), 1)
        self.assertEqual(self.accepted.count(), 0)
        self.assertEqual(finished.at(0), [int(QDialog.DialogCode.Rejected)])
        self.complete.assert_not_called()
        self.resend.assert_not_called()

    def test_deletion_cancels_pending_confirmation_delivery(self) -> None:
        """Prevent a destroyed popover's timer from accepting a departed workflow."""
        self.complete.return_value = True
        self.enter_code('0ff')
        self.assertTrue(self.popover._confirmation_timer.isActive())
        self.popover.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(self.accepted.wait(650))
        self.assertEqual(self.accepted.count(), 0)
        self.complete.assert_called_once_with('0ff')

    def test_accent_change_preserves_input_feedback_and_pending_state(self) -> None:
        """Restyle confirmation controls without changing code or backend verdict."""
        self.enter_code('0ab')
        status = self.popover._status.text()
        style  = self.popover._status.styleSheet()

        accent, highlight, muted = accent_palette('#abcdef')
        self.popover.set_accent_color('#abcdef')
        for color in (accent, highlight, muted):
            with self.subTest(color=color):
                self.assertIn(color, self.popover.styleSheet())
        self.assertEqual(self.popover._confirmation_code.text(), '0ab')
        self.assertEqual(self.popover._status.text(), status)
        self.assertEqual(self.popover._status.styleSheet(), style)
        self.assertTrue(self.popover._confirmation_code.isEnabled())
        self.assertTrue(self.popover._resend_button.isEnabled())
        self.assertFalse(self.popover._closing_after_confirm)
        self.assertFalse(self.popover._confirmation_timer.isActive())
        self.complete.assert_called_once_with('0ab')
        self.resend.assert_not_called()
        self.assertEqual(self.accepted.count(), 0)
