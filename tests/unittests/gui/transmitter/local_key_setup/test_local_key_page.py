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
from PySide6.QtGui import QColor, QPalette
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QGridLayout, QLabel, QLayoutItem

from src.backend.transmitter.commands.security.local_key_setup import LocalKeyProtectionKeyDisplay
from src.common.exceptions import SoftError
from src.database.db_settings import Settings
from src.gui.common.theme.colors import ACCENT, contrast_color, grayscale_contrast_color, TEXT_CAUTION, TEXT_NEW
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_LOCAL_KEY_PAGE
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.local_key_setup.local_key_page import LocalKeyChunkDisplay, LocalKeyPage
from src.gui.transmitter.statics import LOCAL_KEY_CHUNK_LETTERS, LOCAL_KEY_DISPLAY_BACKGROUND_GRAY, LOCAL_KEY_PLACEHOLDER


class TestLocalKeyPage(unittest.TestCase):
    """Exercise deliberate key reveal and backend-confirmed delivery with native Qt controls."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for confirmation timers and clipboard tests."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a fresh page with isolated cryptographic/database dependencies."""
        self.clipboard_text = self.app.clipboard().text()
        with patch('src.gui.transmitter.local_key_setup.local_key_page.saved_gui_accent_color', return_value='#cc6699'):
            self.page = LocalKeyPage()
        self.page.resize(1000, 700)
        self.page.show()
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec=Settings, local_testing_mode=True, qubes=False)
        self.backend.has_pending_local_key = False
        self.backend.begin_local_key_exchange.return_value = LocalKeyProtectionKeyDisplay('123 456 ' + '7' * 81)
        self.backend.replace_local_key.return_value = LocalKeyProtectionKeyDisplay('987 654 ' + '3' * 81)
        self.backend.validate_local_key_confirmation_code.return_value = True
        self.backend.complete_local_key_exchange.return_value = True
        self.completed = QSignalSpy(self.page.completed)
        self.cancelled = QSignalSpy(self.page.cancelled)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Restore the clipboard and destroy page-owned timers and overlays."""
        self.app.clipboard().setText(self.clipboard_text)
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def start_and_send(self, *, allow_cancel: bool = False) -> None:
        """Start a backend session and deliberately reveal enough contrast to send."""
        self.page.start_exchange(cast(TransmitterBackend, self.backend), allow_cancel=allow_cancel)
        self.page._contrast_slider.setValue(50)
        QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)

    def enter_code(self, code: str = 'AF') -> None:
        """Replace Receiver confirmation through the actual constrained input."""
        self.page._confirmation_code.setFocus()
        self.page._confirmation_code.selectAll()
        QTest.keyClicks(self.page._confirmation_code, code)

    def assert_secrets_cleared(self) -> None:
        """Check that page state and every secret-bearing control have been cleared."""
        self.assertEqual(self.page._local_key_protection_key_text, '')
        self.assertEqual(self.page._confirmation_code_text, '')
        self.assertEqual(self.page._confirmation_code.text(), '')
        self.assertEqual(self.page._contrast_slider.value(), 0)
        self.assertTrue(all(label.text() == '---' for label in self.page._key_display._chunk_labels))
        self.assertFalse(self.page._copy_lkpk_button.isEnabled())
        self.assertFalse(self.page._resend_button.isEnabled())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Key presentation and deliberate reveal             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_chunk_guides_truncation_clear_and_selection_contrast(self) -> None:
        """Keep guide alignment fixed and selected text no more revealing than the chosen contrast."""
        display = self.page._key_display
        self.assertIsInstance(display, LocalKeyChunkDisplay)
        layout = cast(QGridLayout, display.layout())
        self.assertIsNotNone(layout)
        guides = []
        for index in range(len(LOCAL_KEY_CHUNK_LETTERS)):
            row    = (index // 10) * 2
            column = index % 10
            if column >= 5:
                column += 1

            item  = cast(QLayoutItem, layout.itemAtPosition(row, column))
            guide = cast(QLabel, item.widget())
            guides.append(guide.text())
            chunk_item = cast(QLayoutItem, layout.itemAtPosition(row + 1, column))
            self.assertIs(chunk_item.widget(), display._chunk_labels[index])
        self.assertEqual(''.join(guides), LOCAL_KEY_CHUNK_LETTERS)
        display.set_key('123 456 7')
        self.assertEqual([label.text() for label in display._chunk_labels[:3]], ['123', '456', '7'])
        self.assertTrue(all(label.text() == '---' for label in display._chunk_labels[3:]))
        display.set_key('9' * 100)
        self.assertTrue(all(label.text() == '999' for label in display._chunk_labels))
        for supplied, bounded in ((-10, 0), (50, 50), (200, 100)):
            with self.subTest(contrast=supplied):
                display.set_contrast(supplied)
                selected_color = contrast_color(bounded, ACCENT)
                for label in display._chunk_labels:
                    self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
                    self.assertIn(grayscale_contrast_color(bounded, LOCAL_KEY_DISPLAY_BACKGROUND_GRAY), label.styleSheet())
                    self.assertEqual(label.palette().color(QPalette.ColorRole.Highlight), QColor(ACCENT))
                    self.assertEqual(label.palette().color(QPalette.ColorRole.HighlightedText), QColor(selected_color))
        display.clear()
        self.assertTrue(all(label.text() == '---' for label in display._chunk_labels))

    def test_initial_setup_replacement_warning_and_local_test_clipboard_policy(self) -> None:
        """Require deliberate calibration, restrict Copy visibility and warn only during replacement."""
        for replacement, local_testing in ((False, False), (True, True)):
            with self.subTest(replacement=replacement):
                self.backend.settings.local_testing_mode = local_testing
                self.page.start_exchange(cast(TransmitterBackend, self.backend), allow_cancel=replacement)
                self.assertEqual(self.page._cancel_button.isHidden(), not replacement)
                self.assertEqual(self.page._copy_lkpk_button.isHidden(), not local_testing)
                self.assertFalse(self.page._copy_lkpk_button.isEnabled())
                self.assertFalse(self.page._confirmation_code.isEnabled())
                self.assertFalse(self.page._resend_button.isEnabled())
                self.assertEqual(self.page._resend_button.text(), 'Send Local Key')
                self.assertEqual(''.join(label.text() for label in self.page._key_display._chunk_labels), LOCAL_KEY_PLACEHOLDER)
                self.assertEqual(self.page._status.text(), 'Adjust the slider and send the Local Key')
                self.assertEqual(self.page._status.textFormat(), Qt.TextFormat.PlainText)
                QTest.keyClick(self.page._contrast_slider, Qt.Key.Key_Right)
                self.assertTrue(self.page._resend_button.isEnabled())
                QTest.keyClick(self.page._contrast_slider, Qt.Key.Key_Left)
                self.assertFalse(self.page._resend_button.isEnabled())
        self.backend.begin_local_key_exchange.assert_not_called()

    def test_send_and_new_local_key_use_backend_pending_verdict_and_exact_key(self) -> None:
        """Generate and replace the staged exchange, resetting Receiver input for each new key."""
        fixed_time = datetime(2026, 10, 2, 12, 34, 56)
        with patch('src.gui.transmitter.local_key_setup.local_key_page.datetime') as clock:
            clock.now.return_value = fixed_time
            self.start_and_send()
        self.backend.begin_local_key_exchange.assert_called_once_with()
        self.backend.replace_local_key.assert_not_called()
        self.assertEqual(self.page._local_key_protection_key_text, '123456' + '7' * 81)
        self.assertEqual(self.page._resend_button.text(), 'New Local Key')
        self.assertEqual(self.page._status.text(), '12:34:56 - Generated and sent new Local Key to Receiver Program')
        self.assertTrue(self.page._copy_lkpk_button.isEnabled())
        self.page._copy_lkpk_button.click()
        self.enter_code('A')
        QTest.mouseClick(self.page._confirmation_code, Qt.MouseButton.LeftButton)
        self.assertEqual(self.page._contrast_slider.value(), 0)
        self.assertTrue(self.page._resend_button.isEnabled())
        self.backend.has_pending_local_key = True
        QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
        self.backend.replace_local_key.assert_called_once_with()
        self.assertEqual(self.app.clipboard().text(), '')
        self.assertEqual(self.page._local_key_protection_key_text, '987654' + '3' * 81)
        self.assertEqual(self.page._confirmation_code.text(), '')
        QTest.mouseClick(self.page._copy_lkpk_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.app.clipboard().text(), self.page._local_key_protection_key_text)

    def test_automatic_retries_preserve_display_and_input_until_new_local_key_replaces_them(self) -> None:
        """Repeat the current candidate and generate a replacement only from the visible button."""
        self.start_and_send()
        countdown = self.page._receiver_delivery_countdown
        original = self.page._local_key_protection_key_text
        self.enter_code('a')
        self.page._confirmation_code.deselect()
        with patch('src.gui.common.widgets.resend_countdown.QElapsedTimer.elapsed', return_value=5000):
            self.assertTrue(QSignalSpy(countdown.resend_requested).wait(1000))
        self.backend.resend_local_key.assert_called_once_with()
        self.assertEqual(self.page._local_key_protection_key_text, original)
        self.assertEqual(self.page._confirmation_code.text(), 'a')
        self.assertEqual(self.page._confirmation_code.selectedText(), '')
        self.backend.replace_local_key.assert_not_called()
        self.backend.has_pending_local_key = True
        self.page._resend_button.click()
        self.backend.replace_local_key.assert_called_once_with()
        self.assertNotEqual(self.page._local_key_protection_key_text, original)
        self.assertEqual(self.page._confirmation_code.text(), '')
        self.assertEqual(countdown._label.text(), 'resending in 00:05')
        self.assertTrue(countdown._timer.isActive())
        self.assertEqual(self.page._resend_button.text(), 'New Local Key')
        self.assertTrue(self.page._resend_button.isVisible())

    def test_retry_errors_preserve_candidate_and_late_or_disabled_callbacks_cannot_send(self) -> None:
        """Keep errors within the timer slot and stop delivery after the page loses its exchange."""
        self.page._resend_current_local_key()
        self.backend.resend_local_key.assert_not_called()
        self.start_and_send()
        self.page.setEnabled(False)
        self.page._resend_current_local_key()
        self.backend.resend_local_key.assert_not_called()
        self.page.setEnabled(True)
        original = self.page._local_key_protection_key_text
        self.backend.resend_local_key.side_effect = OSError('Transport unavailable')
        self.page._receiver_delivery_countdown.resend_requested.emit()
        self.assertEqual(self.page._status.text(), 'Transport unavailable')
        self.assertEqual(self.page._local_key_protection_key_text, original)
        self.assertTrue(self.page._receiver_delivery_countdown._timer.isActive())
        self.page._closing_after_confirm = True
        self.page._receiver_delivery_countdown.resend_requested.emit()
        self.assertFalse(self.page._receiver_delivery_countdown._timer.isActive())
        self.backend.resend_local_key.assert_called_once_with()

    def test_help_reuse_accent_resize_and_stale_finish_keep_current_overlay(self) -> None:
        """Reuse one contextual overlay and bind finished cleanup to the exact help instance."""
        self.page._position_local_key_help()
        QTest.mouseClick(self.page._help_button, Qt.MouseButton.LeftButton)
        help_popover = self.page._help_popover
        self.assertIsInstance(help_popover, TransmitterHelpPopover)
        assert isinstance(help_popover, TransmitterHelpPopover)
        self.assertEqual(help_popover.current_page, TRANSMITTER_HELP_LOCAL_KEY_PAGE)
        self.page._open_local_key_help()
        self.assertIs(self.page._help_popover, help_popover)
        self.page.set_accent_color('#b77cda')
        self.assertIn('#b77cda', self.page._help_button.styleSheet())
        self.assertIn('#b77cda', help_popover.styleSheet())
        self.page.resize(900, 600)
        self.app.processEvents()
        self.assertEqual(help_popover.geometry(), self.page.rect())
        help_popover.reject()
        self.assertIsNone(self.page._help_popover)
        self.page._open_local_key_help()
        replacement = self.page._help_popover
        self.assertIsInstance(replacement, TransmitterHelpPopover)
        assert isinstance(replacement, TransmitterHelpPopover)
        help_popover.finished.emit(0)
        self.assertIs(self.page._help_popover, replacement)
        replacement.reject()
        self.page.set_accent_color('#cc6699')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Confirmation and session transitions                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_valid_confirmation_commits_after_feedback_and_clears_secrets_before_signal(self) -> None:
        """Validate first, commit the exact code later, then expose completion with no retained key material."""
        self.start_and_send()
        self.page._copy_lkpk_button.click()
        self.enter_code()
        self.backend.validate_local_key_confirmation_code.assert_called_once_with('AF')
        self.backend.complete_local_key_exchange.assert_not_called()
        self.assertFalse(self.page._confirmation_code.isEnabled())
        self.assertFalse(self.page._resend_button.isEnabled())
        self.assertEqual(self.page._status.text(), 'Confirmation Code OK')
        self.assertIn(TEXT_NEW, self.page._status.styleSheet())
        self.page._confirmation_code.completed.emit('AF')
        self.assertEqual(self.backend.validate_local_key_confirmation_code.call_count, 1)
        self.page.completed.connect(self.assert_secrets_cleared)
        self.assertTrue(self.completed.wait(1000))
        self.backend.complete_local_key_exchange.assert_called_once_with('AF')
        self.assertEqual(self.completed.count(), 1)
        self.assertIsNone(self.page._backend)
        self.assertEqual(self.app.clipboard().text(), '')
        self.assert_secrets_cleared()

    def test_cancel_during_confirmation_retires_delayed_commit(self) -> None:
        """Discard a replacement exchange without allowing its accepted code to commit afterward."""
        self.start_and_send(allow_cancel=True)
        self.page._copy_lkpk_button.click()
        self.enter_code()
        QTest.mouseClick(self.page._cancel_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.cancelled.count(), 1)
        self.assertIsNone(self.page._backend)
        self.assertEqual(self.app.clipboard().text(), '')
        self.assert_secrets_cleared()
        self.assertFalse(self.completed.wait(600))
        self.backend.complete_local_key_exchange.assert_not_called()
        self.assertEqual(self.backend.cancel_local_key_exchange.call_count, 2)
        self.page._cancel()
        self.assertEqual(self.cancelled.count(), 2)

    def test_cancel_preserves_later_clipboard_copies(self) -> None:
        """Preserve text copied afterward, even if it matches the page's copy."""
        for copy_same_text in (True, False):
            with self.subTest(copy_same_text=copy_same_text):
                self.start_and_send(allow_cancel=True)
                self.page._copy_lkpk_button.click()
                clipboard = self.app.clipboard()
                later_copy = clipboard.text() if copy_same_text else 'unrelated clipboard contents'
                clipboard.setText(later_copy)

                self.page._cancel_button.click()

                self.assertEqual(clipboard.text(), later_copy)

    def test_new_session_cancels_old_timer_and_preserves_new_backend_identity(self) -> None:
        """Reset accepted feedback and secrets before binding another backend session."""
        self.start_and_send()
        self.enter_code()
        other = Mock(spec=TransmitterBackend)
        other.settings = Mock(spec=Settings, local_testing_mode=False, qubes=False)
        self.page.start_exchange(cast(TransmitterBackend, other))
        self.assertEqual(self.page._local_key_protection_key_text, '')
        self.assertEqual(self.page._confirmation_code_text, '')
        self.assertFalse(self.completed.wait(600))
        self.backend.complete_local_key_exchange.assert_not_called()
        other.complete_local_key_exchange.assert_not_called()
        self.assertIs(self.page._backend, other)

    def test_mandatory_setup_cannot_cancel_and_unstarted_actions_do_not_send(self) -> None:
        """Keep first-time setup mandatory and preserve the clipboard without generated key material."""
        self.page._cancel()
        self.assertEqual(self.cancelled.count(), 0)
        self.page._copy_lkpk()
        self.assertEqual(self.app.clipboard().text(), self.clipboard_text)
        self.page._new_local_key()
        self.assertEqual(self.page._status.text(), 'Local key exchange has not started.')
        self.page._confirmation_code.completed.emit('AF')
        self.assertEqual(self.page._status.text(), 'Local key exchange has not started.')
        self.backend.begin_local_key_exchange.assert_not_called()
        self.backend.validate_local_key_confirmation_code.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend failures and retries                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_send_failure_preserves_empty_key_and_allows_retry(self) -> None:
        """Transport and staged-key failures cannot display unconfirmed key material."""
        self.page.start_exchange(cast(TransmitterBackend, self.backend))
        self.page._contrast_slider.setValue(50)
        for error in (OSError('<b>Unavailable</b>'), RuntimeError('Unavailable'), SoftError('Busy'), ValueError('Invalid')):
            with self.subTest(error=type(error).__name__):
                self.backend.begin_local_key_exchange.side_effect = error
                QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.page._status.text(), str(error))
                self.assertEqual(self.page._local_key_protection_key_text, '')
                self.assertFalse(self.page._copy_lkpk_button.isEnabled())
        self.backend.begin_local_key_exchange.side_effect = None
        QTest.mouseClick(self.page._resend_button, Qt.MouseButton.LeftButton)
        self.assertTrue(self.page._copy_lkpk_button.isEnabled())

    def test_validation_rejections_and_transport_failures_leave_input_retryable(self) -> None:
        """Neither rejected codes nor failed authentication can schedule commitment."""
        self.start_and_send()
        self.backend.validate_local_key_confirmation_code.return_value = False
        self.enter_code()
        self.assertEqual(self.page._status.text(), 'Incorrect confirmation code')
        self.assertIn(TEXT_CAUTION, self.page._status.styleSheet())
        self.assertEqual(self.page._confirmation_code.selectedText(), 'AF')
        for error in (ValueError('Invalid'), OSError('<b>Unavailable</b>'), RuntimeError('Unavailable'), SoftError('Busy')):
            with self.subTest(error=type(error).__name__):
                self.backend.validate_local_key_confirmation_code.side_effect = error
                self.enter_code()
                expected = 'Incorrect confirmation code' if isinstance(error, ValueError) else str(error)
                self.assertEqual(self.page._status.text(), expected)
                self.assertTrue(self.page._confirmation_code.isEnabled())
                self.backend.complete_local_key_exchange.assert_not_called()
        self.assertEqual(self.completed.count(), 0)

    def test_commit_rejections_and_transport_failures_allow_explicit_retry(self) -> None:
        """A previously accepted code still requires backend confirmation when staged keys are promoted."""
        for verdict in (False, ValueError('Invalid'), OSError('<b>Unavailable</b>'), RuntimeError('Unavailable'), SoftError('Busy')):
            with self.subTest(verdict=verdict):
                self.start_and_send()
                self.backend.complete_local_key_exchange.side_effect = verdict if isinstance(verdict, Exception) else None
                self.backend.complete_local_key_exchange.return_value = False
                self.enter_code()
                timeout = QSignalSpy(self.page._confirmation_timer.timeout)
                self.assertTrue(timeout.wait(1000))
                expected = 'Incorrect confirmation code' if verdict is False or isinstance(verdict, ValueError) else str(verdict)
                self.assertEqual(self.page._status.text(), expected)
                self.assertTrue(self.page._confirmation_code.isEnabled())
                self.assertTrue(self.page._resend_button.isEnabled())
                self.assertEqual(self.completed.count(), 0)
        self.backend.complete_local_key_exchange.side_effect = None
        self.backend.complete_local_key_exchange.return_value = True
        self.enter_code()
        self.assertTrue(self.completed.wait(1000))
        self.assert_secrets_cleared()

    def test_cancel_failure_keeps_pending_key_but_stops_commit_until_user_retries(self) -> None:
        """A failed revocation must not allow an already scheduled commitment to finish."""
        self.start_and_send(allow_cancel=True)
        self.enter_code()
        self.backend.cancel_local_key_exchange.side_effect = OSError('<b>Database unavailable</b>')
        QTest.mouseClick(self.page._cancel_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.page._status.text(), '<b>Database unavailable</b>')
        self.assertEqual(self.cancelled.count(), 0)
        self.assertFalse(self.completed.wait(600))
        self.backend.complete_local_key_exchange.assert_not_called()
        self.assertTrue(self.page._local_key_protection_key_text)
        self.backend.cancel_local_key_exchange.side_effect = None
        QTest.mouseClick(self.page._cancel_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.cancelled.count(), 1)
        self.assert_secrets_cleared()


if __name__ == '__main__':
    unittest.main()
