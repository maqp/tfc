"""Test printed PSK entry, checksum feedback and credential-gated import requests.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from typing import cast, ClassVar

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton

from src.common.crypto.psk_printable import encode_printable_psk
from src.common.statics import CompoundFieldLength
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_MUTED, TEXT_NEW, TEXT_NORMAL
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.printed_psk_import_view import (
    PRINTED_PSK_CHUNK_BACKGROUND,
    PRINTED_PSK_CHUNK_HEIGHT,
    PRINTED_PSK_CHUNK_WIDTH,
    PRINTED_PSK_ENCODED_LENGTH,
    PRINTED_PSK_GROUPS,
    PrintedPSKChunkBox,
    PrintedPSKChunkFrame,
    ReceiverPrintedPSKImportView,
)


class TestReceiverPrintedPSKImportView(unittest.TestCase):
    """Use real input widgets, printable checksums, paint/focus events and workflow signals."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a GUI application and clipboard for input events."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a short view so focused rows must scroll into view."""
        self.view = ReceiverPrintedPSKImportView()
        self.view.resize(760, 320)
        self.view.show()
        self.view.activateWindow()
        self.app.processEvents()
        self.input = self.view._psk_input
        self.fields = self.input.findChildren(PrintedPSKChunkBox)
        self.valid = encode_printable_psk(bytes(range(CompoundFieldLength.PSK_FILE_SIZE)))
        self.invalid = ('A' if self.valid[0] != 'A' else 'B') + self.valid[1:]
        self.requested = QSignalSpy(self.view.import_requested)

    def tearDown(self) -> None:
        """Clear clipboard test data and release the entire view."""
        QApplication.clipboard().clear()
        self.view.close()
        self.view.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_fixed_format_labels_frames_masked_password_and_initial_state(self) -> None:
        """Retain the 25 five-character fields used in the printed PSK layout."""
        self.assertEqual(len(self.fields), 25)
        self.assertEqual([label.text() for label in self.input.findChildren(QLabel, 'mutedLabel')],
                         [label for label, _group in PRINTED_PSK_GROUPS])
        self.assertEqual(self.fields[-1].maxLength(), 5)
        self.assertEqual(self.input._input_status.text(), f'0/{PRINTED_PSK_ENCODED_LENGTH}')
        self.assertFalse(self.input.has_valid_checksum())
        self.assertFalse(self.view._import_button.isEnabled())
        self.assertEqual(self.view._password.echoMode(), self.view._password.EchoMode.Password)
        frame = self.input.findChildren(PrintedPSKChunkFrame)[0]
        self.assertEqual((frame.width(), frame.height()), (PRINTED_PSK_CHUNK_WIDTH, PRINTED_PSK_CHUNK_HEIGHT))
        self.assertIs(frame.focusProxy(), self.fields[0])
        self.assertEqual(self.fields[0].geometry(), frame.rect())
        self.assertEqual(frame.grab().toImage().pixelColor(8, 8), QColor(PRINTED_PSK_CHUNK_BACKGROUND))
        self.view.set_accent_color('#123abc')
        self.assertIn('#123abc', self.view._psk_scroll_area.styleSheet())

    def test_status_is_literal_and_can_be_hidden_or_reset_to_default_color(self) -> None:
        """Untrusted backend status markup cannot become a link or formatted trust indicator."""
        self.view.set_status('<b>Invalid & unsafe</b>', TEXT_CAUTION)
        self.assertEqual(self.view._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.view._status.text(), '<b>Invalid & unsafe</b>')
        self.assertTrue(self.view._status.isVisible())
        self.assertIn(TEXT_CAUTION, self.view._status.styleSheet())
        self.view.set_status('Retry')
        self.assertIn(TEXT_MUTED, self.view._status.styleSheet())
        self.view.set_status('')
        self.assertFalse(self.view._status.isVisible())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_partial_invalid_complete_valid_and_cleared_input_have_distinct_feedback(self) -> None:
        """Completeness cannot imply a valid checksum or enable import."""
        self.view._password.setText('password')
        self.input.set_printed_psk_text(self.valid[:9])
        self.assertFalse(self.input.is_complete())
        self.assertEqual(self.input._input_status.text(), f'9/{PRINTED_PSK_ENCODED_LENGTH}')
        self.input.set_printed_psk_text(self.invalid)
        self.assertTrue(self.input.is_complete())
        self.assertFalse(self.input.has_valid_checksum())
        self.assertIn('Checksum error', self.input._input_status.text())
        self.assertTrue(all(TEXT_CAUTION in field.styleSheet() for field in self.fields))
        self.assertFalse(self.view._import_button.isEnabled())
        self.input.set_printed_psk_text(self.valid)
        self.assertTrue(self.input.has_valid_checksum())
        self.assertTrue(all(TEXT_NEW in field.styleSheet() for field in self.fields))
        self.assertTrue(self.view._import_button.isEnabled())
        self.input.clear_chunks()
        self.assertFalse(self.input.has_valid_checksum())
        self.assertTrue(all(f'color: {TEXT_NORMAL};' in field.styleSheet() for field in self.fields))
        self.assertFalse(self.view._import_button.isEnabled())

    def test_changed_final_character_disables_import_and_blocks_keyboard_submission(self) -> None:
        """Reject padding-only and checksum changes even after displaying a valid PSK."""
        self.view._password.setText('password')
        for final_character in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567':
            if final_character == self.valid[-1]:
                continue
            with self.subTest(final_character=final_character):
                self.input.set_printed_psk_text(self.valid)
                self.assertTrue(self.input.has_valid_checksum())
                self.assertTrue(self.view._import_button.isEnabled())

                self.fields[-1].setFocus()
                QTest.keyClick(self.fields[-1], Qt.Key.Key_End)
                QTest.keyClick(self.fields[-1], Qt.Key.Key_Backspace)
                QTest.keyClicks(self.fields[-1], final_character)
                self.assertEqual(self.view.printed_psk, self.valid[:-1] + final_character)
                self.assertFalse(self.input.has_valid_checksum())
                self.assertIn('Checksum error', self.input._input_status.text())
                self.assertFalse(self.view._import_button.isEnabled())
                QTest.keyClick(self.view._password, Qt.Key.Key_Return)
                self.assertEqual(self.requested.count(), 0)

    def test_bulk_input_removes_grouping_filters_characters_and_limits_length(self) -> None:
        """Send one combined update from grouped or lowercase input and discard excess characters."""
        changed = QSignalSpy(self.input.text_changed)
        grouped = '- \n'.join(self.valid[index:index + 5].lower() for index in range(0, len(self.valid), 5))
        self.input.set_printed_psk_text(grouped)
        self.assertEqual(self.view.printed_psk, self.valid)
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), [self.valid])
        self.input.set_printed_psk_text('!#' + self.valid + 'EXTRA')
        self.assertEqual(self.view.printed_psk, self.valid)
        self.assertEqual(changed.count(), 2)

    def test_first_field_full_paste_and_real_chunk_edits_preserve_navigation(self) -> None:
        """Spread pasted PSK text across fields and filter typed chunks before advancing focus."""
        QApplication.clipboard().setText(self.valid.lower())
        self.fields[0].paste()
        self.assertEqual(self.view.printed_psk, self.valid)
        self.view.reset()
        self.view.focus_psk()
        QTest.keyClicks(self.fields[0], 'abcde')
        self.assertEqual(self.fields[0].text(), 'ABCDE')
        self.assertTrue(self.fields[1].hasFocus())
        QTest.keyClick(self.fields[1], Qt.Key.Key_Backspace)
        self.assertEqual(self.fields[0].text(), 'ABCD')
        self.assertTrue(self.fields[0].hasFocus())

    def test_silent_bulk_update_refreshes_checksum_truth_without_emitting_change(self) -> None:
        """Suppressing external notifications cannot leave a previous valid checksum attached to new invalid text."""
        changed = QSignalSpy(self.input.text_changed)
        self.input.set_printed_psk_text(self.valid, emit_changed=False)
        self.assertEqual(self.input.printed_psk_text(), self.valid)
        self.assertTrue(self.input.has_valid_checksum())
        self.input.set_printed_psk_text(self.invalid, emit_changed=False)
        self.assertFalse(self.input.has_valid_checksum())
        self.assertIn('Checksum error', self.input._input_status.text())
        self.assertEqual(changed.count(), 0)

    def test_focusing_last_chunk_scrolls_its_group_into_view(self) -> None:
        """On a short display the focused PSK row remains reachable."""
        focused = QSignalSpy(self.input.focused_chunk_changed)
        self.fields[-1].setFocus()
        self.app.processEvents()
        self.assertGreater(focused.count(), 0)
        self.assertIs(focused.at(focused.count() - 1)[0], self.fields[-1])
        self.assertGreater(self.view._psk_scroll_area.verticalScrollBar().value(), 0)
        self.view.focus_psk()
        self.assertTrue(self.fields[0].hasFocus())

    def test_return_blocks_incomplete_bad_checksum_and_missing_password_before_submission(self) -> None:
        """Keyboard submission cannot bypass the same credential gates as the disabled Import button."""
        password = self.view._password
        password.setText('secret')
        QTest.keyClick(password, Qt.Key.Key_Return)
        self.assertEqual(self.requested.count(), 0)
        self.assertEqual(self.view._status.text(), 'Enter the complete printed PSK.')
        self.input.set_printed_psk_text(self.invalid)
        QTest.keyClick(password, Qt.Key.Key_Return)
        self.assertEqual(self.requested.count(), 0)
        self.assertTrue(self.fields[0].hasFocus())
        self.input.set_printed_psk_text(self.valid)
        password.clear()
        QTest.keyClick(password, Qt.Key.Key_Return)
        self.assertEqual(self.requested.count(), 0)
        self.assertEqual(self.view._status.text(), 'Enter the PSK password.')
        self.assertTrue(password.hasFocus())

    def test_successful_submission_preserves_password_and_retry_reset_and_cancel_are_explicit(self) -> None:
        """Valid submission emits credentials once per action; reset/cancel never submit another import."""
        self.input.set_printed_psk_text(self.valid)
        self.view._password.setText('  secret  ')
        QTest.mouseClick(self.view._import_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.requested.count(), 1)
        self.assertEqual(self.requested.at(0), [self.valid, '  secret  '])
        self.view.set_status('Wrong password', TEXT_CAUTION)
        self.view.focus_password()
        self.assertEqual(self.view._password.selectedText(), '  secret  ')
        self.assertTrue(self.view._password.hasFocus())
        QTest.keyClick(self.view._password, Qt.Key.Key_Return)
        self.assertEqual(self.requested.count(), 2)
        cancel = QSignalSpy(self.view.cancel_requested)
        button = next(button for button in self.view.findChildren(QPushButton) if button.text() == 'Cancel')
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.assertEqual(cancel.count(), 1)
        self.view.reset()
        self.assertEqual((self.view.password, self.view.printed_psk), ('', ''))
        self.assertFalse(self.view._import_button.isEnabled())
        self.assertFalse(self.view._status.isVisible())
        self.assertEqual(self.requested.count(), 2)


if __name__ == '__main__':
    unittest.main()
