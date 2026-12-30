"""Test Receiver decimal local-key input, validation locking, paste and contrast.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QValidator
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.gui.common.theme.colors import ACCENT, contrast_color, grayscale_contrast_color
from src.gui.receiver.common import LOCAL_KEY_CHUNK_BACKGROUND_GRAY, LOCAL_KEY_CHUNK_LETTERS, LOCAL_KEY_CHUNK_PLACEHOLDER
from src.gui.receiver.local_key_setup.local_key_input import LocalKeyChunkInput


class TestLocalKeyChunkInput(unittest.TestCase):
    """Deliver real input events and distinguish complete text from backend acceptance."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application and clipboard for real widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Show the fixed 87-digit LKPK grid with real completion/paste signals."""
        self.input = LocalKeyChunkInput()
        self.input.show()
        self.input.activateWindow()
        self.app.processEvents()
        self.boxes = self.input._boxes
        self.key   = LocalKeyProtectionKey(b'\x11' * 32).to_base10()

        self.completed = QSignalSpy(self.input.completed)
        self.pasted = QSignalSpy(self.input.full_key_paste_requested)

    def tearDown(self) -> None:
        """Discard clipboard data and release the grid."""
        QApplication.clipboard().clear()
        self.input.close()
        self.input.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_fixed_chunks_labels_and_placeholders_match_the_complete_local_key_format(self) -> None:
        """Keep 29 labeled three-digit fields empty until local-key entry begins."""
        self.assertEqual(len(self.key), 87)
        self.assertEqual(len(self.boxes), 29)
        self.assertEqual([label.text() for label in self.input.findChildren(QLabel)], list(LOCAL_KEY_CHUNK_LETTERS))
        for box in self.boxes:
            result = box.validator().validate('1234', 0)
            if not isinstance(result, tuple):
                self.fail('Expected a validator result tuple.')
            self.assertEqual(result[0], QValidator.State.Invalid)
            self.assertEqual(box.placeholderText(), LOCAL_KEY_CHUNK_PLACEHOLDER)
            self.assertFalse(box.isReadOnly())
        self.assertEqual(self.input.key_text(), '')

    def test_contrast_clamps_and_applies_same_value_to_entered_placeholder_and_selected_text(self) -> None:
        """Out-of-range slider values cannot change the intended contrast range or selection policy."""
        for supplied, bounded in ((-5, 0), (40, 40), (120, 100)):
            with self.subTest(contrast=supplied):
                self.input.set_contrast(supplied)
                color    = grayscale_contrast_color(bounded, LOCAL_KEY_CHUNK_BACKGROUND_GRAY)
                selected = contrast_color(bounded, ACCENT)
                for box in self.boxes:
                    self.assertIn(f'color: {color};', box.styleSheet())
                    self.assertIn(f'placeholder-text-color: {color};', box.styleSheet())
                    self.assertIn(f'selection-color: {selected};', box.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_decimal_entry_rejects_letters_and_emits_only_when_complete(self) -> None:
        """Accept decimal digits, reject letters and emit exactly the complete LKPK."""
        self.boxes[0].setFocus()
        QTest.keyClicks(self.boxes[0], 'aAOIl')
        self.assertEqual(self.input.key_text(), '')
        self.assertEqual(self.completed.count(), 0)
        for index, box in enumerate(self.boxes):
            QTest.keyClicks(box, self.key[index * 3:index * 3 + 3])
            self.assertEqual(self.completed.count(), int(index == len(self.boxes) - 1))
        self.assertEqual(self.completed.at(0), [self.key])
        self.assertTrue(all(box.placeholderText() == '' for box in self.boxes))

    def test_focus_finds_first_incomplete_chunk_and_uses_last_when_every_chunk_is_full(self) -> None:
        """A retry directs the user to missing text without moving to a different credential field."""
        self.boxes[0].setText(self.key[:3])
        self.boxes[1].setText(self.key[3:4])
        self.input.focus_first_empty()
        self.assertTrue(self.boxes[1].hasFocus())
        self.assertEqual(self.boxes[1].cursorPosition(), 1)
        self.input.set_key_text(self.key)
        self.assertEqual(self.completed.at(0), [self.key])
        self.input.focus_first_empty()
        self.assertTrue(self.boxes[-1].hasFocus())

    def test_backend_acceptance_locks_editing_and_reset_restores_fresh_entry(self) -> None:
        """Completion is not acceptance: only mark_valid freezes input, while reset permits a new exchange."""
        self.input.set_key_text(self.key)
        self.assertTrue(all(not box.isReadOnly() for box in self.boxes))
        self.input.mark_valid()
        self.assertTrue(all(box.isReadOnly() for box in self.boxes))
        QTest.keyClicks(self.boxes[0], '123')
        self.input.enter_digit('4')
        self.input.backspace()
        self.assertEqual(self.input.key_text(), self.key)
        # Refreshing the same accepted text must not request another backend import.
        self.input.set_chunk_text(self.key)
        self.assertEqual(self.completed.count(), 1)
        self.input.reset()
        self.assertEqual(self.input.key_text(), '')
        self.assertTrue(all(not box.isReadOnly() for box in self.boxes))
        self.assertTrue(all(box.placeholderText() == LOCAL_KEY_CHUNK_PLACEHOLDER for box in self.boxes))
        self.assertEqual(self.completed.count(), 1)
        QTest.keyClicks(self.boxes[0], '123')
        self.assertEqual(self.input.key_text(), '123')

    def test_keypad_digits_and_backspace_follow_keyboard_chunk_navigation(self) -> None:
        """Move between chunks and emit digit notifications only for accepted input."""
        entered = QSignalSpy(self.input.digit_entered)
        self.boxes[0].setFocus()
        for digit in '1234':
            self.input.enter_digit(digit)
        self.assertEqual(self.input.key_text(), '1234')
        self.assertTrue(self.boxes[1].hasFocus())
        self.assertEqual(entered.count(), 4)

        self.input.backspace()
        self.assertEqual(self.input.key_text(), '123')
        self.input.backspace()
        self.assertEqual(self.input.key_text(), '12')
        self.assertTrue(self.boxes[0].hasFocus())
        self.assertEqual(entered.count(), 4)

        QTest.keyClick(self.boxes[0], Qt.Key.Key_Left)
        self.input.enter_digit('0')
        self.assertEqual(self.input.key_text(), '102')
        self.assertEqual(entered.count(), 5)

    def test_keypad_restores_focus_to_first_incomplete_chunk(self) -> None:
        """Resume keypad editing when no chunk currently owns keyboard focus."""
        self.boxes[0].clearFocus()
        self.input.enter_digit('5')
        self.assertEqual(self.input.key_text(), '5')
        self.assertTrue(self.boxes[0].hasFocus())

        self.boxes[0].clearFocus()
        self.input.backspace()
        self.assertEqual(self.input.key_text(), '')
        self.assertTrue(self.boxes[0].hasFocus())

    def test_whole_key_paste_is_explicitly_enabled_and_reaches_page_without_auto_completion(self) -> None:
        """Field A forwards full LKPK paste only in the enabled mode; the page owns validation/clipboard clearing."""
        QApplication.clipboard().setText(self.key)
        self.boxes[0].paste()
        self.assertEqual(self.pasted.count(), 0)
        self.assertEqual(self.input.key_text(), '')
        self.input.reset()
        self.input.set_full_key_paste_enabled(True)
        self.boxes[0].paste()
        self.assertEqual(self.pasted.count(), 1)
        self.assertEqual(self.pasted.at(0), [self.key])
        self.assertEqual(self.completed.count(), 0)
        self.assertEqual(self.input.key_text(), '')
        self.input.set_full_key_paste_enabled(False)
        self.boxes[0].paste()
        self.assertEqual(self.pasted.count(), 1)
        self.assertEqual(self.input.key_text(), '')


if __name__ == '__main__':
    unittest.main()
