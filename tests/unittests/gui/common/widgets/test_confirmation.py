"""Test confirmation-code presentation and completion signal boundaries.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from typing import ClassVar
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QKeySequence, QValidator
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.theme.colors import WHITE
from src.gui.common.widgets.confirmation import ConfirmationCodeInput, ConfirmationCodeLabel


class TestConfirmationCodes(unittest.TestCase):
    """Exercise real entry events up to the workflow's completed-code signal."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one GUI application alive for the fields."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Own every test widget and delete it after the test."""
        self.owner = QWidget()
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Flush widget destruction without timing-dependent waits."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_default_field_starts_empty_with_centered_two_character_input(self) -> None:
        """Do not imply a confirmed code through the default placeholder."""
        field = ConfirmationCodeInput(parent=self.owner)
        self.assertEqual(field.text(), '')
        self.assertEqual(field.placeholderText(), 'ff')
        self.assertEqual(field.validator().validate('abc', 3),
                         (QValidator.State.Invalid, 'abc', 3))
        self.assertEqual(field.width(), 72)
        self.assertEqual(field.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertTrue(field.font().bold())

    def test_custom_field_preserves_identity_dimensions_and_code_length(self) -> None:
        """Honor the caller's style selectors and longer hexadecimal code format."""
        field = ConfirmationCodeInput(parent=self.owner, width=140, minimum_height=48,
                                      object_name='receiverCode', role='confirmation',
                                      placeholder_text='ffff', code_length=4)
        self.assertEqual(field.objectName(), 'receiverCode')
        self.assertEqual(field.property('role'), 'confirmation')
        self.assertEqual(field.width(), 140)
        self.assertEqual(field.minimumHeight(), 48)
        self.assertEqual(field.placeholderText(), 'ffff')
        completed = QSignalSpy(field.completed)
        QTest.keyClicks(field, '1aB')
        self.assertEqual(completed.count(), 0)
        QTest.keyClicks(field, '2')
        self.assertEqual(completed.count(), 1)
        self.assertEqual(completed.at(0), ['1aB2'])

    def test_display_labels_keep_code_and_color_independent(self) -> None:
        """Recoloring Bob's displayed code must not overwrite Alice's code or style."""
        alice = ConfirmationCodeLabel('a5', parent=self.owner)
        bob = ConfirmationCodeLabel('b6', color='#123456', parent=self.owner)
        bob.set_code_color('#654321')
        self.assertEqual(alice.text(), 'a5')
        self.assertEqual(bob.text(), 'b6')
        self.assertIn(f'color: {WHITE};', alice.styleSheet())
        self.assertIn('color: #654321;', bob.styleSheet())
        self.assertNotIn('#123456', bob.styleSheet())
        self.assertEqual(bob.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertTrue(bob.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_default_completion_supports_entry_and_explicit_return_retry(self) -> None:
        """Emit once on complete entry and once more for a deliberate Return retry."""
        field = ConfirmationCodeInput(parent=self.owner)
        completed = QSignalSpy(field.completed)
        QTest.keyClicks(field, 'a')
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(completed.count(), 0)
        QTest.keyClicks(field, '5')
        self.assertEqual(completed.count(), 1)
        self.assertEqual(completed.at(0), ['a5'])
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(completed.count(), 2)
        self.assertEqual(completed.at(1), ['a5'])

    def test_return_only_mode_waits_for_a_complete_code(self) -> None:
        """Typing a code does not submit it when automatic completion is disabled."""
        field = ConfirmationCodeInput(parent=self.owner, emit_on_complete=False)
        completed = QSignalSpy(field.completed)
        QTest.keyClicks(field, 'F')
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(completed.count(), 0)
        QTest.keyClicks(field, '0')
        self.assertEqual(completed.count(), 0)
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(completed.count(), 1)
        self.assertEqual(completed.at(0), ['F0'])

    def test_automatic_only_mode_does_not_resubmit_on_return(self) -> None:
        """PSK-import style fields must emit only once for typing followed by Return."""
        field = ConfirmationCodeInput(parent=self.owner, emit_on_return=False)
        completed = QSignalSpy(field.completed)
        QTest.keyClicks(field, 'b6')
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(completed.count(), 1)
        self.assertEqual(completed.at(0), ['b6'])

    def test_both_completion_modes_can_be_disabled(self) -> None:
        """A caller can collect valid input without triggering confirmation."""
        field = ConfirmationCodeInput(parent=self.owner, emit_on_return=False, emit_on_complete=False)
        completed = QSignalSpy(field.completed)
        QTest.keyClicks(field, 'a5')
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(field.text(), 'a5')
        self.assertEqual(completed.count(), 0)

    def test_non_hexadecimal_typing_never_completes_a_code(self) -> None:
        """Reject invalid user characters rather than passing them to confirmation handlers."""
        field = ConfirmationCodeInput(parent=self.owner)
        completed = QSignalSpy(field.completed)
        QTest.keyClicks(field, 'gZ!')
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(field.text(), '')
        self.assertEqual(completed.count(), 0)
        QTest.keyClicks(field, 'a5f')
        self.assertEqual(field.text(), 'a5')
        self.assertEqual(completed.count(), 1)

    def test_oversized_paste_preserves_the_draft_without_completing_the_code(self) -> None:
        """Reject the full clipboard value and complete only a later exact paste."""
        clipboard = QApplication.clipboard()
        self.addCleanup(clipboard.clear)
        for code in ('a5', '12bd'):
            with self.subTest(length=len(code)):
                field     = ConfirmationCodeInput(code_length=len(code), parent=self.owner)
                rejected  = QSignalSpy(field.inputRejected)
                completed = QSignalSpy(field.completed)

                QTest.keyClicks(field, code[0])
                field.selectAll()
                clipboard.setText(code + '0')
                QTest.keySequence(field, QKeySequence.StandardKey.Paste)
                self.assertEqual(field.text(), code[0])
                self.assertEqual(rejected.count(), 1)
                self.assertEqual(completed.count(), 0)

                field.selectAll()
                clipboard.setText(code)
                QTest.keySequence(field, QKeySequence.StandardKey.Paste)
                self.assertEqual(field.text(), code)
                self.assertEqual(completed.count(), 1)
                self.assertEqual(completed.at(0), [code])

    def test_click_signal_precedes_normal_selection_handling(self) -> None:
        """Workflow click handlers can observe the previous selection before the caret moves."""
        field = ConfirmationCodeInput(parent=self.owner)
        field.setText('a5')
        field.selectAll()
        selections = []
        field.clicked.connect(lambda: selections.append(field.selectedText()))
        QTest.mouseClick(field, Qt.MouseButton.LeftButton)
        self.assertEqual(selections, ['a5'])
        self.assertEqual(field.selectedText(), '')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_completion_reaches_only_its_own_workflow_callback(self) -> None:
        """Bob's code must not invoke Alice's independently connected confirmation callback."""
        alice = ConfirmationCodeInput(parent=self.owner, emit_on_return=False)
        bob = ConfirmationCodeInput(parent=self.owner, emit_on_return=False)
        alice_confirm = Mock()
        bob_confirm = Mock()
        alice.completed.connect(alice_confirm)
        bob.completed.connect(bob_confirm)
        alice_confirm.assert_not_called()
        bob_confirm.assert_not_called()
        QTest.keyClicks(bob, 'b6')
        bob_confirm.assert_called_once_with('b6')
        alice_confirm.assert_not_called()
        self.assertEqual(alice.text(), '')


if __name__ == '__main__':
    unittest.main()
