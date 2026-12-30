"""Test profile-name requests and corrections before the owner commits creation."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QValidator
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.common.entities.profile import MAX_PROFILE_NAME_CHARS
from src.gui.transmitter.create_profile_popover import CreateProfilePopover


class TestCreateProfilePopover(unittest.TestCase):
    """Keep name validation local and profile creation under the owning page."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real widget input."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Construct an independently owned profile name form."""
        self.owner = QWidget()
        self.popover = CreateProfilePopover(self.owner)

    def tearDown(self) -> None:
        """Destroy the form and its owner together."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_form_limits_name_and_disables_submission(self) -> None:
        """A new form has no implicit name and enforces the domain's input length."""
        self.assertEqual(self.popover.windowTitle(), 'Create Profile')
        self.assertEqual(self.popover.name_input.text(), '')
        result = self.popover.name_input.validator().validate('N' * (MAX_PROFILE_NAME_CHARS + 1), 0)
        if not isinstance(result, tuple):
            self.fail('Expected the validator state, input and cursor position')
        self.assertEqual(result[0], QValidator.State.Invalid)
        self.assertFalse(self.popover.ok_button.isEnabled())
        self.assertEqual(self.popover.cancel_button.property('role'), 'neutralAction')
        self.assertEqual(self.popover.ok_button.property('role'), 'neutralAction')
        self.assertTrue(self.popover.error_label.isHidden())
        self.popover.name_input.setText('A' * (MAX_PROFILE_NAME_CHARS + 1))
        self.assertEqual(self.popover.name_input.text(), 'A' * (MAX_PROFILE_NAME_CHARS + 1))
        self.assertFalse(self.popover.ok_button.isEnabled())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_only_nonempty_printable_names_enable_submission(self) -> None:
        """Whitespace and embedded control characters cannot request creation."""
        submitted = QSignalSpy(self.popover.submitted)
        for name in ('', '   ', 'Work\x01Team'):
            with self.subTest(name=name):
                self.popover.name_input.setText(name)
                self.assertFalse(self.popover.ok_button.isEnabled())
                self.popover.submit()
                QTest.keyClick(self.popover.name_input, Qt.Key.Key_Return)
                self.assertEqual(submitted.count(), 0)
        for name in ('Work', '  Friends  ', 'Ystävät'):
            with self.subTest(name=name):
                self.popover.name_input.setText(name)
                self.assertTrue(self.popover.ok_button.isEnabled())

    def test_edit_clears_error_and_keeps_draft_available(self) -> None:
        """Backend rejection preserves the literal message and name until correction."""
        self.popover.name_input.setText('Work')
        accepted = QSignalSpy(self.popover.accepted)
        self.popover.show_error('<b>Profile already exists.</b>')
        self.assertEqual(self.popover.error_label.text(), '<b>Profile already exists.</b>')
        self.assertEqual(self.popover.error_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertFalse(self.popover.error_label.isHidden())
        self.assertEqual(self.popover.name_input.text(), 'Work')
        self.assertEqual(accepted.count(), 0)
        self.popover.name_input.setText('Friends')
        self.assertTrue(self.popover.error_label.isHidden())
        self.assertTrue(self.popover.ok_button.isEnabled())

    def test_cancel_and_escape_reject_without_submission(self) -> None:
        """Both cancellation routes discard even a valid entered name."""
        for escape in (False, True):
            with self.subTest(escape=escape):
                popover = CreateProfilePopover(self.owner)
                popover.name_input.setText('Work')
                submitted, rejected = QSignalSpy(popover.submitted), QSignalSpy(popover.rejected)
                if escape:
                    QTest.keyClick(popover, Qt.Key.Key_Escape)
                else:
                    popover.cancel_button.click()
                self.assertEqual(submitted.count(), 0)
                self.assertEqual(rejected.count(), 1)

    def test_other_keys_do_not_finish_or_submit_form(self) -> None:
        """Ordinary popover key handling must not turn into a backend action."""
        submitted, finished = QSignalSpy(self.popover.submitted), QSignalSpy(self.popover.finished)
        QTest.keyClick(self.popover, Qt.Key.Key_Left)
        self.assertEqual(submitted.count(), 0)
        self.assertEqual(finished.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_button_and_return_emit_trimmed_name_once_without_accepting(self) -> None:
        """Each action sends its own current name and waits for the owner's verdict."""
        submitted, accepted = QSignalSpy(self.popover.submitted), QSignalSpy(self.popover.accepted)
        self.popover.name_input.setText('  Work  ')
        self.popover.ok_button.click()
        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), ['Work'])
        self.popover.name_input.setText('  Friends  ')
        QTest.keyClick(self.popover.name_input, Qt.Key.Key_Return)
        self.assertEqual(submitted.count(), 2)
        self.assertEqual(submitted.at(1), ['Friends'])
        self.assertEqual(accepted.count(), 0)
