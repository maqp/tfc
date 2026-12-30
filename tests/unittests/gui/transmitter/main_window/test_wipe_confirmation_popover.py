"""Test explicit wipe confirmation and every safe cancellation path."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.gui.common.theme.colors import BUTTON_CANVAS, DANGER, DANGER_HIGHLIGHT
from src.gui.transmitter.main_window.wipe_confirmation_popover import WipeConfirmationPopover


class TestWipeConfirmationPopover(unittest.TestCase):
    """Require an explicit destructive action and keep rejection separate from acceptance."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for real confirmation controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Show an owned confirmation with the safe action initially focused."""
        self.owner = QWidget()
        self.owner.show()
        self.popover = WipeConfirmationPopover(self.owner)
        self.popover.show()
        self.app.processEvents()
        self.accepted = QSignalSpy(self.popover.accepted)
        self.rejected = QSignalSpy(self.popover.rejected)
        self.finished = QSignalSpy(self.popover.finished)

    def tearDown(self) -> None:
        """Release the confirmation without invoking any backend wipe operation."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_fixed_danger_palette_and_warning_do_not_use_the_user_accent(self) -> None:
        """The destructive action remains visually distinct even with a customized parent theme."""
        self.owner.setStyleSheet('QPushButton { background: #123456; }')
        self.assertEqual(self.popover.cancel_button.property('role'), 'wipeCancel')
        self.assertEqual(self.popover.wipe_button.property('role'), 'wipeConfirm')
        self.assertEqual(self.popover.CANCEL_BACKGROUND, BUTTON_CANVAS)
        self.assertEqual(self.popover.WIPE_BACKGROUND, DANGER)
        self.assertEqual(self.popover.WIPE_HOVER, DANGER_HIGHLIGHT)
        levels = []
        for value in (self.popover.WIPE_BACKGROUND, self.popover.WIPE_HOVER, self.popover.WIPE_PRESSED):
            color = QColor(value)
            self.assertGreater(color.red(), color.green())
            self.assertGreater(color.red(), color.blue())
            levels.append(color.red() + color.green() + color.blue())
        self.assertEqual(levels, sorted(levels))
        cancel_levels = [QColor(value).red() for value in (self.popover.CANCEL_BACKGROUND,
                                                         self.popover.CANCEL_HOVER,
                                                         self.popover.CANCEL_PRESSED)]
        self.assertEqual(cancel_levels, sorted(cancel_levels))
        self.assertIn('#ffffff', self.popover.styleSheet())
        for value in (self.popover.CANCEL_BACKGROUND, self.popover.CANCEL_HOVER,
                      self.popover.CANCEL_PRESSED, self.popover.WIPE_BACKGROUND,
                      self.popover.WIPE_HOVER, self.popover.WIPE_PRESSED):
            self.assertIn(value, self.popover.styleSheet())
        self.assertNotIn('#123456', self.popover.styleSheet())
        self.assertIn('Wipe all TFC user data and power off systems?', [label.text() for label in self.popover.findChildren(QLabel)])
        self.assertIs(QApplication.focusWidget(), self.popover.cancel_button)
        self.assertEqual(self.accepted.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_cancel_click_rejects_once_without_accepting(self) -> None:
        """Cancel can never send the destructive acceptance signal."""
        self.popover.cancel_button.click()
        self.assertEqual(self.rejected.count(), 1)
        self.assertEqual(self.accepted.count(), 0)
        self.assertEqual(self.finished.count(), 1)
        self.assertTrue(self.popover.isHidden())

    def test_escape_rejects_and_unrelated_key_or_initial_return_cannot_accept(self) -> None:
        """Ordinary keyboard use cannot accidentally confirm a wipe."""
        QTest.keyClick(self.popover, Qt.Key.Key_F1)
        QTest.keyClick(self.popover.cancel_button, Qt.Key.Key_Return)
        self.assertEqual(self.accepted.count(), 0)
        self.assertEqual(self.rejected.count(), 0)
        QTest.keyClick(self.popover, Qt.Key.Key_Escape)
        self.assertEqual(self.rejected.count(), 1)
        self.assertEqual(self.accepted.count(), 0)
        self.assertEqual(self.finished.count(), 1)

    def test_window_close_rejects_without_accepting(self) -> None:
        """Closing the confirmation is cancellation rather than destructive consent."""
        self.popover.close()
        self.assertEqual(self.rejected.count(), 1)
        self.assertEqual(self.accepted.count(), 0)
        self.assertEqual(self.finished.count(), 1)

    def test_explicit_wipe_click_accepts_once_without_rejection(self) -> None:
        """Only the explicit Wipe control emits acceptance, exactly once."""
        self.popover.wipe_button.click()
        self.assertEqual(self.accepted.count(), 1)
        self.assertEqual(self.rejected.count(), 0)
        self.assertEqual(self.finished.count(), 1)
        self.assertTrue(self.popover.isHidden())
