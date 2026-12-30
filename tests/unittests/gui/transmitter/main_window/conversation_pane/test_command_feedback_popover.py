"""Test literal command feedback and owned, temporary dismissal."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt, QTimer
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.gui.transmitter.main_window.conversation_pane.command_feedback_popover import CommandFeedbackPopover


class TestCommandFeedbackPopover(unittest.TestCase):
    """Keep feedback messages literal and timer outcomes local to the bubble that owns them."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for real timer delivery."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a visible feedback bubble with a message containing markup."""
        self.owner = QWidget()
        self.owner.show()
        self.message = '<b>Alice & Bob</b>: operation unchanged'
        self.popover = CommandFeedbackPopover(self.owner, self.message)
        self.popover.show()

    def tearDown(self) -> None:
        """Delete the owner and cancel every child timer before the next test."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_message_is_literal_and_arrow_stays_at_the_preferred_edge(self) -> None:
        """Markup in command status cannot become formatting that obscures the original message."""
        label = self.popover.findChild(QLabel)
        self.assertIsInstance(label, QLabel)
        self.assertEqual(label.text(), self.message)
        self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(label.wordWrap())
        self.assertEqual(self.popover.preferred_arrow_x(), self.popover.ARROW_MARGIN)
        self.assertEqual(self.popover.width(), self.popover.POPOVER_WIDTH)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_timer_dismisses_without_accepting_or_rejecting_an_operation(self) -> None:
        """Timeout closes informational feedback exactly once and carries no privileged consent."""
        timer = self.popover.findChild(QTimer)
        self.assertIsInstance(timer, QTimer)
        self.assertIs(timer.parent(), self.popover)
        self.assertTrue(timer.isSingleShot())
        self.assertTrue(timer.isActive())
        self.assertEqual(timer.interval(), 2000)
        finished = QSignalSpy(self.popover.finished)
        accepted, rejected = QSignalSpy(self.popover.accepted), QSignalSpy(self.popover.rejected)
        timer.start(0)
        self.assertTrue(finished.wait(1000))
        self.assertEqual(finished.count(), 1)
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(rejected.count(), 0)
        self.assertTrue(self.popover.isHidden())

    def test_one_bubbles_timeout_cannot_dismiss_another_bubbles_message(self) -> None:
        """Independent feedback surfaces retain independent text and timer ownership."""
        other = CommandFeedbackPopover(self.owner, 'Carol: different operation')
        other.show()
        first_timer = self.popover.findChild(QTimer)
        self.assertIsInstance(first_timer, QTimer)
        finished, other_finished = QSignalSpy(self.popover.finished), QSignalSpy(other.finished)
        first_timer.start(0)
        self.assertTrue(finished.wait(1000))
        self.assertEqual(other_finished.count(), 0)
        self.assertTrue(other.isVisible())
        label = other.findChild(QLabel)
        self.assertIsInstance(label, QLabel)
        self.assertEqual(label.text(), 'Carol: different operation')

    def test_early_dismissal_deletes_its_pending_timer(self) -> None:
        """Closing a bubble before timeout cannot leave a callback targeting a deleted widget."""
        timer = self.popover.findChild(QTimer)
        self.assertIsInstance(timer, QTimer)
        destroyed, finished = QSignalSpy(timer.destroyed), QSignalSpy(self.popover.finished)
        self.popover.dismiss()
        self.assertEqual(finished.count(), 1)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(destroyed.count(), 1)
