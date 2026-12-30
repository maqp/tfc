"""Test conversation-bound empty-history notices and timed dismissal.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt, QTimer
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QLayout, QWidget
from shiboken6 import isValid

from src.gui.common.message_history_popover import MessageHistoryNotFoundPopover
from src.gui.common.theme.colors import TEXT_CAUTION


class TestMessageHistoryPopover(unittest.TestCase):
    """Check notice content and how showing or closing it affects its timer."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application while surfaces are deleted."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own each notice without sharing conversation state."""
        self.owner = QWidget()
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Destroy surfaces and their pending timer callbacks."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_notice_uses_caution_presentation_and_default_top_center_pointer(self) -> None:
        """Use a brief caution notice rather than an actionable confirmation."""
        notice = MessageHistoryNotFoundPopover(self.owner, 'Alice')
        label = cast(QLabel, notice.findChild(QLabel))
        self.assertIsNotNone(label)
        self.assertEqual(notice.windowTitle(), 'Message logs not found')
        self.assertEqual(notice.objectName(), 'messageHistoryNotFoundPopover')
        self.assertEqual(notice.width(), 420)
        self.assertTrue(notice.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground))
        self.assertTrue(notice.testAttribute(Qt.WidgetAttribute.WA_StyledBackground))
        self.assertEqual(notice.ARROW_EDGE, 'top')
        self.assertEqual(notice.preferred_arrow_x(), 210)
        self.assertEqual(label.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertTrue(label.wordWrap())
        self.assertIn(TEXT_CAUTION, label.styleSheet())

    def test_vertical_margins_reserve_only_selected_arrow_edge(self) -> None:
        """Top and bottom notices must keep the pointer out of the message content."""
        for edge, margins in (('top', (22, 30, 22, 18)), ('bottom', (22, 18, 22, 30))):
            with self.subTest(edge=edge):
                notice = MessageHistoryNotFoundPopover(self.owner, 'Group', arrow_edge=edge)
                self.assertEqual(notice.ARROW_EDGE, edge)
                self.assertEqual(cast(QLayout, notice.layout()).getContentsMargins(), margins)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_pointer_alignment_follows_notice_width(self) -> None:
        """Caller-selected left, center, and right anchors remain distinct."""
        for alignment, expected in (('left', 42), ('center', 210), ('right', 378)):
            with self.subTest(alignment=alignment):
                notice = MessageHistoryNotFoundPopover(self.owner, 'Alice', arrow_alignment=alignment)
                self.assertEqual(notice.preferred_arrow_x(), expected)

    def test_dismissal_is_scheduled_once_for_two_seconds(self) -> None:
        """Initialization schedules only this notice's dismissal callback."""
        with patch('src.gui.common.message_history_popover.QTimer.singleShot', wraps=QTimer.singleShot) as schedule:
            notice = MessageHistoryNotFoundPopover(self.owner, 'Bob')
        schedule.assert_called_once_with(2000, notice.dismiss)

    def test_timer_dismisses_without_outcome_and_leaves_other_notice_alive(self) -> None:
        """A timer for Bob must not dismiss Alice or signal an action outcome."""
        alice = MessageHistoryNotFoundPopover(self.owner, 'Alice')
        with patch.object(MessageHistoryNotFoundPopover, 'DISPLAY_DURATION_MS', 0):
            bob = MessageHistoryNotFoundPopover(self.owner, 'Bob')
        bob_accepted = Mock()
        bob_rejected = Mock()
        bob.accepted.connect(bob_accepted)
        bob.rejected.connect(bob_rejected)
        bob_finished = QSignalSpy(bob.finished)
        alice_finished = QSignalSpy(alice.finished)
        self.owner.show()
        alice.show()
        bob.show()
        self.app.processEvents()
        self.assertEqual(bob_finished.count(), 1)
        self.assertEqual(bob_finished.at(0), [0])
        self.assertEqual(alice_finished.count(), 0)
        self.assertTrue(alice.isVisible())
        bob_accepted.assert_not_called()
        bob_rejected.assert_not_called()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(isValid(bob))
        self.assertTrue(isValid(alice))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_conversation_names_stay_separate_and_are_displayed_as_plain_text(self) -> None:
        """Names containing markup must not become links or replace another conversation."""
        names = ('Alice', 'Bob <a href="file:///secret">keys</a> & 群組', 'Charlie')
        notices = [MessageHistoryNotFoundPopover(self.owner, name) for name in names]
        for notice, name in zip(notices, names):
            label = cast(QLabel, notice.findChild(QLabel))
            self.assertIsNotNone(label)
            self.assertEqual(label.text(), f'No message logs were found for {name}')
            self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
            self.assertFalse(label.openExternalLinks())


if __name__ == '__main__':
    unittest.main()
