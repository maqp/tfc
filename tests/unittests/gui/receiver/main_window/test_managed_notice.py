"""Test passive Receiver ownership notices, anchor routing and timed dismissal.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QHelpEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.receiver.common import MANAGED_NOTICE_TEXT
from src.gui.receiver.main_window.managed_notice import ManagedNoticeLabel, ManagedNoticeOverlay


class TestManagedNotice(unittest.TestCase):
    """Use actual child controls, mouse delivery, and the overlay's Qt timer."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for the notice's owning page."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Display two independently managed titles within one notice-owning page."""
        self.page = QWidget()
        self.page.resize(1200, 700)
        self.alice = ManagedNoticeLabel('Alice')
        self.bob = ManagedNoticeLabel('Bob')
        for label, point in ((self.alice, QPoint(100, 80)), (self.bob, QPoint(500, 300))):
            label.setParent(self.page)
            label.resize(140, 40)
            label.move(point)
        self.notice = ManagedNoticeOverlay(self.page)
        self.page.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy the page together with the notice and its pending timer."""
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_notice_is_hidden_child_with_readable_ownership_text_and_no_mouse_interception(self) -> None:
        """Explanation stays inside Receiver and lets underlying controls continue receiving input."""
        self.assertEqual(self.alice.text(), 'Alice')
        self.assertEqual(self.bob.text(), 'Bob')
        self.assertEqual(self.alice.cursor().shape(), Qt.CursorShape.ArrowCursor)
        self.assertIs(self.notice.parentWidget(), self.page)
        self.assertEqual(self.notice.text(), MANAGED_NOTICE_TEXT)
        self.assertTrue(self.notice.wordWrap())
        self.assertEqual(self.notice.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertTrue(self.notice.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
        self.assertTrue(self.notice.isHidden())
        self.assertIs(self.notice._timer.parent(), self.notice)
        self.assertTrue(self.notice._timer.isSingleShot())
        self.assertEqual(self.notice._timer.interval(), 2000)
        self.assertFalse(self.notice._timer.isActive())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_clipped_title_tooltip_shows_full_name_and_accepts_hover_event(self) -> None:
        """Reveal a clipped contact name through the managed label's Qt event handler."""
        self.alice.resize(10, 40)
        self.assertGreater(self.alice.fontMetrics().horizontalAdvance(self.alice.text()),
                           self.alice.contentsRect().width())
        event = QHelpEvent(QEvent.Type.ToolTip, QPoint(1, 2), QPoint(101, 82))
        event.ignore()

        with patch('src.gui.common.widgets.chrome.QToolTip.showText') as show_tooltip:
            self.assertTrue(QCoreApplication.sendEvent(self.alice, event))

        self.assertTrue(event.isAccepted())
        show_tooltip.assert_called_once_with(event.globalPos(), '<qt><pre>Alice</pre></qt>', self.alice)

    def test_only_enabled_primary_release_requests_notice_for_exact_label_and_point(self) -> None:
        """Disabled and secondary clicks cannot trigger management notices or borrow another label's anchor."""
        alice_notice = QSignalSpy(self.alice.managed_notice_requested)
        bob_notice = QSignalSpy(self.bob.managed_notice_requested)
        point = QPoint(35, 20)
        QTest.mouseClick(self.alice, Qt.MouseButton.LeftButton, pos=point)
        self.assertEqual(alice_notice.count(), 0)
        self.alice.set_managed_notice_enabled(True)
        self.assertEqual(self.alice.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        QTest.mouseClick(self.alice, Qt.MouseButton.RightButton, pos=point)
        self.assertEqual(alice_notice.count(), 0)
        QTest.mouseClick(self.alice, Qt.MouseButton.LeftButton, pos=point)
        self.assertEqual(alice_notice.count(), 1)
        self.assertIs(alice_notice.at(0)[0], self.alice)
        self.assertEqual(alice_notice.at(0)[1], point)
        self.assertEqual(bob_notice.count(), 0)
        self.alice.set_managed_notice_enabled(False)
        self.assertEqual(self.alice.cursor().shape(), Qt.CursorShape.ArrowCursor)
        QTest.mouseClick(self.alice, Qt.MouseButton.LeftButton, pos=point)
        self.assertEqual(alice_notice.count(), 1)

    def test_repeated_requests_reposition_same_notice_to_clicked_control_and_restart_timer(self) -> None:
        """The latest clicked title owns placement while one notice and one dismissal timer are reused."""
        for label in (self.alice, self.bob):
            label.set_managed_notice_enabled(True)
            label.managed_notice_requested.connect(self.notice.show_for)
            point = QPoint(10, 10)
            QTest.mouseClick(label, Qt.MouseButton.LeftButton, pos=point)
            self.assertTrue(self.notice.isVisible())
            self.assertEqual(self.notice.pos(), label.mapTo(self.page, point) + QPoint(8, 8))
            self.assertTrue(self.notice._timer.isActive())
            self.assertGreater(self.notice._timer.remainingTime(), 0)
            self.assertEqual(self.notice._timer.interval(), 2000)
            self.notice._timer.stop()
        self.assertEqual(self.page.findChildren(ManagedNoticeOverlay), [self.notice])

    def test_placement_flips_each_overflowing_edge_without_leaving_page(self) -> None:
        """Notice follows click coordinates and remains readable near each page corner."""
        for point, flip_x, flip_y in ((QPoint(100, 100), False, False),
                                      (QPoint(1190, 100), True, False),
                                      (QPoint(100, 690), False, True),
                                      (QPoint(1190, 690), True, True)):
            with self.subTest(point=point):
                self.notice.show_for(self.page, point)
                expected_x = point.x() - self.notice.width() - 8 if flip_x else point.x() + 8
                expected_y = point.y() - self.notice.height() - 8 if flip_y else point.y() + 8
                self.assertEqual(self.notice.pos(), QPoint(expected_x, expected_y))
                self.assertGreaterEqual(self.notice.x(), 8)
                self.assertGreaterEqual(self.notice.y(), 8)
                self.assertLessEqual(self.notice.x() + self.notice.width(), self.page.width() - 8)
                self.assertLessEqual(self.notice.y() + self.notice.height(), self.page.height() - 8)

    def test_small_page_constrains_notice_width_and_clamps_unavailable_anchor_space(self) -> None:
        """A constrained owner cannot produce negative placement or a nonpositive maximum width."""
        for width in (150, 12):
            with self.subTest(width=width):
                self.page.resize(width, 30)
                self.notice.show_for(self.page, QPoint(10, 28))
                self.assertEqual(self.notice.maximumWidth(), max(1, width - 16))
                self.assertLessEqual(self.notice.width(), self.notice.maximumWidth())
                self.assertEqual(self.notice.pos(), QPoint(8, 8))
                self.assertTrue(self.notice.isVisible())

    def test_timer_dismisses_notice_and_a_new_request_shows_it_again(self) -> None:
        """Exercise actual single-shot timeout delivery deterministically without sleeping for two seconds."""
        timeout = QSignalSpy(self.notice._timer.timeout)
        self.notice._timer.setInterval(0)
        self.notice.show_for(self.alice, QPoint(10, 10))
        self.assertTrue(self.notice.isVisible())
        self.app.processEvents()
        self.assertEqual(timeout.count(), 1)
        self.assertTrue(self.notice.isHidden())
        self.assertFalse(self.notice._timer.isActive())
        self.notice._timer.setInterval(2000)
        self.notice.show_for(self.bob, QPoint(10, 10))
        self.assertTrue(self.notice.isVisible())
        self.assertTrue(self.notice._timer.isActive())


if __name__ == '__main__':
    unittest.main()
