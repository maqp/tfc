"""Test Source-controlled System Log indicator and click-triggered management notices.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication

from src.gui.receiver.common import SYSTEM_LOG_TITLE
from src.gui.common.theme.colors import BUTTON_CANVAS, TEXT_CAUTION, TEXT_DANGER
from src.gui.receiver.main_window.navigation_pane.system_windows import SystemLogIndicator


class TestSystemLogIndicator(unittest.TestCase):
    """Use actual mouse delivery and button signals while preserving authoritative checked state."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep an application alive for the real indicator."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Show an initially unselected System Log button."""
        self.indicator = SystemLogIndicator()
        self.indicator.resize(160, 50)
        self.indicator.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dispose of the indicator after each input sequence."""
        self.indicator.close()
        self.indicator.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unread_blink_retains_danger_priority_and_clear_stops_timer(self) -> None:
        """Blink both phases without selecting the log, then clear all alert styling."""
        self.indicator.add_unread_alert(TEXT_CAUTION)
        self.assertTrue(self.indicator._blink_timer.isActive())
        self.assertIn(TEXT_CAUTION, self.indicator.styleSheet())
        self.indicator._blink_timer.timeout.emit()
        self.assertIn(BUTTON_CANVAS, self.indicator.styleSheet())
        self.indicator.add_unread_alert(TEXT_CAUTION)
        self.assertFalse(self.indicator._blink_on)
        self.indicator._blink_timer.timeout.emit()
        self.assertIn(TEXT_CAUTION, self.indicator.styleSheet())
        self.indicator.add_unread_alert(TEXT_DANGER)
        self.indicator.add_unread_alert(TEXT_CAUTION)
        self.assertEqual(self.indicator._unread_color, TEXT_DANGER)
        self.assertIn(TEXT_DANGER, self.indicator.styleSheet())
        self.assertFalse(self.indicator.isChecked())
        self.indicator.clear_unread_alerts()
        self.assertFalse(self.indicator._blink_timer.isActive())
        self.assertIsNone(self.indicator._unread_color)
        self.assertFalse(self.indicator._blink_on)
        self.assertEqual(self.indicator.styleSheet(), '')

    def test_initial_indicator_displays_system_log_without_keyboard_focus_or_selection(self) -> None:
        """Construction cannot locally select System Log."""
        self.assertEqual(self.indicator.text(), SYSTEM_LOG_TITLE)
        self.assertEqual(self.indicator.property('role'), 'systemLog')
        self.assertEqual(self.indicator.focusPolicy(), Qt.FocusPolicy.NoFocus)
        self.assertTrue(self.indicator.isCheckable())
        self.assertFalse(self.indicator.isChecked())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_clicks_leave_authoritative_state_unchanged_and_request_notice_for_clicked_control(self) -> None:
        """Checked and unchecked states both remain passive while left-clicks explain Receiver ownership."""
        for checked in (False, True):
            with self.subTest(checked=checked):
                self.indicator.setChecked(checked)
                changed = QSignalSpy(self.indicator.toggled)
                notice = QSignalSpy(self.indicator.managed_notice_requested)
                point = self.indicator.rect().center()
                QTest.mouseClick(self.indicator, Qt.MouseButton.LeftButton, pos=point)
                self.assertEqual(self.indicator.isChecked(), checked)
                self.assertEqual(changed.count(), 0)
                self.assertEqual(notice.count(), 1)
                self.assertIs(notice.at(0)[0], self.indicator)
                self.assertEqual(notice.at(0)[1], point)
                self.indicator.click()
                self.assertEqual(self.indicator.isChecked(), checked)
                self.assertEqual(changed.count(), 0)
                self.assertEqual(notice.count(), 1)
                self.indicator.setChecked(not checked)
                self.assertEqual(self.indicator.isChecked(), not checked)
                self.assertEqual(changed.count(), 1)

    def test_secondary_click_and_primary_release_outside_button_do_not_request_notice_or_change_selection(self) -> None:
        """Only an in-bounds primary release explains management; other releases remain passive."""
        self.indicator.setChecked(True)
        notice = QSignalSpy(self.indicator.managed_notice_requested)
        QTest.mouseClick(self.indicator, Qt.MouseButton.RightButton, pos=self.indicator.rect().center())
        QTest.mousePress(self.indicator, Qt.MouseButton.LeftButton, pos=self.indicator.rect().center())
        QTest.mouseRelease(self.indicator, Qt.MouseButton.LeftButton, pos=QPoint(-10, -10))
        self.assertEqual(notice.count(), 0)
        self.assertTrue(self.indicator.isChecked())


if __name__ == '__main__':
    unittest.main()
