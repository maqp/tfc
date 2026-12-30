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

from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QElapsedTimer, QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.theme.colors import accent_palette, ACCENT
from src.gui.common.widgets.resend_countdown import ResendCountdown


class TestResendCountdown(unittest.TestCase):
    """Exercise a real Qt countdown with deterministic elapsed time."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one application alive for the widgets and their timers."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own the widget and replace only elapsed time, preserving Qt rendering and signals."""
        self.owner = QWidget()
        self.owner.show()
        self.clock = Mock(spec=QElapsedTimer)
        self.clock.elapsed.return_value = 0
        with patch('src.gui.common.widgets.resend_countdown.QElapsedTimer', return_value=self.clock):
            self.countdown = ResendCountdown(self.owner, ACCENT)

    def tearDown(self) -> None:
        """Destroy the owner and its timer without leaving callbacks for another test."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_countdown_starts_hidden_and_waits_five_seconds_before_requesting_a_resend(self) -> None:
        """Starting reveals the ring and countdown without sending immediately."""
        requested = QSignalSpy(self.countdown.resend_requested)
        self.assertTrue(self.countdown.isHidden())
        self.assertFalse(self.countdown._timer.isActive())
        self.assertEqual(self.countdown._label.text(), 'resending in 00:05')
        self.assertFalse(self.countdown._ring.pixmap().isNull())
        self.countdown.start()
        self.assertTrue(self.countdown.isVisible())
        self.assertTrue(self.countdown._timer.isActive())
        self.assertEqual(self.countdown._timer.timerType(), Qt.TimerType.PreciseTimer)
        self.clock.start.assert_called_once_with()
        self.assertEqual(requested.count(), 0)

    def test_timer_animates_the_ring_and_rounds_remaining_seconds_up(self) -> None:
        """Keep the final second visible until all five seconds have elapsed."""
        self.countdown.start()
        full_ring = self.countdown._ring.pixmap().toImage()
        requested = QSignalSpy(self.countdown.resend_requested)
        self.clock.elapsed.return_value = 1001
        self.assertTrue(QSignalSpy(self.countdown._timer.timeout).wait(1000))
        self.assertEqual(self.countdown._label.text(), 'resending in 00:04')
        self.assertNotEqual(self.countdown._ring.pixmap().toImage(), full_ring)
        self.clock.elapsed.return_value = 4999
        self.countdown._timer.timeout.emit()
        self.assertEqual(self.countdown._label.text(), 'resending in 00:01')
        self.assertEqual(requested.count(), 0)

    def test_expiring_countdown_shows_resending_and_starts_another_cycle(self) -> None:
        """Request exactly one resend per expiry, then return to the five-second display."""
        self.countdown.start()
        requested = QSignalSpy(self.countdown.resend_requested)
        for attempt in (1, 2):
            self.clock.elapsed.return_value = 5000
            self.countdown._timer.timeout.emit()
            self.assertEqual(requested.count(), attempt)
            self.assertEqual(self.countdown._label.text(), 'Resending')
            self.assertEqual(self.countdown._timer.interval(), 250)
            self.assertTrue(self.countdown._timer.isActive())
            self.clock.elapsed.return_value = 0
            self.countdown._timer.timeout.emit()
            self.assertEqual(self.countdown._label.text(), 'resending in 00:05')
            self.assertEqual(self.countdown._timer.interval(), 50)
            self.assertEqual(requested.count(), attempt)
        self.assertEqual(self.clock.restart.call_count, 2)

    def test_delayed_timer_requests_one_resend_without_a_burst_of_missed_retries(self) -> None:
        """Clamp overdue progress and avoid replaying every interval missed by a busy GUI."""
        self.countdown.start()
        requested = QSignalSpy(self.countdown.resend_requested)
        self.clock.elapsed.return_value = 20000
        self.countdown._timer.timeout.emit()
        self.assertEqual(requested.count(), 1)
        self.assertEqual(self.countdown._label.text(), 'Resending')

    def test_accent_change_recolors_the_ring_without_resetting_the_countdown(self) -> None:
        """Apply a new theme color while preserving the current deadline and displayed text."""
        self.countdown.start()
        self.clock.elapsed.return_value = 2000
        self.countdown._timer.timeout.emit()
        before = self.countdown._ring.pixmap().toImage()
        self.countdown.set_accent_color('#123456')
        after = self.countdown._ring.pixmap().toImage()
        self.assertNotEqual(before, after)
        # The top of the clockwise arc remains filled until expiry, at any display scale.
        scale = self.countdown._ring.pixmap().devicePixelRatio()
        self.assertEqual(after.pixelColor(round(24 * scale), round(4 * scale)), QColor(accent_palette('#123456')[1]))
        self.assertEqual(self.countdown._label.text(), 'resending in 00:03')
        self.clock.start.assert_called_once_with()
        self.clock.restart.assert_not_called()

    def test_stop_hides_countdown_and_start_begins_a_fresh_interval(self) -> None:
        """Retire a workflow's timer and allow deliberate reuse for a new operation."""
        self.countdown.start()
        self.clock.elapsed.return_value = 4000
        self.countdown._timer.timeout.emit()
        self.countdown.stop()
        self.assertTrue(self.countdown.isHidden())
        self.assertFalse(self.countdown._timer.isActive())
        self.countdown.start()
        self.assertTrue(self.countdown.isVisible())
        self.assertEqual(self.countdown._label.text(), 'resending in 00:05')
        self.assertEqual(self.clock.start.call_count, 2)

    def test_hiding_countdown_does_not_interrupt_background_retries(self) -> None:
        """Let the workflow remain pending when another screen covers its countdown."""
        self.countdown.start()
        self.countdown.hide()
        requested = QSignalSpy(self.countdown.resend_requested)
        self.clock.elapsed.return_value = 5000
        self.assertTrue(requested.wait(1000))
        self.assertTrue(self.countdown.isHidden())
        self.assertTrue(self.countdown._timer.isActive())

    def test_owner_can_stop_the_countdown_during_a_resend_callback(self) -> None:
        """Do not restart after the connected workflow ends the pending operation."""
        self.countdown.resend_requested.connect(self.countdown.stop)
        self.countdown.start()
        self.clock.elapsed.return_value = 5000
        self.countdown._timer.timeout.emit()
        self.assertFalse(self.countdown._timer.isActive())
        self.assertTrue(self.countdown.isHidden())


if __name__ == '__main__':
    unittest.main()
