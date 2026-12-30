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

import os
import unittest

from datetime import datetime, timedelta, timezone
from typing import cast, ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QDate, QEvent, QTimeZone
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.widgets.buttons import ActionButton
from src.gui.transmitter.main_window.conversation_pane.history_date_popover import HistoryDatePopover


class TestHistoryDatePopover(unittest.TestCase):
    """Test date selection and submission through the history calendar."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep a Qt application alive for the calendar and its buttons."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Open the calendar with a fresh owner."""
        self.owner   = QWidget()
        self.popover = HistoryDatePopover(self.owner, accent_color='#336699')
        self.owner.show()
        self.popover.show()

    def tearDown(self) -> None:
        """Delete the owner and its popover before the next test."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_calendar_opens_at_today_and_limits_dates_to_the_log_range(self) -> None:
        """Start at today and allow days back to the Unix epoch."""
        calendar = self.popover.calendar
        today    = QDate.currentDate()
        self.assertEqual(calendar.selectedDate(), today)
        self.assertEqual(calendar.maximumDate(), today)
        self.assertEqual(calendar.minimumDate(), QDate(1970, 1, 1))

    def test_load_submits_selected_local_midnight_and_accepts(self) -> None:
        """Convert the selected day to Unix seconds using the local time zone."""
        submitted = QSignalSpy(self.popover.submitted)
        accepted  = QSignalSpy(self.popover.accepted)
        offset    = timedelta(hours=2)
        expected  = int(datetime(2026, 1, 15, tzinfo=timezone(offset)).timestamp())
        self.popover.calendar.setSelectedDate(QDate(2026, 1, 15))

        with patch.object(QTimeZone, 'systemTimeZone', return_value=QTimeZone(int(offset.total_seconds()))):
            self.popover.load_button.click()

        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), [expected])
        self.assertEqual(accepted.count(), 1)
        self.assertTrue(self.popover.isHidden())

    def test_earliest_date_clamps_local_midnight_to_the_unix_epoch(self) -> None:
        """Submit zero when the earliest local day starts before the Unix epoch."""
        submitted = QSignalSpy(self.popover.submitted)
        self.popover.calendar.setSelectedDate(QDate(1970, 1, 1))

        with patch.object(QTimeZone, 'systemTimeZone', return_value=QTimeZone(7200)):
            self.popover.load_button.click()

        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), [0])

    def test_skipped_local_date_shows_status_and_keeps_calendar_open(self) -> None:
        """Keep the calendar open when the selected day did not occur locally."""
        submitted = QSignalSpy(self.popover.submitted)
        accepted  = QSignalSpy(self.popover.accepted)
        zone      = QTimeZone(b'Pacific/Apia')

        self.assertTrue(zone.isValid())
        self.popover.calendar.setSelectedDate(QDate(2011, 12, 30))
        with patch.object(QTimeZone, 'systemTimeZone', return_value=zone):
            self.popover.load_button.click()

        self.assertEqual(submitted.count(), 0)
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(self.popover.isVisible())
        self.assertTrue(self.popover._status.isVisible())
        self.assertIn('skipped in the local time zone', self.popover._status.text())

    def test_cancel_rejects_without_submitting(self) -> None:
        """Close the calendar without requesting history on Cancel."""
        submitted = QSignalSpy(self.popover.submitted)
        rejected  = QSignalSpy(self.popover.rejected)
        cancel    = next(button for button in self.popover.findChildren(ActionButton) if button.text() == 'Cancel')

        cancel.click()

        self.assertEqual(submitted.count(), 0)
        self.assertEqual(rejected.count(), 1)
        self.assertTrue(self.popover.isHidden())


if __name__ == '__main__':
    unittest.main()
