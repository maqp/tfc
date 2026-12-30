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

from dataclasses import replace
from typing import ClassVar, cast

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QProgressBar, QPushButton, QWidget

from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupRequest
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_NORMAL
from src.gui.receiver.main_window.conversation_pane.ratchet_catchup_popover import RatchetCatchupPopover, format_catchup_duration


class TestCatchupDuration(unittest.TestCase):
    """Cover the display of each unit in the catch-up estimate."""

    def test_duration_includes_units_from_the_largest_nonzero_one(self) -> None:
        """Switch unit ranges as estimates grow and keep seconds visible."""
        examples = (
            (7, '7s'),
            (63, '1m 3s'),
            (3600, '1h 0m 0s'),
            (86400, '1 day 0h 0m 0s'),
            (2 * 86400, '2 days 0h 0m 0s'),
            (365 * 86400, '1 year 0 days 0h 0m 0s'),
            (731 * 86400, '2 years 1 day 0h 0m 0s'),
        )
        for seconds, expected in examples:
            with self.subTest(seconds=seconds):
                self.assertEqual(format_catchup_duration(seconds), expected)


class TestRatchetCatchupPopover(unittest.TestCase):
    """Exercise the confirmation and progress display without a Receiver window."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for the popover widgets."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own each popover and supply a request from the Receiver backend."""
        self.owner   = QWidget()
        self.request = RatchetCatchupRequest(request_id = b'request',
                                             window_uid = b'conversation',
                                             nick       = '<b>Alice</b>',
                                             offset     = 50_000,
                                             seconds    = 63,
                                             from_user  = False)

    def tearDown(self) -> None:
        """Dispose of the popovers and flush scheduled widget deletion."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_prompt_displays_contact_advice_for_incoming_messages(self) -> None:
        """Display the work estimate and include advice only for incoming messages."""
        for from_user in (False, True):
            with self.subTest(from_user=from_user):
                request = replace(self.request, from_user=from_user)
                popover = RatchetCatchupPopover(self.owner, request)
                warning = popover.findChild(QLabel)
                assert warning is not None

                self.assertEqual(popover.request_id, request.request_id)
                self.assertEqual(warning.textFormat(), Qt.TextFormat.PlainText)
                self.assertIn('50,000 messages have been lost', warning.text())
                self.assertIn('1m 3s', warning.text())
                self.assertIn(TEXT_CAUTION, warning.styleSheet())
                self.assertEqual(request.nick in warning.text(), not from_user)

    def test_confirmation_displays_progress_and_keeps_cancellation_available(self) -> None:
        """Emit confirmation, show progress, and let the user cancel the work."""
        popover  = RatchetCatchupPopover(self.owner, self.request)
        warning  = popover.findChild(QLabel)
        progress = popover.findChild(QProgressBar)
        assert warning is not None and progress is not None
        buttons   = {button.text(): button for button in popover.findChildren(QPushButton)}
        confirmed = QSignalSpy(popover.confirmed)
        rejected  = QSignalSpy(popover.rejected)

        self.owner.show()
        popover.show()
        self.assertFalse(progress.isVisible())
        self.assertEqual(progress.value(), 0)

        buttons['Catch Up'].click()
        self.assertEqual(confirmed.count(), 1)
        self.assertEqual(warning.text(), 'Catching up…')
        self.assertIn(TEXT_NORMAL, warning.styleSheet())
        self.assertFalse(buttons['Catch Up'].isVisible())
        self.assertTrue(progress.isVisible())

        popover.set_progress(37)
        self.assertEqual(progress.value(), 37)
        buttons['Cancel'].click()
        self.assertEqual(rejected.count(), 1)
        self.assertFalse(popover.isVisible())
