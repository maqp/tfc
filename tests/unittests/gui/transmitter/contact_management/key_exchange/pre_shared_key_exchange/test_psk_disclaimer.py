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
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog


class TestPSKDisclaimerDialog(unittest.TestCase):
    """Require readable warning text before requesting the owning PSK setup workflow."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for rendered Markdown and real Escape input."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare a real warning file and a lifetime-owning widget."""
        self.owner = QWidget()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.warning_path = Path(self.directory.name) / 'warning.md'
        self.warning_path.write_text('# Fixture PSK Warning\n\nRead these instructions. [Reference](https://example.org/psk)',
                                     encoding='utf-8')

    def tearDown(self) -> None:
        """Destroy all warning views with their owner."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def create_dialog(self, path: Path) -> PSKDisclaimerDialog:
        """Keep real file reads and Markdown rendering while selecting a deterministic warning resource."""
        with patch('src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer.PSK_DISCLAIMER_PATH', path):
            return PSKDisclaimerDialog(self.owner, '#123456')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_warning_is_readable_selectable_and_links_remain_available(self) -> None:
        """The embedded warning renders its actual text and references without exposing an editable source."""
        dialog = self.create_dialog(self.warning_path)
        browser = dialog._disclaimer
        self.assertEqual(dialog.windowTitle(), 'PSK Disclaimer')
        self.assertFalse(dialog.isModal())
        self.assertEqual(dialog.property('role'), 'panelFill')
        self.assertTrue(browser.isReadOnly())
        self.assertTrue(browser.openExternalLinks())
        self.assertTrue(browser.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
        self.assertTrue(browser.textInteractionFlags() & Qt.TextInteractionFlag.LinksAccessibleByMouse)
        self.assertIn('Fixture PSK Warning', browser.toPlainText())
        self.assertIn('Read these instructions.', browser.toPlainText())
        self.assertIn('https://example.org/psk', browser.toHtml())
        self.assertIn('#123456', browser.styleSheet())
        original = browser.toPlainText()
        dialog.set_accent_color('#abcdef')
        self.assertIn('#abcdef', browser.styleSheet())
        self.assertEqual(browser.toPlainText(), original)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_accept_and_escape_request_only_their_owner_transition_without_finishing(self) -> None:
        """Proceed and Go Back ask the parent to change steps while this view stays open."""
        dialog = self.create_dialog(self.warning_path)
        proceeded, back, finished = (QSignalSpy(signal) for signal in
                                    (dialog.proceed_requested, dialog.go_back_requested, dialog.finished))
        dialog.accept()
        self.assertEqual(proceeded.count(), 1)
        self.assertEqual(back.count(), 0)
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
        self.assertEqual(back.count(), 1)
        self.assertEqual(proceeded.count(), 1)
        self.assertEqual(finished.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unreadable_or_empty_warning_blocks_setup_but_allows_return(self) -> None:
        """Missing, unreadable, invalid UTF-8 and whitespace-only files cannot bypass the required warning."""
        missing = Path(self.directory.name) / 'missing.md'
        empty = Path(self.directory.name) / 'empty.md'
        empty.write_text(' \n\t ', encoding='utf-8')
        invalid = Path(self.directory.name) / 'invalid.md'
        invalid.write_bytes(b'\xff')
        for path, reason in ((missing, 'unavailable'), (Path(self.directory.name), 'unavailable'),
                             (invalid, 'unavailable'), (empty, 'empty')):
            with self.subTest(reason=reason, path=path):
                dialog = self.create_dialog(path)
                self.assertEqual(dialog._disclaimer.toPlainText(),
                                 f'PSK disclaimer text is {reason}. Return to Add Contact; PSK setup cannot continue.')
                proceeded, back = QSignalSpy(dialog.proceed_requested), QSignalSpy(dialog.go_back_requested)
                dialog.accept()
                self.assertEqual(proceeded.count(), 0)
                dialog.reject()
                self.assertEqual(back.count(), 1)
