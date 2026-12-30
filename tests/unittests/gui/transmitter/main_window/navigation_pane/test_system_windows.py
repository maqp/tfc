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

from typing import cast

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QVBoxLayout, QWidget

from src.gui.transmitter.main_window.navigation_pane.system_windows import SystemLog
from src.gui.transmitter.statics import SYSTEM_LOG_TITLE


class TestSystemLog(unittest.TestCase):
    """Exercise the system conversation selector independently of its owning window."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the GUI application for native selector input."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show two independent selectors within a real parent layout."""
        self.owner = QWidget()
        layout = QVBoxLayout(self.owner)
        self.button = SystemLog()
        self.other = SystemLog()
        layout.addWidget(self.button)
        layout.addWidget(self.other)
        self.owner.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Release selectors and their native owner."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_label_and_selection_style_start_unchecked(self) -> None:
        """Identify the system log by its fixed title and theme role."""
        self.assertEqual(self.button.text(), SYSTEM_LOG_TITLE)
        self.assertEqual(self.button.property('role'), 'systemLog')
        self.assertTrue(self.button.isCheckable())
        self.assertFalse(self.button.isChecked())

    def test_mouse_and_keyboard_toggle_only_the_activated_selector(self) -> None:
        """Emit checked requests for the owner while keeping separate selector state independent."""
        meta = self.button.metaObject()
        checked_click = meta.method(meta.indexOfSignal('clicked(bool)'))
        clicked = QSignalSpy(self.button, checked_click)
        other_clicked = QSignalSpy(self.other, checked_click)
        QTest.mouseClick(self.button, Qt.MouseButton.LeftButton)
        self.assertTrue(self.button.isChecked())
        self.assertFalse(self.other.isChecked())
        self.assertEqual(clicked.at(0), [True])
        self.button.setFocus()
        QTest.keyClick(self.button, Qt.Key.Key_Space)
        self.assertFalse(self.button.isChecked())
        self.assertEqual(clicked.count(), 2)
        self.assertEqual(clicked.at(1), [False])
        self.assertEqual(other_clicked.count(), 0)
        self.button.setEnabled(False)
        QTest.mouseClick(self.button, Qt.MouseButton.LeftButton)
        self.assertEqual(clicked.count(), 2)
        self.assertFalse(self.button.isChecked())


if __name__ == '__main__':
    unittest.main()
