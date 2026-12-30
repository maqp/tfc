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

from typing import cast, ClassVar
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget, QWidgetAction

from src.gui.transmitter.main_window.main_menu import HamburgerMenu


class TestHamburgerMenu(unittest.TestCase):
    """Keep key-management, settings, help and wipe callbacks distinct."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for popup and button events."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare a nested anchor and ten independently observed owner callbacks."""
        self.owner = QWidget()
        self.owner.setGeometry(100, 100, 800, 600)
        self.anchor = QPushButton('Menu', self.owner)
        self.anchor.setGeometry(450, 40, 70, 30)
        self.callbacks = [Mock() for _ in range(10)]
        self.menu = HamburgerMenu(self.owner, *self.callbacks)
        self.buttons = (self.menu.settings_item, self.menu.onion_service_item, self.menu.new_local_key_item,
                        self.menu.change_master_password_item, self.menu.keyboard_item,
                        self.menu.help_item, self.menu.classify_item, self.menu.declassify_item,
                        self.menu.passthrough_item, self.menu.wipe_item)
        self.owner.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Close native popup surfaces and destroy the owner graph."""
        self.menu.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_ordered_destinations_mark_classify_as_caution_and_declassify_and_wipe_as_destructive(self) -> None:
        """Keep caution and destructive actions distinct, with Wipe last."""
        titles = ('Settings', 'Relay Setup', 'New Local Key', 'On-Screen Keyboard',
                  'Change Master Password', 'Help', 'Classify', 'Declassify', 'Passthrough', 'Wipe TFC Data')
        buttons = self.buttons[:3] + (self.menu.keyboard_item, self.menu.change_master_password_item) + self.buttons[5:]
        variants = (None, None, None, None, None, None, 'caution', 'danger', None, 'danger')
        self.assertEqual(len(self.menu.actions()), 10)
        for index, (action, button, title, variant) in enumerate(zip(self.menu.actions(), buttons, titles, variants)):
            with self.subTest(destination=title):
                assert isinstance(action, QWidgetAction)
                self.assertIs(action.defaultWidget(), button)
                self.assertEqual(button.text(), title)
                self.assertFalse(button.icon().isNull())
                self.assertEqual(button.property('role'), 'menuAction')
                self.assertEqual(button.property('variant'), variant)
                self.callbacks[index].assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_popup_aligns_global_right_edge_under_nested_anchor(self) -> None:
        """Popup geometry accounts for its actual width and the nested button's global location."""
        self.menu.popup_below_right(self.anchor)
        self.app.processEvents()
        self.assertTrue(self.menu.isVisible())
        self.assertEqual(self.menu.pos(), self.anchor.mapToGlobal(
            QPoint(self.anchor.width() - self.menu.sizeHint().width(), self.anchor.height())))

    def test_disabled_key_actions_do_not_run_callbacks_or_close_menu(self) -> None:
        """Owner-imposed Traffic Masking restrictions on key actions remain effective on actual clicks."""
        self.menu.new_local_key_item.setEnabled(False)
        self.menu.change_master_password_item.setEnabled(False)
        self.menu.popup_below_right(self.anchor)
        self.app.processEvents()
        for button in (self.menu.new_local_key_item, self.menu.change_master_password_item):
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.assertTrue(self.menu.isVisible())
        for callback in self.callbacks:
            callback.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_each_destination_closes_menu_before_its_callback_and_runs_once(self) -> None:
        """Every click invokes only the matching owner action after dismissing the popup."""
        for index, button in enumerate(self.buttons):
            with self.subTest(destination=button.text()):
                for callback in self.callbacks:
                    callback.reset_mock()
                self.callbacks[index].side_effect = lambda: self.assertFalse(self.menu.isVisible())
                self.menu.popup_below_right(self.anchor)
                self.app.processEvents()
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.callbacks[index].assert_called_once_with()
                for other_index, callback in enumerate(self.callbacks):
                    if other_index != index:
                        callback.assert_not_called()
