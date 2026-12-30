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

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QScrollArea, QWidget

from src.gui.common.theme.colors import ACCENT, DANGER
from src.gui.transmitter.settings.settings_cancel_popover import SettingsCancelPopover
from src.gui.transmitter.settings.settings_models import SettingChangePreview


class TestSettingsCancelPopover(unittest.TestCase):
    """Verify literal draft previews and explicit discard decisions."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for the popover's native widgets and signals."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create an owner for each independently closed confirmation."""
        self.owner = QWidget()
        self.owner.resize(800, 800)
        self.owner.show()

    def tearDown(self) -> None:
        """Release the owner and all confirmation widgets."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_preview_preserves_literal_names_and_value_pairs(self) -> None:
        """Show each settings comparison as plain text."""
        changes = (SettingChangePreview('<b>Logging</b>', 'Off', '<i>On</i>'),
                   SettingChangePreview('Serial error correction', '5', 'invalid'))
        popover = SettingsCancelPopover(self.owner, changes, ACCENT)
        popover.show()
        self.app.processEvents()
        self.assertEqual(popover.windowTitle(), 'Cancel despite following changes?')
        self.assertEqual(popover.width(), 480)
        self.assertIn(DANGER, popover.styleSheet())
        self.assertEqual(popover.yes_button.text(), 'Yes')
        self.assertEqual(popover.no_button.text(), 'No')
        labels = popover.findChildren(QLabel)
        for role, expected in (('settingName', [change.name for change in changes]),
                               ('previousValue', [change.previous for change in changes]),
                               ('newValue', [change.new for change in changes])):
            actual = [label for label in labels if label.property('role') == role]
            self.assertEqual([label.text() for label in actual], expected)
            self.assertTrue(all(label.textFormat() == Qt.TextFormat.PlainText for label in actual))

    def test_empty_and_long_previews_keep_scroll_content_bounded(self) -> None:
        """Keep every comparison available while limiting the summary height."""
        for count in (0, 30):
            with self.subTest(count=count):
                changes = tuple(SettingChangePreview(f'Setting {index}', 'Old', 'New') for index in range(count))
                popover = SettingsCancelPopover(self.owner, changes, ACCENT)
                scroll = cast(QScrollArea, popover.findChild(QScrollArea, 'settingsCancelChangesScroll'))
                self.assertLessEqual(scroll.height(), 260)
                self.assertEqual(scroll.horizontalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
                self.assertTrue(scroll.widgetResizable())
                labels = cast(QWidget, scroll.widget()).findChildren(QLabel)
                self.assertEqual([label.text() for label in labels if label.property('role') == 'settingName'],
                                 [change.name for change in changes])

    def test_yes_no_and_window_close_emit_only_the_selected_decision(self) -> None:
        """Require explicit Yes for discard and treat No or closing as keeping changes."""
        for action in ('yes', 'no', 'close'):
            with self.subTest(action=action):
                popover = SettingsCancelPopover(self.owner, (), ACCENT)
                popover.show()
                accepted = QSignalSpy(popover.accepted)
                rejected = QSignalSpy(popover.rejected)
                finished = QSignalSpy(popover.finished)
                if action == 'yes':
                    popover.yes_button.click()
                elif action == 'no':
                    popover.no_button.click()
                else:
                    popover.close()
                self.assertEqual(accepted.count(), int(action == 'yes'))
                self.assertEqual(rejected.count(), int(action != 'yes'))
                self.assertEqual(finished.count(), 1)
                self.assertFalse(popover.isVisible())
