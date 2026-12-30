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

from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.registration_popovers import EmptyPasswordPopover, GeneratedPasswordPopover
from src.gui.common.theme.colors import ACCENT_MUTED, BG_INSET, contrast_color
from src.gui.common.widgets.buttons import ActionButton


class TestRegistrationPopovers(unittest.TestCase):
    """Verify password visibility and explicit registration decisions."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for registration widgets."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own and release each test's popovers."""
        self.owner = QWidget()
        self.addCleanup(self.owner.deleteLater)

    def test_password_is_selectable_and_new_password_resets_its_visibility(self) -> None:
        """Hide replacement passwords even after the previous one was revealed."""
        popover = GeneratedPasswordPopover(self.owner)
        popover.set_password('first generated password')
        display = popover._password_display
        slider  = popover._contrast_slider

        self.assertTrue(display.isReadOnly())
        self.assertFalse(display.acceptRichText())
        self.assertEqual(slider.value(), 0)
        self.assertFalse(popover._accept_button.isEnabled())
        self.assertIn(f'color: {BG_INSET};', display.styleSheet())
        self.assertIn(f'selection-color: {ACCENT_MUTED};', display.styleSheet())
        display.selectAll()
        self.assertEqual(display.textCursor().selectedText(), 'first generated password')
        slider.setValue(50)
        self.assertIn(f'color: {contrast_color(50, BG_INSET)};', display.styleSheet())
        self.assertIn(f'selection-color: {contrast_color(50, ACCENT_MUTED)};', display.styleSheet())
        slider.setValue(100)
        self.assertIn(f'color: {contrast_color(100, BG_INSET)};', display.styleSheet())
        popover.set_password('replacement password')
        self.assertEqual(display.toPlainText(), 'replacement password')
        self.assertEqual(slider.value(), 0)
        self.assertIn(f'color: {BG_INSET};', display.styleSheet())
        self.assertFalse(popover._accept_button.isEnabled())

    def test_generated_password_actions_emit_only_the_selected_decision(self) -> None:
        """Require a reveal for Accept and keep Cancel available while hidden."""
        for text in ('Accept', 'Cancel'):
            with self.subTest(action=text):
                popover   = GeneratedPasswordPopover(self.owner)
                accepted  = QSignalSpy(popover.accepted)
                rejected  = QSignalSpy(popover.rejected)
                requested = QSignalSpy(popover.new_password_button.clicked)
                popover.set_password('generated password')
                popover.new_password_button.click()
                self.assertEqual(requested.count(), 1)
                self.assertEqual(accepted.count(), 0)
                self.assertEqual(rejected.count(), 0)

                popover._accept_button.click()
                popover.accept()
                self.assertEqual(accepted.count(), 0)
                if text == 'Accept':
                    popover._contrast_slider.setValue(1)
                    popover._contrast_slider.setValue(0)
                    self.assertTrue(popover._accept_button.isEnabled())
                button = next(button for button in popover.findChildren(ActionButton) if button.text() == text)
                button.click()
                self.assertEqual(accepted.count(), int(text == 'Accept'))
                self.assertEqual(rejected.count(), int(text == 'Cancel'))

    def test_empty_password_requires_explicit_acceptance_or_return_to_safety(self) -> None:
        """Wire each warning button to the matching registration decision."""
        for name in ('emptyPasswordBack', 'emptyPasswordProceed'):
            with self.subTest(button=name):
                popover = EmptyPasswordPopover(self.owner)
                accepted = QSignalSpy(popover.accepted)
                rejected = QSignalSpy(popover.rejected)
                button = popover.findChild(ActionButton, name)
                assert button is not None
                button.click()
                self.assertEqual(accepted.count(), int(name == 'emptyPasswordProceed'))
                self.assertEqual(rejected.count(), int(name == 'emptyPasswordBack'))
