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

from typing import ClassVar

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, Qt, QTime
from PySide6.QtGui import QColor, QWheelEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.common.statics import STANDARD_SERIAL_BAUDRATES
from src.gui.common.theme.colors import TEXT_MUTED, TEXT_NORMAL
from src.gui.common.widgets.settings_inputs import (
    DownwardScrollableComboBox,
    NoWheelComboBox,
    NoWheelDoubleSpinBox,
    NoWheelSpinBox,
    NoWheelTimeEdit,
    parse_serial_error_correction,
    serial_baudrate_combo,
    serial_error_correction_input,
)


class TestNoWheelSettingsControls(unittest.TestCase):
    """Keep wheel browsing separate from intentional setting changes and preserve popup item identity."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real painting, keyboard input and popups."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Create an owning settings page with space for a downward popup."""
        self.owner = QWidget()
        self.owner.resize(600, 600)

    def tearDown(self) -> None:
        """Release controls, private popup windows and deferred geometry callbacks."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_controls_paint_visible_triangles_in_enabled_and_disabled_colors(self) -> None:
        """Custom settings arrows must remain visible without changing the setting they decorate."""
        for control_type in (NoWheelComboBox, NoWheelSpinBox, NoWheelDoubleSpinBox):
            with self.subTest(control=control_type.__name__):
                control = control_type(self.owner)
                control.resize(240, 48)
                if isinstance(control, NoWheelComboBox):
                    control.addItems(['First', 'Second'])
                    centers: tuple[int, ...] = (24,)
                else:
                    control.setValue(7)
                    centers = (16, 32)
                for enabled, color in ((True, TEXT_NORMAL), (False, TEXT_MUTED)):
                    control.setEnabled(enabled)
                    rendered = control.grab().toImage()
                    scale = rendered.devicePixelRatio()
                    for center_y in centers:
                        self.assertEqual(rendered.pixelColor(round((control.width() - 15) * scale), round(center_y * scale)),
                                         QColor(color))
                if isinstance(control, NoWheelComboBox):
                    self.assertEqual(control.currentIndex(), 0)
                else:
                    self.assertEqual(control.value(), 7)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_wheel_cannot_change_values_but_keyboard_edits_emit_once(self) -> None:
        """Scrolling the settings page must not edit dropdown, integer or decimal preferences."""
        self.owner.show()
        for control_type in (NoWheelComboBox, NoWheelSpinBox, NoWheelDoubleSpinBox):
            with self.subTest(control=control_type.__name__):
                control = control_type(self.owner)
                control.resize(240, 48)
                control.show()
                if isinstance(control, NoWheelComboBox):
                    control.addItems(['First', 'Second'])
                    changed = QSignalSpy(control.currentIndexChanged)
                else:
                    control.setValue(7)
                    changed = QSignalSpy(control.valueChanged)
                event = QWheelEvent(QPointF(15, 15), QPointF(control.mapToGlobal(QPoint(15, 15))), QPoint(), QPoint(0, 120),
                                    Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
                QApplication.sendEvent(control, event)
                self.assertFalse(event.isAccepted())
                self.assertEqual(changed.count(), 0)
                control.setFocus()
                QTest.keyClick(control, Qt.Key.Key_Down if isinstance(control, NoWheelComboBox) else Qt.Key.Key_Up)
                self.assertEqual(changed.count(), 1)
                if isinstance(control, NoWheelComboBox):
                    self.assertEqual(control.currentIndex(), 1)
                else:
                    self.assertEqual(control.value(), 8)

    def test_popup_opens_below_field_caps_rows_and_retains_the_selected_full_item_data(self) -> None:
        """Queued popup geometry must preserve the selected item's data while bounding long settings lists."""
        self.owner.show()
        for count in (3, 20):
            with self.subTest(count=count):
                control = DownwardScrollableComboBox(self.owner)
                control.setGeometry(20, 20, 220, 40)
                for index in range(count):
                    control.addItem(f'Choice {index}', 1000 + index)
                control.setCurrentIndex(count - 1)
                control.show()
                self.app.processEvents()
                changed = QSignalSpy(control.currentIndexChanged)
                opening = QSignalSpy(control.popup_about_to_show)
                control.showPopup()
                self.app.processEvents()
                popup = control.view().window()
                self.assertEqual(popup.pos(), control.mapToGlobal(QPoint(0, control.height())))
                self.assertEqual(popup.width(), control.width())
                self.assertEqual(control.view().viewport().height(), control.view().sizeHintForRow(0) * min(8, count))
                self.assertEqual(control.view().verticalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
                self.assertEqual(control.view().horizontalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
                self.assertEqual(control.currentData(), 1000 + count - 1)
                self.assertEqual(opening.count(), 1)
                self.assertEqual(changed.count(), 0)
                control.hidePopup()

    def test_serial_baudrate_displays_units_and_falls_back_to_the_standard_default(self) -> None:
        """Display each valid speed while retaining the integer passed to the gateway."""
        for requested, selected in ((38400, 38400), (12345, 19200)):
            with self.subTest(requested=requested):
                combo = serial_baudrate_combo(requested)
                combo.setParent(self.owner)
                self.assertEqual(combo.currentData(), selected)
                self.assertEqual(combo.currentText(), f'{selected} bauds')
                self.assertEqual([combo.itemData(i) for i in range(combo.count())], list(STANDARD_SERIAL_BAUDRATES))

    def test_serial_correction_editor_retains_the_full_draft_for_validation(self) -> None:
        """Keep malformed text available so the settings page can report the full input error."""
        control = serial_error_correction_input('5')
        control.setParent(self.owner)
        self.assertEqual(parse_serial_error_correction(control.text()), 5)
        for invalid in ('', '8.5', '１２'):
            with self.subTest(invalid=invalid):
                control.setText(invalid)
                self.assertEqual(control.text(), invalid)
                with self.assertRaisesRegex(ValueError, 'must be a whole number'):
                    parse_serial_error_correction(control.text())

    def test_deleting_an_open_popup_owner_cancels_deferred_geometry(self) -> None:
        """Immediate page closure after opening a dropdown cannot run its queued callback on deleted controls."""
        control = DownwardScrollableComboBox(self.owner)
        control.addItems(['First', 'Second'])
        self.owner.show()
        control.show()
        control.showPopup()
        destroyed = QSignalSpy(control.destroyed)
        control.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()
        self.assertEqual(destroyed.count(), 1)

    def test_time_editor_paints_arrows_ignores_wheel_and_accepts_keyboard_changes(self) -> None:
        """Keep scheduled time stable while scrolling and allow intentional edits."""
        control = NoWheelTimeEdit(self.owner)
        control.resize(240, 48)
        control.setDisplayFormat('HH:mm')
        control.setTime(QTime(12, 30))
        for enabled, color in ((True, TEXT_NORMAL), (False, TEXT_MUTED)):
            control.setEnabled(enabled)
            image = control.grab().toImage()
            scale = image.devicePixelRatio()
            for center_y in (16, 32):
                self.assertEqual(image.pixelColor(round((control.width() - 15) * scale),
                                                  round(center_y * scale)), QColor(color))
        control.setEnabled(True)
        changed = QSignalSpy(control.timeChanged)
        event   = QWheelEvent(QPointF(15, 15), QPointF(control.mapToGlobal(QPoint(15, 15))), QPoint(), QPoint(0, 120),
                              Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
        QApplication.sendEvent(control, event)
        self.assertFalse(event.isAccepted())
        self.assertEqual(control.time(), QTime(12, 30))
        self.assertEqual(changed.count(), 0)
        control.setSelectedSection(control.Section.HourSection)
        QTest.keyClick(control, Qt.Key.Key_Up)
        self.assertEqual(control.time(), QTime(13, 30))
        self.assertEqual(changed.count(), 1)
