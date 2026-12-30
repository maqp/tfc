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

from typing import Optional as O

from PySide6.QtCore import QPoint, QPointF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPaintEvent, QWheelEvent
from PySide6.QtWidgets import QLineEdit, QTimeEdit, QWidget

from src.common.statics import STANDARD_SERIAL_BAUDRATES
from src.gui.common.theme.colors import TEXT_MUTED, TEXT_NORMAL
from src.gui.common.widgets.no_wheel import (
    NoWheelComboBox as BaseNoWheelComboBox,
    NoWheelDoubleSpinBox as BaseNoWheelDoubleSpinBox,
    NoWheelSpinBox as BaseNoWheelSpinBox,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class NoWheelComboBox(BaseNoWheelComboBox):
    """Settings combo box with no wheel changes and a flat down triangle."""

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw the combo box and a flat down triangle."""
        super().paintEvent(event)
        _draw_settings_triangle(self, up=False)


class DownwardScrollableComboBox(NoWheelComboBox):
    """Combo box whose popup opens downward with a bounded, scrollable list."""

    popup_about_to_show = Signal()
    VISIBLE_ITEMS       = 8

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def showPopup(self) -> None:
        """Constrain Qt's menu-style popup after it has been created."""
        self.popup_about_to_show.emit()
        super().showPopup()

        # Apply scroll policy after Qt has created the native popup window.
        view = self.view()
        view.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._constrain_popup()

        # Repeat after Qt's queued geometry update to keep the popup below the field.
        QTimer.singleShot(0, self, self._constrain_popup)

    def _constrain_popup(self) -> None:
        """Size and place the live popup after Qt updates its private chrome."""
        view  = self.view()
        popup = view.window()

        # Preserve native popup chrome while limiting the list to the visible row budget.
        visible_items = min(self.VISIBLE_ITEMS, self.count())
        row_height    = max(1, view.sizeHintForRow(0))
        chrome_height = max(2, popup.height() - view.viewport().height())
        popup_height  = row_height * visible_items + chrome_height
        popup.resize(self.width(), popup_height)
        popup.move(self.mapToGlobal(QPoint(0, self.height())))
        view.scrollTo(view.currentIndex())
        popup.raise_()


def serial_baudrate_combo(selected_baudrate: int) -> DownwardScrollableComboBox:
    """Create a downward dropdown containing the standard serial baud rates."""
    combo = DownwardScrollableComboBox()
    for baudrate in STANDARD_SERIAL_BAUDRATES:
        combo.addItem(f'{baudrate} bauds', baudrate)

    # Use the conventional default if the configured rate is no longer offered.
    selected_index = combo.findData(selected_baudrate)
    fallback_index = combo.findData(19_200)
    combo.setCurrentIndex(selected_index if selected_index >= 0 else fallback_index)
    combo.setMaxVisibleItems(DownwardScrollableComboBox.VISIBLE_ITEMS)
    combo.view().setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
    combo.view().setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    combo.setMinimumWidth(190)
    return combo


def serial_error_correction_input(text: str) -> QLineEdit:
    """Keep the full correction draft available for validation on Save."""
    control = QLineEdit(text)
    control.setMaxLength(2**31 - 1)
    control.setMinimumWidth(150)
    return control


def parse_serial_error_correction(text: str) -> int:
    """Read a whole number entered in the correction field."""
    if not text.isascii() or not text.isdecimal():
        raise ValueError('Serial error correction must be a whole number using digits 0-9.')
    return int(text)


class NoWheelSpinBox(BaseNoWheelSpinBox):
    """Settings spin box with no wheel changes and flat up/down triangles."""

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw the spin box and flat up/down triangles."""
        super().paintEvent(event)
        _draw_settings_spin_triangles(self)


class NoWheelDoubleSpinBox(BaseNoWheelDoubleSpinBox):
    """Settings double spin box with no wheel changes and flat up/down triangles."""

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw the spin box and flat up/down triangles."""
        super().paintEvent(event)
        _draw_settings_spin_triangles(self)


class NoWheelTimeEdit(QTimeEdit):
    """Time editor with the Settings step arrows and no wheel changes."""

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw the time editor and flat increment/decrement triangles."""
        super().paintEvent(event)
        _draw_settings_spin_triangles(self)

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Ignore wheel input so scrolling does not change the scheduled time."""
        event.ignore()


def _draw_settings_triangle(widget: QWidget, *, up: bool, center_y: O[int] = None) -> None:
    """Draw a small flat settings-control triangle."""
    painter = QPainter(widget)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(TEXT_NORMAL if widget.isEnabled() else TEXT_MUTED))

    center_x   = widget.width() - 15
    y          = widget.height() // 2 if center_y is None else center_y
    half_width = 5
    height     = 4

    # Build an upward or downward triangle around the shared center point.
    path = QPainterPath()
    if up:
        path.moveTo(QPointF(center_x, y - height))
        path.lineTo(QPointF(center_x - half_width, y + height))
        path.lineTo(QPointF(center_x + half_width, y + height))
    else:
        path.moveTo(QPointF(center_x - half_width, y - height))
        path.lineTo(QPointF(center_x + half_width, y - height))
        path.lineTo(QPointF(center_x, y + height))
    path.closeSubpath()
    painter.drawPath(path)
    painter.end()


def _draw_settings_spin_triangles(widget: QWidget) -> None:
    """Draw flat spinbox increment/decrement triangles."""
    _draw_settings_triangle(widget, up=True,  center_y=max(8, widget.height() // 3))
    _draw_settings_triangle(widget, up=False, center_y=min(widget.height() - 8, widget.height() * 2 // 3))
