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

from PySide6.QtCore import QPoint, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QMouseEvent, QPainter, QPaintEvent, QPalette
from PySide6.QtWidgets import QCheckBox, QLabel, QVBoxLayout, QWidget

from src.common.statics import FileReceptionMode
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_INSET,
    BUTTON_CANVAS,
    BUTTON_CARD,
    grayscale_contrast_color,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.widgets.no_wheel import NoWheelComboBox, NoWheelSlider
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.statics import MESSAGE_TEXT_BACKGROUND_GRAY


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def file_reception_combo(mode: FileReceptionMode) -> NoWheelComboBox:
    """Create an editor for a contact's file reception policy."""
    control = NoWheelComboBox()
    for choice in (FileReceptionMode.ACCEPT_AUTOMATICALLY,
                   FileReceptionMode.ACCEPT_MANUALLY,
                   FileReceptionMode.REJECT_AUTOMATICALLY):
        control.addItem(choice.label, int(choice))
    control.setCurrentIndex(control.findData(int(mode)))
    return control


class MessageTextContrastSlider(QWidget):
    """Message text contrast slider with a live value preview."""
    SLIDER_WIDTH = 190

    def __init__(self,
                 minimum : int,
                 maximum : int,
                 value   : int,
                 ) -> None:
        """Create a contrast slider with its value centered above the track."""
        super().__init__()

        self.setProperty('role', 'messageContrastControl')

        # Stack the live contrast sample directly above its no-wheel slider.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)

        self._value_label = QLabel()
        self._value_label.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self._value_label.setFixedHeight(18)
        self._value_label.setMinimumWidth(self.SLIDER_WIDTH)
        layout.addWidget(self._value_label)

        self._slider = NoWheelSlider(Qt.Orientation.Horizontal)
        self._slider.setProperty('role', 'trustLevel')
        self._slider.setRange(minimum, maximum)
        self._slider.setValue(value)
        self._slider.setMinimumWidth(self.SLIDER_WIDTH)
        self._slider.setFixedHeight(24)
        self._slider.valueChanged.connect(self._update_value_preview)
        layout.addWidget(self._slider)

        self._update_value_preview(self._slider.value())

    def value(self) -> int:
        """Return the current contrast value."""
        return self._slider.value()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _update_value_preview(self, value: int) -> None:
        """Update value text and preview color."""
        # Use the same grayscale calculation as rendered conversation text.
        color = grayscale_contrast_color(value, MESSAGE_TEXT_BACKGROUND_GRAY)
        self._value_label.setText(str(value))
        self._value_label.setStyleSheet(f'background: transparent; color: {color}; font-weight: 700;')


class SettingsToggleSwitch(QCheckBox):
    """Phone-style boolean switch for settings rows."""
    TRACK_WIDTH  = 54
    TRACK_HEIGHT = 28
    KNOB_MARGIN  = 3

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 accent_color    : str = ACCENT,
                 *,
                 unchecked_color : str = BUTTON_CARD,
                 ) -> None:
        """Create a compact pill toggle with an optional off-state color."""
        super().__init__()
        self._unchecked_color = unchecked_color

        self.set_accent_color(accent_color)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(self.TRACK_WIDTH, self.TRACK_HEIGHT)
        self.setText('')

    def set_accent_color(self, accent_color: str) -> None:
        """Set the checked-state track color."""
        palette = self.palette()
        palette.setColor(QPalette.ColorRole.Highlight, QColor(accent_palette(accent_color)[0]))
        self.setPalette(palette)
        self.update()

    def sizeHint(self) -> QSize:
        """Return the fixed switch size."""
        return QSize(self.TRACK_WIDTH, self.TRACK_HEIGHT)

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw the toggle track and knob."""
        # Prepare one antialiased painter for the complete switch surface.
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Select track and knob colors from the current checked state.
        is_checked  = self.isChecked()
        track_rect  = QRectF(0, 0, self.width(), self.height()).adjusted(1, 1, -1, -1)
        track_color = self.palette().highlight().color() if is_checked else QColor(self._unchecked_color)
        knob_color  = WHITE if is_checked else BUTTON_CANVAS

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(track_color)
        painter.drawRoundedRect(track_rect, track_rect.height() / 2, track_rect.height() / 2)

        # Move the fixed-size knob between the two ends of the pill track.
        knob_size = self.height() - (2 * self.KNOB_MARGIN)
        knob_x    = (self.width() - self.KNOB_MARGIN - knob_size
                     if is_checked
                     else self.KNOB_MARGIN)
        knob_rect = QRectF(knob_x, self.KNOB_MARGIN, knob_size, knob_size)
        painter.setBrush(QColor(knob_color))
        painter.drawEllipse(knob_rect)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def hitButton(self, pos: QPoint) -> bool:
        """Treat the whole switch widget as clickable."""
        return self.rect().contains(pos)


class AccessControlInfoPopover(PopoverBase):
    """Explain the effect of switching off an action's password requirement."""
    BUBBLE_BACKGROUND = BG_INSET
    DRAW_ARROW_JOIN   = True

    def __init__(self,
                 parent      : QWidget,
                 name        : str,
                 description : str,
                 risk_color  : str,
                 ) -> None:
        """Show the setting name and a short description of the risk."""
        super().__init__(parent, object_name='accessControlInfoPopover')
        self.setFixedWidth(min(self.POPOVER_WIDTH, parent.width() - 16))
        self.setStyleSheet('QWidget#accessControlInfoPopover QLabel { background: transparent; }')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, self.ARROW_HEIGHT + 7, 12, 9)
        layout.setSpacing(3)

        title = QLabel(name)
        title.setStyleSheet(f'color: {TEXT_NORMAL}; font-weight: bold;')
        layout.addWidget(title)

        message = QLabel(description)
        message.setWordWrap(True)
        message.setStyleSheet(f'color: {risk_color};')
        layout.addWidget(message)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Dismiss the information bubble when clicked."""
        self.dismiss()
        event.accept()
