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

from PySide6.QtCore import QPointF, QRectF, QRegularExpression, Qt, Signal
from PySide6.QtGui import QCloseEvent, QColor, QImage, QMouseEvent, QPainter, QPainterPath, QPaintEvent, QPen, QRegularExpressionValidator
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QLineEdit, QWidget

from src.gui.common.theme.colors import ACCENT, BG_INSET, CARD_INPUT, CARD_OUTLINE, parse_hex_color, POPOVER_BACKGROUND, TEXT_NORMAL, WHITE
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.common import validated_accent_color


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class SaturationValuePicker(QWidget):
    """Square saturation/value color selector."""
    colorChanged = Signal(QColor)

    PICKER_SIZE = 180

    def __init__(self, color: str) -> None:
        """Create a saturation/value picker."""
        super().__init__()

        self._hue       : float = 0.0
        self._saturation: float = 1.0
        self._value     : float = 1.0

        self.setFixedSize(self.PICKER_SIZE, self.PICKER_SIZE)
        self.setCursor(Qt.CursorShape.CrossCursor)
        self.set_color(QColor(color), emit=False)

    def color(self) -> QColor:
        """Return the selected color."""
        return QColor.fromHsvF(self._hue, self._saturation, self._value)

    def set_hue(self, hue: float) -> None:
        """Set hue while preserving saturation and value."""
        self._hue = self._clamp_unit(hue)
        self.update()

    def set_color(self, color: QColor, *, emit: bool = True) -> None:
        """Set selected color."""
        hue = color.hueF()
        saturation = color.saturationF()
        value = color.valueF()
        if hue >= 0:
            self._hue = self._clamp_unit(hue)

        self._saturation = self._clamp_unit(saturation)
        self._value      = self._clamp_unit(value)
        self.update()
        if emit:
            self.colorChanged.emit(self.color())

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw the color square and selector marker."""
        width  = max(1, self.width())
        height = max(1, self.height())

        # Render saturation horizontally and value vertically for the active hue.
        image = QImage(width, height, QImage.Format.Format_RGB32)
        for y in range(height):
            value = 1.0 - (y / max(1, height - 1))
            for x in range(width):
                saturation = x / max(1, width - 1)
                image.setPixelColor(x, y, QColor.fromHsvF(self._hue, saturation, value))

        painter = QPainter(self)
        painter.drawImage(0, 0, image)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(BG_INSET), 1))
        painter.drawRect(self.rect().adjusted(0, 0, -1, -1))

        # Draw a two-tone marker that stays visible over light and dark colors.
        marker_x = round(self._saturation * (width - 1))
        marker_y = round((1.0 - self._value) * (height - 1))
        marker   = QPointF(marker_x, marker_y)
        painter.setPen(QPen(QColor(BG_INSET), 3))
        painter.drawEllipse(marker, 5, 5)
        painter.setPen(QPen(QColor(WHITE), 1))
        painter.drawEllipse(marker, 5, 5)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Select color under pointer."""
        self._set_from_event(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Drag selected color."""
        self._set_from_event(event)

    def _set_from_event(self, event: QMouseEvent) -> None:
        """Update selection from a mouse event."""
        position   = event.position()
        saturation = self._clamp_unit(position.x() / max(1, self.width() - 1))
        value      = self._clamp_unit(1.0 - (position.y() / max(1, self.height() - 1)))
        if abs(self._saturation - saturation) < 1e-9 and abs(self._value - value) < 1e-9:
            return

        self._saturation = saturation
        self._value      = value
        self.update()
        self.colorChanged.emit(self.color())

    @staticmethod
    def _clamp_unit(value: float) -> float:
        """Clamp a float to 0.0-1.0."""
        return max(0.0, min(float(value), 1.0))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class HuePicker(QWidget):
    """Vertical rainbow hue selector."""
    hueChanged = Signal(float)

    PICKER_WIDTH  = 22
    PICKER_HEIGHT = 180

    def __init__(self, color: str) -> None:
        """Create a hue picker."""
        super().__init__()

        self._hue: float = 0.0

        self.setFixedSize(self.PICKER_WIDTH, self.PICKER_HEIGHT)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.set_color(QColor(color), emit=False)

    def set_color(self, color: QColor, *, emit: bool = True) -> None:
        """Set selected hue from color."""
        hue = color.hueF()
        if hue >= 0:
            self.set_hue(hue, emit=emit)

    def set_hue(self, hue: float, *, emit: bool = True) -> None:
        """Set selected hue."""
        clamped_hue = max(0.0, min(float(hue), 1.0))
        if abs(self._hue - clamped_hue) < 1e-9:
            return

        self._hue = clamped_hue
        self.update()
        if emit:
            self.hueChanged.emit(self._hue)

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw the vertical rainbow strip and selector marker."""
        width  = max(1, self.width())
        height = max(1, self.height())

        # Render a complete hue cycle from bottom to top.
        image = QImage(width, height, QImage.Format.Format_RGB32)
        for y in range(height):
            hue = (1.0 - (y / max(1, height - 1))) % 1.0
            for x in range(width):
                image.setPixelColor(x, y, QColor.fromHsvF(hue, 1.0, 1.0))

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(POPOVER_BACKGROUND))
        hue_path = QPainterPath()
        hue_path.addRoundedRect(QRectF(self.rect()), 5, 5)
        painter.save()
        painter.setClipPath(hue_path)
        painter.drawImage(0, 0, image)
        painter.restore()

        # Overlay a dark marker across the narrow strip at the selected hue.
        marker_y    = round((1.0 - self._hue) * (height - 1))
        marker_rect = QRectF(1, marker_y - 5, width - 2, 10)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(BG_INSET))
        painter.drawRoundedRect(marker_rect, 4, 4)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Select hue under pointer."""
        self._set_from_event(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Drag selected hue."""
        self._set_from_event(event)

    def _set_from_event(self, event: QMouseEvent) -> None:
        """Update hue from a mouse event."""
        position = event.position()
        hue      = (1.0 - (position.y() / max(1, self.height() - 1))) % 1.0
        self.set_hue(hue)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class AccentColorPickerPopover(PopoverBase):
    """Anchored accent color picker popover."""
    colorChanged = Signal(str)
    closed       = Signal()

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    def __init__(self, parent: QWidget, color: str) -> None:
        """Create a compact rainbow color selector."""
        super().__init__(parent, object_name='accentColorPickerPopover')

        self._color   : QColor = QColor(validated_accent_color(color, ACCENT))

        # Create persistent editors before layout helpers configure and place them.
        self._sv_picker : SaturationValuePicker = SaturationValuePicker(self._color.name())
        self._hue_picker: HuePicker             = HuePicker(self._color.name())
        self._preview   : QLabel                = QLabel()
        self._red       : QLineEdit             = self._color_field('[0-9]{0,3}', 3)
        self._green     : QLineEdit             = self._color_field('[0-9]{0,3}', 3)
        self._blue      : QLineEdit             = self._color_field('[0-9]{0,3}', 3)
        self._hex       : QLineEdit             = self._color_field('[0-9a-fA-F]{0,6}', 6)

        self._configure_surface()
        self._create_content()
        self._connect_signals()
        self._set_color(self._color, emit=False)

    def _configure_surface(self) -> None:
        """Configure the popover background and compact field styling."""
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet(self._style_sheet())

    @staticmethod
    def _style_sheet() -> str:
        """Return styling for the picker surface and color fields."""
        return f'''
            QWidget#accentColorPickerPopover,
            QWidget#accentColorPickerPopover QLabel {{
                background: transparent;
            }}
            QWidget#accentColorPickerPopover QWidget#accentColorPickerFields {{
                background: {POPOVER_BACKGROUND};
                border: 0;
            }}
            QWidget#accentColorPickerPopover QLabel[role="colorFieldLabel"] {{
                color: {TEXT_NORMAL};
                font-weight: 700;
            }}
            QWidget#accentColorPickerPopover QLineEdit {{
                background: {CARD_OUTLINE};
                border: 0;
                border-radius: 4px;
                color: {TEXT_NORMAL};
                font-family: "Atkinson Hyperlegible Mono", "DejaVu Sans Mono", monospace;
                min-height: 22px;
                padding: 1px 6px;
                selection-background-color: {CARD_INPUT};
                selection-color: {WHITE};
            }}
        '''

    def _create_content(self) -> None:
        """Arrange the two visual pickers beside the numeric color fields."""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, self.ARROW_HEIGHT + 12, 14, 12)
        layout.setSpacing(10)

        self._preview.setFixedSize(76, 48)

        layout.addWidget(self._sv_picker)
        layout.addWidget(self._hue_picker)
        layout.addWidget(self._create_fields())

    def _create_fields(self) -> QWidget:
        """Create the preview and synchronized RGB/hex editor column."""
        fields = QWidget()
        fields.setObjectName('accentColorPickerFields')
        fields_layout = QGridLayout(fields)
        fields_layout.setContentsMargins(2, 0, 0, 0)
        fields_layout.setHorizontalSpacing(6)
        fields_layout.setVerticalSpacing(6)
        fields_layout.addWidget(self._preview, 0, 1)

        # Label each compact field while keeping its editable value right-aligned.
        for row, (label_text, field) in enumerate((('R', self._red),
                                                   ('G', self._green),
                                                   ('B', self._blue),
                                                   ('#', self._hex)), start=1):
            label = QLabel(label_text)
            label.setProperty('role', 'colorFieldLabel')
            label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            fields_layout.addWidget(label, row, 0)
            fields_layout.addWidget(field, row, 1)

        return fields

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _connect_signals(self) -> None:
        """Keep the visual pickers and text fields in sync with the current color."""
        self._sv_picker.colorChanged.connect(self._sv_color_changed)
        self._hue_picker.hueChanged.connect(self._hue_changed)
        for field in (self._red, self._green, self._blue):
            field.editingFinished.connect(self._rgb_fields_changed)
        self._hex.editingFinished.connect(self._hex_field_changed)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Notify owner when the popover closes."""
        self.closed.emit()
        super().closeEvent(event)

    @staticmethod
    def _color_field(pattern: str, max_length: int) -> QLineEdit:
        """Create a compact color component field."""
        field = QLineEdit()
        field.setAlignment(Qt.AlignmentFlag.AlignRight)
        field.setMaxLength(max_length)
        field.setFixedWidth(76)
        field.setValidator(QRegularExpressionValidator(QRegularExpression(pattern)))
        return field

    def _sv_color_changed(self, selected_color: QColor) -> None:
        """Apply a saturation/value selection to every color representation."""
        self._set_color(selected_color, emit=True)

    def _hue_changed(self, hue: float) -> None:
        """Apply hue changes while preserving saturation/value."""
        self._sv_picker.set_hue(hue)
        self._set_color(self._sv_picker.color(), emit=True)

    def _rgb_fields_changed(self) -> None:
        """Apply RGB field edits."""
        values = [self._component_value(field) for field in (self._red, self._green, self._blue)]
        self._set_color(QColor(*values), emit=True)

    def _hex_field_changed(self) -> None:
        """Apply hex field edits."""
        color = parse_hex_color(self._hex.text(), self._color.name())
        self._set_color(QColor(color), emit=True)

    def _set_color(self, color: QColor, *, emit: bool) -> None:
        """Set selected color and update controls."""
        accent_color = QColor(validated_accent_color(color.name(), ACCENT))
        changed      = accent_color.name() != self._color.name()

        self._color = accent_color

        # Silent picker updates and setText do not emit the connected editingFinished signals.
        self._sv_picker.set_color(accent_color, emit=False)
        self._hue_picker.set_color(accent_color, emit=False)

        red   = accent_color.red()
        green = accent_color.green()
        blue  = accent_color.blue()
        self._red.setText(str(red))
        self._green.setText(str(green))
        self._blue.setText(str(blue))
        self._hex.setText(accent_color.name().lstrip('#'))
        self._preview.setStyleSheet(
            f'background: {accent_color.name()}; border: 1px solid {BG_INSET};')

        # Notify the owning selector only for a user-visible color change.
        if emit and changed:
            self.colorChanged.emit(accent_color.name())

    @staticmethod
    def _component_value(field: QLineEdit) -> int:
        """Return a clamped RGB component field value."""
        # The field validator allows only decimal digits or an empty value.
        return min(int(field.text() or '0'), 255)
