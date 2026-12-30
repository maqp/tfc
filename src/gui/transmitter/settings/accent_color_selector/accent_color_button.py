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

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QPushButton

from src.gui.common.theme.colors import ACCENT, COLOR_SWATCH_BORDER
from src.gui.transmitter.common import validated_accent_color


class AccentColorButton(QPushButton):
    """Standard themed settings button that previews the selected accent color."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, color: str) -> None:
        """Create an accent color button."""
        super().__init__()

        self._color : str = ACCENT

        self.setProperty('role', 'neutralAction')
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumWidth(142)
        self.setIconSize(QSize(22, 16))
        self.set_color(color)

    def color(self) -> str:
        """Return the selected accent color."""
        return self._color

    def set_color(self, color: str) -> None:
        """Set selected accent color."""
        self._color = validated_accent_color(color, ACCENT)
        self.setText(self._color)
        self.setIcon(self._swatch_icon(self._color))

    @staticmethod
    def _swatch_icon(color: str) -> QIcon:
        """Return a small color swatch icon."""
        pixmap = QPixmap(26, 20)
        pixmap.fill(Qt.GlobalColor.transparent)

        # Draw a bordered sample that remains visible against either theme surface.
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(COLOR_SWATCH_BORDER), 1))
        painter.setBrush(QColor(color))
        painter.drawRoundedRect(QRectF(2, 2, 22, 16), 4, 4)
        painter.end()
        return QIcon(pixmap)
