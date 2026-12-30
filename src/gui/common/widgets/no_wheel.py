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

from PySide6.QtGui import QWheelEvent
from PySide6.QtWidgets import QComboBox, QDoubleSpinBox, QSlider, QSpinBox


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class NoWheelComboBox(QComboBox):
    """Combo box that leaves wheel scrolling to its parent scroll area."""

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Ignore wheel input so scrolling does not change the value."""
        event.ignore()


class NoWheelSpinBox(QSpinBox):
    """Spin box that leaves wheel scrolling to its parent scroll area."""

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Ignore wheel input so scrolling does not change the value."""
        event.ignore()


class NoWheelDoubleSpinBox(QDoubleSpinBox):
    """Double spin box that leaves wheel scrolling to its parent scroll area."""

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Ignore wheel input so scrolling does not change the value."""
        event.ignore()


class NoWheelSlider(QSlider):
    """Slider that leaves wheel scrolling to its parent scroll area."""

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Ignore wheel input so scrolling does not change the value."""
        event.ignore()
