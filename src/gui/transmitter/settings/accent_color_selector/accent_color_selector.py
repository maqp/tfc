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

from functools import partial
from typing import Optional as O

from PySide6.QtCore import QEvent, QObject, QPoint, QRect
from PySide6.QtWidgets import QHBoxLayout, QScrollArea, QWidget

from src.gui.transmitter.settings.accent_color_selector.accent_color_button import AccentColorButton
from src.gui.transmitter.settings.accent_color_selector.accent_color_picker import AccentColorPickerPopover


class AccentColorSelector(QWidget):
    """Collects controls related to accent color picking."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 popover_parent : QWidget,
                 scroll_area    : QScrollArea,
                 color          : str
                 ) -> None:
        """Create the accent-color selector button and anchored popover owner."""
        super().__init__()

        # Retain the coordinate spaces used to scroll and position the child popover.
        self._popover_parent : QWidget     = popover_parent
        self._scroll_area    : QScrollArea = scroll_area
        self._viewport       : QWidget     = scroll_area.viewport()

        # Track the active picker and every widget watched for outside clicks.
        self._popover : O[AccentColorPickerPopover] = None
        self._filtered_widgets : list[QWidget] = []
        self._button : AccentColorButton = AccentColorButton(color)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self._button.clicked.connect(self._toggle_popover)
        layout.addWidget(self._button)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def color(self) -> str:
        """Return the selected accent color."""
        return self._button.color()

    def close_popover(self) -> None:
        """Close the accent color picker popover."""
        if self._popover is not None:
            self._popover.close()

    def position_popover(self) -> None:
        """Position the accent color picker under its settings button."""
        if self._popover is None:
            return

        popover = self._popover
        popover.adjustSize()

        # Map the button and visible scroll viewport into the popover parent's coordinates.
        anchor_top_left = self._button.mapTo(self._popover_parent, QPoint(0, 0))
        anchor_center_x = anchor_top_left.x() + self._button.width() // 2
        anchor_bottom_y = anchor_top_left.y() + self._button.height()

        viewport_top_left = self._viewport.mapTo(self._popover_parent, QPoint(0, 0))
        viewport_rect     = QRect(viewport_top_left, self._viewport.size())

        # Hide the picker while its anchor is outside the visible scrolling region.
        if not viewport_rect.contains(QPoint(anchor_center_x, anchor_bottom_y)):
            popover.hide()
            return

        # Right-align the bubble's arrow margin, then clamp the body inside the dialog.
        x     = anchor_center_x - popover.width() + popover.ARROW_MARGIN
        max_x = max(8, self._popover_parent.width() - popover.width() - 8)
        x     = max(8, min(x, max_x))
        y     = anchor_bottom_y

        # The base popover clamps the local arrow tip when the body reaches an edge.
        popover.set_arrow_tip_x(anchor_center_x - x)
        popover.move(x, y)
        popover.show()
        popover.raise_()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Close the accent color popover from clicks outside it."""
        if (event.type() == QEvent.Type.MouseButtonPress
                and isinstance(watched, QWidget)
                and self._should_close_popover(watched)):
            self.close_popover()

        return super().eventFilter(watched, event)

    def _toggle_popover(self) -> None:
        """Toggle the accent color picker popover."""
        if self._popover is not None:
            self.close_popover()
            return

        popover       = AccentColorPickerPopover(self._popover_parent, self._button.color())
        self._popover = popover
        popover.colorChanged.connect(self._button.set_color)
        popover.closed.connect(partial(self._clear_popover, popover))

        # Watch outside clicks before scrolling and revealing the new picker.
        self._install_event_filters()
        self._scroll_popover_into_view(popover)
        self.position_popover()

    def _scroll_popover_into_view(self, popover: AccentColorPickerPopover) -> None:
        """Scroll settings just enough to reveal the complete picker."""
        popover.adjustSize()
        anchor_bottom = self._button.mapTo(
            self._viewport, QPoint(self._button.width() // 2, self._button.height()))
        overflow = anchor_bottom.y() + popover.height() + 8 - self._viewport.height()
        if overflow <= 0:
            return

        # Preserve the current scroll position except for the measured picker overflow.
        scroll_bar = self._scroll_area.verticalScrollBar()
        scroll_bar.setValue(min(scroll_bar.maximum(), scroll_bar.value() + overflow))

    def _install_event_filters(self) -> None:
        """Watch settings widgets so clicks outside the picker dismiss it."""
        self._filtered_widgets = [self._popover_parent,
                                  *self._popover_parent.findChildren(QWidget)]
        for widget in self._filtered_widgets:
            widget.installEventFilter(self)

    def _remove_event_filters(self) -> None:
        """Stop watching settings widgets once the picker has closed."""
        for widget in self._filtered_widgets:
            widget.removeEventFilter(self)

        self._filtered_widgets.clear()

    def _should_close_popover(self, watched: QWidget) -> bool:
        """Return True when a click target is outside the picker and selector button."""
        if self._popover is None:
            return False
        if watched is self._popover or self._popover.isAncestorOf(watched):
            return False
        if watched is self._button or self._button.isAncestorOf(watched):
            return False
        return True

    def _clear_popover(self, popover: AccentColorPickerPopover) -> None:
        """Release the accent color picker reference once it closes."""
        if self._popover is popover:
            self._remove_event_filters()
            self._popover = None
