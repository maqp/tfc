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

from typing import cast

from PySide6.QtCore import QEvent, QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QLabel, QWidget

from src.gui.common.theme.colors import CONTROL_BACKGROUND, CONTROL_BORDER, WHITE
from src.gui.common.widgets.chrome import show_clipped_title_tooltip
from src.gui.receiver.common import MANAGED_NOTICE_TEXT


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Managed Receiver Label                           │
# └───────────────────────────────────────────────────────────────────────────┘

class ManagedNoticeLabel(QLabel):
    """Conversation title that requests an ownership notice when clicked."""

    managed_notice_requested = Signal(object, QPoint)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, text: str = '') -> None:
        """Create a disabled-by-default managed Receiver title."""
        super().__init__(text)
        self._managed_notice_enabled = False

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def event(self, event: QEvent) -> bool:
        """Reveal a clipped conversation title when the user hovers over it."""
        if show_clipped_title_tooltip(self, event):
            return True

        return super().event(event)

    def set_managed_notice_enabled(self, enabled: bool) -> None:
        """Set whether clicking the label should explain Receiver ownership."""
        self._managed_notice_enabled = enabled
        self.setCursor(Qt.CursorShape.PointingHandCursor if enabled else Qt.CursorShape.ArrowCursor)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Request the notice on a managed title's primary-button release."""
        if self._managed_notice_enabled and event.button() == Qt.MouseButton.LeftButton:
            self.managed_notice_requested.emit(self, event.position().toPoint())
            event.accept()
            return

        super().mouseReleaseEvent(event)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Managed Receiver Notice                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ManagedNoticeOverlay(QLabel):
    """Short-lived in-app explanation for passive Receiver controls."""

    DISMISS_MS  = 2000
    EDGE_MARGIN = 8
    ANCHOR_GAP  = 8

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, parent: QWidget) -> None:
        """Create a non-native child overlay owned by the Receiver page."""
        super().__init__(MANAGED_NOTICE_TEXT, parent)

        # Keep the ownership explanation legible without intercepting interaction with the page.
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setWordWrap(True)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setStyleSheet(f'''
            QLabel {{
                background: {CONTROL_BACKGROUND};
                border: 1px solid {CONTROL_BORDER};
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                padding: 7px 12px;
            }}
        ''')

        # Keep the notice hidden until requested and dismiss each showing after a fixed interval.
        self.hide()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(self.DISMISS_MS)
        self._timer.timeout.connect(self.hide)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def show_for(self, anchor: QWidget, anchor_point: QPoint) -> None:
        """Show the ownership notice next to a clicked child control."""
        parent = cast(QWidget, self.parentWidget())

        # Fit the notice to its owning page before deriving an anchor-relative position.
        self.setMaximumWidth(max(1, parent.width() - 2 * self.EDGE_MARGIN))
        self.adjustSize()
        target = anchor.mapTo(parent, anchor_point)
        x      = target.x() + self.ANCHOR_GAP
        y      = target.y() + self.ANCHOR_GAP

        # Flip overflowing edges to the opposite side of the click when space permits.
        if x + self.width()  > parent.width()  - self.EDGE_MARGIN: x = target.x() - self.width()  - self.ANCHOR_GAP
        if y + self.height() > parent.height() - self.EDGE_MARGIN: y = target.y() - self.height() - self.ANCHOR_GAP

        # Keep the final overlay inside the page and restart its dismissal interval.
        x = max(self.EDGE_MARGIN, x)
        y = max(self.EDGE_MARGIN, y)
        self.move(x, y)
        self.show()
        self.raise_()
        self._timer.start()
