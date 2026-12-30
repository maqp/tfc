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

from PySide6.QtCore import QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QMouseEvent

from src.gui.common.theme.colors import BUTTON_CANVAS, TEXT_DANGER, WHITE
from src.gui.common.widgets.buttons import PrimaryButton
from src.gui.receiver.common import SYSTEM_LOG_TITLE


class SystemLogIndicator(PrimaryButton):
    """Source-controlled System Log indicator with unread alert blinks."""

    managed_notice_requested = Signal(object, QPoint)

    BLINK_INTERVAL_MS = 650

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the System Log indicator and its unread-alert blink timer."""
        super().__init__(SYSTEM_LOG_TITLE)
        self.setCheckable(True)
        self.setProperty('role', 'systemLog')
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        self._unread_color : O[str] = None
        self._blink_on     : bool   = False
        self._blink_timer  : QTimer = QTimer(self)
        self._blink_timer.setInterval(self.BLINK_INTERVAL_MS)
        self._blink_timer.timeout.connect(self._toggle_unread_blink)

    def add_unread_alert(self, color: str) -> None:
        """Blink for an unread alert, retaining danger priority over caution."""
        if self._unread_color == TEXT_DANGER or self._unread_color == color:
            return
        self._unread_color = color
        self._blink_on     = True
        self._apply_unread_blink()
        self._blink_timer.start()

    def clear_unread_alerts(self) -> None:
        """Stop blinking after the System Log is read or cleared."""
        self._blink_timer.stop()
        self._unread_color = None
        self._blink_on     = False
        self.setStyleSheet('')

    def _toggle_unread_blink(self) -> None:
        """Alternate the alert color and the normal gray button background."""
        self._blink_on = not self._blink_on
        self._apply_unread_blink()

    def _apply_unread_blink(self) -> None:
        """Paint one blink phase without changing the Source-controlled selection."""
        color = self._unread_color if self._blink_on else BUTTON_CANVAS
        self.setStyleSheet(f'QPushButton {{ background: {color}; color: {WHITE}; }}')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def nextCheckState(self) -> None:
        """Keep the Source-controlled active state unchanged when clicked."""
        return

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Request the notice at the primary-button release position."""
        show_notice = (event.button() == Qt.MouseButton.LeftButton
                       and self.rect().contains(event.position().toPoint()))
        super().mouseReleaseEvent(event)
        if show_notice:
            self.managed_notice_requested.emit(self, event.position().toPoint())
