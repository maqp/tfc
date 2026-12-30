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

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import CARD_OUTLINE, POPOVER_BACKGROUND, TEXT_NORMAL
from src.gui.common.widgets.popover import PopoverBase


class CommandFeedbackPopover(PopoverBase):
    """Brief feedback anchored below the selected conversation title."""

    ARROW_HEIGHT        = 12
    ARROW_WIDTH         = 22
    ARROW_MARGIN        = 42
    BORDER_RADIUS       = 8
    BUBBLE_BACKGROUND   = POPOVER_BACKGROUND
    BUBBLE_BORDER       = CARD_OUTLINE
    DRAW_ARROW_JOIN     = True
    POPOVER_WIDTH       = 440
    DISPLAY_DURATION_MS = 2000

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, parent: QWidget, message: str) -> None:
        """Create a top-left command feedback bubble."""
        super().__init__(parent,
                         title       = 'Command status',
                         object_name = 'commandFeedbackPopover',
                         arrow_tip_x = self.ARROW_MARGIN)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet(f'''
            QWidget#commandFeedbackPopover {{ background: transparent; }}
            QWidget#commandFeedbackPopover QLabel {{ background: transparent; color: {TEXT_NORMAL}; }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 18, 22, 18)
        label = QLabel(message)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setWordWrap(True)
        layout.addWidget(label)

        # Deleting or replacing the bubble also cancels its pending dismissal.
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.timeout.connect(self.dismiss)
        timer.start(self.DISPLAY_DURATION_MS)

    def preferred_arrow_x(self) -> int:
        """Keep the pointer near the popover's left edge."""
        return self.ARROW_MARGIN
