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

from typing import Literal, TypeAlias

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import CARD_OUTLINE, POPOVER_BACKGROUND, TEXT_CAUTION
from src.gui.common.widgets.popover import PopoverBase


MessageHistoryArrowEdge      : TypeAlias = Literal['top', 'bottom']
MessageHistoryArrowAlignment : TypeAlias = Literal['left', 'center', 'right']


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class MessageHistoryNotFoundPopover(PopoverBase):
    """Tell the user when no message history exists for the selected conversation."""

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND
    BUBBLE_BORDER     = CARD_OUTLINE
    DRAW_ARROW_JOIN   = True

    POPOVER_WIDTH       = 420
    DISPLAY_DURATION_MS = 2000

    CONTENT_HORIZONTAL_MARGIN = 22
    CONTENT_VERTICAL_MARGIN   = 18

    # --------------------------------------------------------------------------

    def __init__(self,
                 parent          : QWidget,
                 target_name     : str,
                 *,
                 arrow_edge      : MessageHistoryArrowEdge      = 'top',
                 arrow_alignment : MessageHistoryArrowAlignment = 'center',
                 ) -> None:
        """Create an empty-history notice for a conversation."""
        self.ARROW_EDGE      = arrow_edge
        self.arrow_alignment = arrow_alignment

        super().__init__(parent,
                         title       = 'Message logs not found',
                         object_name = 'messageHistoryNotFoundPopover',
                         arrow_tip_x = self.POPOVER_WIDTH // 2)

        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet('''
            QWidget#messageHistoryNotFoundPopover { background: transparent; }
            QWidget#messageHistoryNotFoundPopover QLabel { background: transparent; }
        ''')

        # Make room for the anchor arrow above or below the message.
        top_margin    = self.CONTENT_VERTICAL_MARGIN
        bottom_margin = self.CONTENT_VERTICAL_MARGIN
        if self.ARROW_EDGE == 'top':
            top_margin += self.ARROW_HEIGHT
        else:
            bottom_margin += self.ARROW_HEIGHT
        layout = QVBoxLayout(self)

        layout.setContentsMargins(self.CONTENT_HORIZONTAL_MARGIN, top_margin,
                                  self.CONTENT_HORIZONTAL_MARGIN, bottom_margin)

        # Create the 'no history' label
        label = QLabel(f'No message logs were found for {target_name}')
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        label.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')

        layout.addWidget(label)
        QTimer.singleShot(self.DISPLAY_DURATION_MS, self.dismiss)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def preferred_arrow_x(self) -> int:
        """Return the requested pointer position along the selected edge."""
        if self.arrow_alignment == 'left':
            return self.ARROW_MARGIN

        if self.arrow_alignment == 'right':
            return self.width() - self.ARROW_MARGIN

        return self.width() // 2
