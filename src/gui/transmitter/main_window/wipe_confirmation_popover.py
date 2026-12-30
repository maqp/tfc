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

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from src.gui.common.theme.colors import (
    BUTTON_CANVAS,
    BUTTON_CARD,
    DANGER,
    DANGER_HIGHLIGHT,
    mix_color,
    POPOVER_BACKGROUND,
    TEXT_DISABLED,
    TEXT_MUTED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.widgets.popover import PopoverBase


class WipeConfirmationPopover(PopoverBase):
    """Confirm a wipe of all programs or Receiver data alone."""
    ARROW_HEIGHT           = 12
    ARROW_WIDTH            = 22
    ARROW_MARGIN           = 42
    BORDER_RADIUS          = 8
    BUBBLE_BACKGROUND      = POPOVER_BACKGROUND
    EMIT_REJECTED_ON_CLOSE = True
    POPOVER_WIDTH          = 430

    CANCEL_BACKGROUND = BUTTON_CANVAS
    CANCEL_HOVER      = BUTTON_CARD
    CANCEL_PRESSED    = TEXT_MUTED
    WIPE_BACKGROUND   = DANGER
    WIPE_HOVER        = DANGER_HIGHLIGHT
    WIPE_PRESSED      = mix_color(DANGER_HIGHLIGHT, WHITE, 0.25)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent        : QWidget,
                 *,
                 receiver_only : bool = False,
                 ) -> None:
        """Create a confirmation whose action colors never use the user accent."""
        super().__init__(parent,
                         title       = 'Wipe TFC Data',
                         object_name = 'wipeConfirmationPopover',
                         arrow_tip_x = 0)
        self.setFixedWidth(self.POPOVER_WIDTH)

        self.cancel_button : QPushButton
        self.wipe_button   : QPushButton

        self._apply_style()
        self._create_content(receiver_only=receiver_only)

    def _apply_style(self) -> None:
        """Apply a fixed danger palette that cannot inherit the user accent."""
        self.setStyleSheet(f'''
            QWidget#wipeConfirmationPopover,
            QWidget#wipeConfirmationPopover QWidget[role="wipeConfirmationActions"] {{
                background: transparent;
            }}
            QWidget#wipeConfirmationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#wipeConfirmationPopover QLabel#mutedLabel {{
                color: {TEXT_DISABLED};
            }}
            QWidget#wipeConfirmationPopover QPushButton {{
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QWidget#wipeConfirmationPopover QPushButton[role="wipeCancel"],
            QWidget#wipeConfirmationPopover QPushButton[role="wipeCancel"]:focus {{
                background: {self.CANCEL_BACKGROUND};
            }}
            QWidget#wipeConfirmationPopover QPushButton[role="wipeCancel"]:hover {{
                background: {self.CANCEL_HOVER};
            }}
            QWidget#wipeConfirmationPopover QPushButton[role="wipeCancel"]:pressed {{
                background: {self.CANCEL_PRESSED};
            }}
            QWidget#wipeConfirmationPopover QPushButton[role="wipeConfirm"],
            QWidget#wipeConfirmationPopover QPushButton[role="wipeConfirm"]:focus {{
                background: {self.WIPE_BACKGROUND};
            }}
            QWidget#wipeConfirmationPopover QPushButton[role="wipeConfirm"]:hover {{
                background: {self.WIPE_HOVER};
            }}
            QWidget#wipeConfirmationPopover QPushButton[role="wipeConfirm"]:pressed {{
                background: {self.WIPE_PRESSED};
            }}
        ''')

    def _create_content(self, *, receiver_only: bool) -> None:
        """Create the warning copy and explicit cancellation or wipe actions."""
        # Frame the content below the popover arrow.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 20, 22, 20)
        layout.setSpacing(12)

        # State which programs lose their data before confirmation.
        title_label = QLabel('Wipe TFC Data')
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)

        warning = ('Wipe Receiver Program data on Destination Computer and power it off? '
                   'Local testing will keep the system running.' if receiver_only else
                   'Wipe all TFC user data and power off systems?')
        body_label = QLabel(warning)
        body_label.setObjectName('mutedLabel')
        body_label.setWordWrap(True)
        layout.addWidget(body_label)

        # Place the safe cancellation path before the destructive confirmation.
        actions = QWidget()
        actions.setProperty('role', 'wipeConfirmationActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 4, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)

        self.cancel_button = QPushButton('Cancel')
        self.cancel_button.setProperty('role', 'wipeCancel')
        self.cancel_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)

        self.wipe_button = QPushButton('Wipe')
        self.wipe_button.setProperty('role', 'wipeConfirm')
        self.wipe_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.wipe_button.clicked.connect(self.accept)
        actions_layout.addWidget(self.wipe_button)

        layout.addWidget(actions)

        # Default keyboard focus to the action that preserves user data.
        self.cancel_button.setFocus()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Make Escape take the safe cancellation path."""
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            return
        super().keyPressEvent(event)
