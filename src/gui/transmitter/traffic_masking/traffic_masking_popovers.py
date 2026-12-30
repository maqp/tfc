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

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import CARD_OUTLINE, POPOVER_BACKGROUND, TEXT_DISABLED, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TrafficMaskingConfirmationPopover(PopoverBase):
    """Anchored confirmation popover for traffic masking changes."""
    ARROW_HEIGHT           = 12
    ARROW_WIDTH            = 22
    ARROW_MARGIN           = 42
    BORDER_RADIUS          = 8
    BUBBLE_BACKGROUND      = POPOVER_BACKGROUND
    EMIT_REJECTED_ON_CLOSE = True
    POPOVER_WIDTH          = 460

    def __init__(self,
                 parent         : QWidget,
                 title          : str,
                 body           : str,
                 action_text    : str,
                 action_role    : str = 'neutralAction',
                 action_variant : O[str] = None,
                 ) -> None:
        """Create the traffic masking confirmation popover."""
        super().__init__(parent,
                         title       = title,
                         object_name = 'trafficMaskingConfirmationPopover',
                         arrow_tip_x = 0)

        # Keep the QWidget transparent while PopoverBase paints the rounded
        # bubble and arrow as one continuous surface.
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'''
            QWidget#trafficMaskingConfirmationPopover {{
                background: transparent;
            }}
            QWidget#trafficMaskingConfirmationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#trafficMaskingConfirmationPopover QLabel#mutedLabel {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QWidget#trafficMaskingConfirmationPopover QWidget[role="trafficMaskingActions"] {{
                background: transparent;
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 20, 22, 20)
        layout.setSpacing(12)

        # Keep confirmation copy above a trailing action row so long warnings
        # can grow vertically without disturbing button alignment.
        title_label = QLabel(title)
        title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)

        body_label = QLabel(body)
        body_label.setTextFormat(Qt.TextFormat.PlainText)
        body_label.setObjectName('mutedLabel')
        body_label.setWordWrap(True)
        layout.addWidget(body_label)

        actions = QWidget()
        actions.setProperty('role', 'trafficMaskingActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 4, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)

        # Derive visual severity independently of signal behavior; both buttons
        # still close through PopoverBase's accepted/rejected contract.
        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(cancel_button)

        action_button = ActionButton(action_text)
        action_button.setProperty('role', action_role)
        action_button.setProperty('variant', action_variant)
        action_button.clicked.connect(self.accept)
        actions_layout.addWidget(action_button)

        layout.addWidget(actions)


class TrafficMaskedFileConfirmationPopover(PopoverBase):
    """Confirmation popover anchored above the attachment button."""
    ARROW_EDGE: PopoverArrowEdge = 'bottom'

    ARROW_HEIGHT           = 12
    ARROW_WIDTH            = 22
    ARROW_MARGIN           = 42
    BORDER_RADIUS          = 8
    BUBBLE_BACKGROUND      = POPOVER_BACKGROUND
    BUBBLE_BORDER          = CARD_OUTLINE
    DRAW_ARROW_JOIN        = True
    EMIT_REJECTED_ON_CLOSE = True
    POPOVER_WIDTH          = 400

    def __init__(self,
                 parent                  : QWidget,
                 packet_count            : int,
                 estimated_delivery_time : str,
                 ) -> None:
        """Create the traffic-masked attachment confirmation."""
        super().__init__(parent,
                         title       = 'Send file',
                         object_name = 'trafficMaskedFileConfirmationPopover',
                         arrow_tip_x = self.POPOVER_WIDTH - self.ARROW_MARGIN)

        # This variant points upward from the attachment button, so reserve its
        # arrow space below the bubble instead of above it.
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'''
            QWidget#trafficMaskedFileConfirmationPopover,
            QWidget#trafficMaskedFileConfirmationPopover QWidget[role="trafficMaskedFileActions"] {{
                background: transparent;
            }}
            QWidget#trafficMaskedFileConfirmationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#trafficMaskedFileConfirmationPopover QLabel#mutedLabel {{
                color: {TEXT_DISABLED};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, self.ARROW_HEIGHT + 20)
        layout.setSpacing(12)

        title = QLabel('Send file')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        body = QLabel('Queue this file for traffic-masked delivery?')
        body.setObjectName('mutedLabel')
        body.setWordWrap(True)
        layout.addWidget(body)

        # Expose both estimates as labels because the confirmation tests and
        # accessibility tooling inspect the rendered values directly.
        self.packet_count_label = QLabel(f'Packets: {packet_count:,}')
        self.packet_count_label.setObjectName('packetCountLabel')
        layout.addWidget(self.packet_count_label)

        self.delivery_time_label = QLabel(
            f'Estimated delivery time: {estimated_delivery_time}')
        self.delivery_time_label.setTextFormat(Qt.TextFormat.PlainText)
        self.delivery_time_label.setObjectName('deliveryTimeLabel')
        layout.addWidget(self.delivery_time_label)

        actions = QWidget()
        actions.setProperty('role', 'trafficMaskedFileActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 4, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)

        # Public button references let keyboard and regression tests exercise
        # the same accepted/rejected paths as pointer input.
        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)

        self.queue_button = ActionButton('Queue file')
        self.queue_button.clicked.connect(self.accept)
        actions_layout.addWidget(self.queue_button)

        layout.addWidget(actions)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                  GUI interaction / state transitions                      │
# └───────────────────────────────────────────────────────────────────────────┘

class TrafficMaskingPopover:
    """Enables, disables, or explains traffic masking state."""

    def __init__(self) -> None:
        """Create the traffic-masking popover controller."""
        self._confirmation_popover: O[TrafficMaskingConfirmationPopover] = None

    @property
    def confirmation_popover(self) -> O[TrafficMaskingConfirmationPopover]:
        """Return the active confirmation popover, if one is open."""
        return self._confirmation_popover

    def open_confirmation(self,
                          parent         : QWidget,
                          title          : str,
                          body           : str,
                          action_text    : str,
                          action_role    : str,
                          action_variant : O[str] = None,
                          ) -> TrafficMaskingConfirmationPopover:
        """Create or return the active traffic-masking confirmation popover."""
        popover = self._confirmation_popover
        if popover is None:
            popover = TrafficMaskingConfirmationPopover(parent, title, body, action_text, action_role, action_variant)
            self._confirmation_popover = popover

            # Clear only the instance that emitted finished; a late signal must
            # never release a newer confirmation opened in the meantime.
            popover.finished.connect(partial(self.clear, popover))

        return popover

    def dismiss(self) -> None:
        """Dismiss the active traffic-masking popover without changing state."""
        popover = self._confirmation_popover
        if popover is not None:
            popover.dismiss()

    def clear(self,
              popover : TrafficMaskingConfirmationPopover,
              _result : int = 0,
              ) -> None:
        """Release the active traffic-masking popover after it closes."""
        if self._confirmation_popover is popover:
            self._confirmation_popover = None
