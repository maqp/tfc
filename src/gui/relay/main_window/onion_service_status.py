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

from typing import cast, Optional as O

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayProfile
from src.backend.relay.gui_events import onion_service_setup_status
from src.gui.common.theme.colors import ACCENT, accent_palette, BG_1_PANEL, DISABLED_BACKGROUND, TEXT_MUTED, TEXT_NORMAL, WHITE
from src.gui.common.widgets.buttons import PrimaryButton
from src.gui.common.widgets.chrome import PageHeader
from src.gui.common.widgets.confirmation import ConfirmationCodeLabel
from src.gui.common.widgets.popover import PopoverBase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def setup_status_parts(message: str) -> tuple[int, str]:
    """Split a Relay setup status into progress percentage and description."""
    if not message:
        return 0, 'Waiting for Onion Service status'

    if '%' not in message:
        percent = 100 if 'already running' in message.lower() else 0
        return percent, message

    before_percent, after_percent = message.split('%', 1)
    try:
        percent = int(before_percent.split()[-1])
    except (IndexError, ValueError):
        percent = 0

    description = after_percent.lstrip(' -') or message
    return percent, description


def setup_status_percent(message: str) -> O[int]:
    """Return setup percentage from Relay status text when present."""
    percent, _description = setup_status_parts(message)
    if percent == 0 and '%' not in message:
        return None
    return percent


def popover_onion_service_status(status: str, profiles: tuple[RelayProfile, ...]) -> str:
    """Summarize a fully online profile set without exposing one arbitrary profile."""
    casefolded_status = status.casefold()
    is_online_profile_status = (casefolded_status.startswith('profile u:')
                                and 'online' in casefolded_status
                                and 'offline' not in casefolded_status)
    if (profiles
            and is_online_profile_status
            and all(profile.online for profile in profiles)):
        return onion_service_setup_status(100, len(profiles))
    return status


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class OnionServiceStatusDialog(PopoverBase):
    """Show Onion Service progress, confirmation, and reconnect controls."""

    reconnect_requested = Signal()

    def __init__(self,
                 parent       : QWidget,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create the Onion Service status overlay."""
        super().__init__(parent, title='Relay Setup Status', arrow_tip_x=0)

        self._progress          : QProgressBar
        self._status_label      : QLabel
        self._code_title        : QLabel
        self._confirmation_code : ConfirmationCodeLabel
        self._reconnect_button  : PrimaryButton

        self.setMinimumWidth(580)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 22, 22, 22)
        layout.setSpacing(14)

        self._create_status_content      (layout)
        self._create_confirmation_content(layout)
        self._create_actions             (layout)

        self.set_accent_color(accent_color)
        self.update_status('', '')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_status_content(self, layout: QVBoxLayout) -> None:
        """Create the setup-progress heading, bar, and description."""
        # Present shared Tor setup progress before profile-specific confirmation.
        layout.addWidget(PageHeader('Relay Setup Status'))

        self._progress = QProgressBar()
        self._progress.setProperty('role', 'onionStatus')
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.setFormat('%p%')
        layout.addWidget(self._progress)

        self._status_label = QLabel('')
        self._status_label.setObjectName('pageSubtitle')
        self._status_label.setTextFormat(Qt.TextFormat.PlainText)
        self._status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status_label.setWordWrap(False)
        layout.addWidget(self._status_label)

    def _create_confirmation_content(self, layout: QVBoxLayout) -> None:
        """Create the confirmation code fields hidden until setup completes."""
        # Keep the explanatory label and code synchronized as one optional block.
        self._code_title = QLabel('Confirmation Code (to Transmitter)')
        self._code_title.setObjectName('mutedLabel')
        self._code_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._code_title.setVisible(False)
        layout.addWidget(self._code_title)

        self._confirmation_code = ConfirmationCodeLabel(color=TEXT_NORMAL)
        self._confirmation_code.setTextFormat(Qt.TextFormat.PlainText)
        self._confirmation_code.setVisible(False)
        layout.addWidget(self._confirmation_code)

    def _create_actions(self, layout: QVBoxLayout) -> None:
        """Create reconnect and close actions centered below the status."""
        # Keep both actions visually balanced around the center of the popover.
        actions = QWidget()
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 0, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)

        self._reconnect_button = PrimaryButton('Reconnect')
        self._reconnect_button.setObjectName('onionOverlayButton')
        self._reconnect_button.setMinimumWidth(120)
        self._reconnect_button.clicked.connect(self.reconnect_requested.emit)
        actions_layout.addWidget(self._reconnect_button)

        close_button = PrimaryButton('Close')
        close_button.setObjectName('onionOverlayButton')
        close_button.setMinimumWidth(120)
        close_button.clicked.connect(self.reject)
        actions_layout.addWidget(close_button)
        actions_layout.addStretch(1)
        layout.addWidget(actions)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to the Onion Service status overlay."""
        accent, accent_highlight, _accent_muted = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QWidget {{
                background: transparent;
            }}
            QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#pageSubtitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#mutedLabel {{
                background: transparent;
                color: {TEXT_MUTED};
            }}
            QProgressBar[role="onionStatus"] {{
                background: {BG_1_PANEL};
                color: {WHITE};
                border: 0;
                border-radius: 5px;
                text-align: center;
            }}
            QProgressBar[role="onionStatus"]::chunk {{
                background: __ONION_ACCENT__;
                border-radius: 5px;
            }}
            QPushButton#onionOverlayButton {{
                background: {DISABLED_BACKGROUND};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QPushButton#onionOverlayButton:hover {{
                background: __ONION_ACCENT__;
                color: {WHITE};
            }}
            QPushButton#onionOverlayButton:pressed {{
                background: __ONION_ACCENT_HIGHLIGHT__;
                color: {WHITE};
            }}
        '''.replace('__ONION_ACCENT_HIGHLIGHT__', accent_highlight)
           .replace('__ONION_ACCENT__', accent))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_reconnect_all(self, reconnects_all: bool) -> None:
        """Label the shared-Tor blast radius explicitly when many profiles exist."""
        self._reconnect_button.setText('Reconnect All' if reconnects_all else 'Reconnect')
        self._reconnect_button.setToolTip(
            'Restarts shared Tor and republishes every online profile.' if reconnects_all else '')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def update_status(self,
                      status            : str,
                      confirmation_code : str
                      ) -> bool:
        """Update the displayed Onion Service setup state."""
        # Setup packet receipt and Onion Service publication complete independently.
        percent, description = setup_status_parts(status)
        if percent == 100:
            description = 'All Onion Services are now running'
        self._progress.setValue(percent)
        self._status_label.setText(description)

        # Resize the anchored popover only when the optional code block changes.
        show_confirmation_code = bool(confirmation_code)
        layout_changed = (not self._confirmation_code.isHidden()) != show_confirmation_code
        self._code_title.setVisible(show_confirmation_code)
        self._confirmation_code.setText(confirmation_code if show_confirmation_code else '')
        self._confirmation_code.setVisible(show_confirmation_code)
        if layout_changed:
            # Construction always installs the status layout.
            cast(QVBoxLayout, self.layout()).invalidate()
            self.updateGeometry()

        return layout_changed
