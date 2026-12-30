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

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QWidget

from src.gui.common.packet_tracking.page import RECEIVER_PACKETS_TITLE
from src.gui.common.widgets.buttons import IconButton
from src.gui.common.widgets.chrome import ProgramTitleHeader
from src.gui.common.widgets.icons import diode_icon, LOCK_ICON_PATH


class ReceiverConnection(IconButton):
    """Opens Receiver packet tracking."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the Receiver packet-tracking button."""
        super().__init__('', RECEIVER_PACKETS_TITLE, icon=diode_icon())
        self.setEnabled(False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def enable_packet_tracking(self) -> None:
        """Enable packet tracking once the Receiver backend is active."""
        self.setEnabled(True)

    def set_packet_warning(self, active: bool, blink_on: bool = False) -> None:
        """Set the caution blink state for blocked packet processing."""
        self.setProperty('packetWarning', 'true'      if active              else 'false')
        self.setProperty('packetWarningBlink', 'true' if active and blink_on else 'false')
        self.style().unpolish(self)
        self.style().polish(self)
        self.update()


class HeaderBar(QWidget):
    """Header container for program identity and global actions."""

    about_requested      = Signal()
    lock_requested       = Signal()
    connection_requested = Signal()
    menu_requested       = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the Receiver main-window header."""
        super().__init__()

        # Place program identity at the leading edge of the global action row.
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self.about_receiver = ProgramTitleHeader('Receiver', self.about_requested.emit)
        self.logo_label     = self.about_receiver.logo_label
        layout.addWidget(self.about_receiver)
        layout.addStretch(1)

        # Expose lock, packet-tracking, and menu requests without owning their workflows.
        self.lock_button = IconButton('', 'Lock', LOCK_ICON_PATH)
        self.lock_button.clicked.connect(self.lock_requested.emit)
        layout.addWidget(self.lock_button)

        self.connection_button = ReceiverConnection()
        self.connection_button.clicked.connect(self.connection_requested.emit)
        layout.addWidget(self.connection_button)

        self.menu_button = IconButton('\u2630', 'Receiver menu')
        self.menu_button.clicked.connect(self.menu_requested.emit)
        layout.addWidget(self.menu_button)
