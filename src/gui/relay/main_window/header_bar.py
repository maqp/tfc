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
from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from src.gui.common.packet_tracking.page import RELAY_PACKETS_TITLE
from src.gui.common.widgets.buttons import IconButton
from src.gui.common.widgets.chrome import ProgramTitleHeader
from src.gui.common.widgets.icons import diode_icon, ONION_LOGO_PATH


class RelayConnectionButton(IconButton):
    """Opens Relay packet tracking and displays blocked-packet warnings."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the initially disabled packet-tracking button."""
        super().__init__('', RELAY_PACKETS_TITLE, icon=diode_icon())
        self.setEnabled(False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def enable_packet_tracking(self) -> None:
        """Enable packet tracking after the Relay backend starts."""
        self.setEnabled(True)

    def set_packet_warning(self, active: bool, blink_on: bool = False) -> None:
        """Apply the caution state for blocked Relay packet processing."""
        self.setProperty('packetWarning',      'true' if active else 'false')
        self.setProperty('packetWarningBlink', 'true' if active and blink_on else 'false')
        self.style().unpolish(self)
        self.style().polish(self)
        self.update()


class HeaderBar(QWidget):
    """Relay program identity and global runtime actions."""

    about_requested        = Signal()
    onion_status_requested = Signal()
    connection_requested   = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the always-visible Relay header."""
        super().__init__()

        # Place program identity at the leading edge of the global action row.
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self.about_relay         = ProgramTitleHeader('Relay', self.about_requested.emit)
        self.logo_label : QLabel = self.about_relay.logo_label
        layout.addWidget(self.about_relay)
        layout.addStretch(1)

        # Emit intent from header controls without owning their workflows.
        self.onion_status_button = IconButton('', 'Onion Service', ONION_LOGO_PATH)
        self.onion_status_button.clicked.connect(self.onion_status_requested.emit)
        layout.addWidget(self.onion_status_button)

        self.connection_button: RelayConnectionButton = RelayConnectionButton()
        self.connection_button.clicked.connect(self.connection_requested.emit)
        layout.addWidget(self.connection_button)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def enable_packet_tracking(self) -> None:
        """Enable the connection button after backend activation."""
        self.connection_button.enable_packet_tracking()

    def set_packet_warning(self, active: bool, blink_on: bool = False) -> None:
        """Update the connection button's blocked-packet warning state."""
        self.connection_button.set_packet_warning(active, blink_on)
