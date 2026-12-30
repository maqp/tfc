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

from src.gui.common.packet_tracking.page import TRANSMITTER_PACKETS_TITLE
from src.gui.common.widgets.buttons import IconButton
from src.gui.common.widgets.chrome import ProgramTitleHeader
from src.gui.common.widgets.icons import diode_icon, LOCK_ICON_PATH


class HeaderBar(QWidget):
    """Header container for program identity and global actions."""

    about_requested      = Signal()
    lock_requested       = Signal()
    connection_requested = Signal()
    menu_requested       = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Presentation and action connections                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the always-visible transmitter header."""
        super().__init__()

        # Keep the program identity separate from the global action cluster.
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self.about_transmitter = ProgramTitleHeader('Transmitter', self.about_requested.emit)
        self.logo_label = self.about_transmitter.logo_label
        layout.addWidget(self.about_transmitter)
        layout.addStretch(1)

        # Let the main window handle the requested actions.
        self.lock_button = IconButton('', 'Lock', LOCK_ICON_PATH)
        self.lock_button.clicked.connect(self.lock_requested.emit)
        layout.addWidget(self.lock_button)

        self.connection_button = IconButton('', TRANSMITTER_PACKETS_TITLE, icon=diode_icon())
        self.connection_button.clicked.connect(self.connection_requested.emit)
        layout.addWidget(self.connection_button)

        self.menu_button = IconButton('☰', 'Transmitter menu')
        self.menu_button.clicked.connect(self.menu_requested.emit)
        layout.addWidget(self.menu_button)
