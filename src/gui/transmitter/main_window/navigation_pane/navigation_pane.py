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

from collections.abc import Callable

from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.gui.common.widgets.buttons import IconButton
from src.gui.common.widgets.chrome import Panel
from src.gui.transmitter.main_window.navigation_pane.contact_list import ContactList, ProfileListWidget
from src.gui.transmitter.main_window.navigation_pane.system_windows import SystemLog


class NavigationPane(Panel):
    """Recipient navigation and special system window selector."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, accent_color_provider: Callable[[], str]) -> None:
        """Create the transmitter navigation pane."""
        super().__init__()
        self.setMinimumWidth(390)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        # Keep system navigation and creation actions in a compact fixed header.
        header = QWidget()
        header.setProperty('role', 'panelFill')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)
        self.header_layout = header_layout

        self.system_log_button = SystemLog()
        header_layout.addWidget(self.system_log_button)
        header_layout.addStretch(1)

        self.add_button = IconButton('+', 'Add')
        self.add_button.setProperty('contactHeaderAction', 'true')
        header_layout.addWidget(self.add_button)
        layout.addWidget(header)

        # Profiles and conversations share the remaining vertical space side by side.
        profile_contact_box = QWidget()
        profile_contact_box.setProperty('role', 'profileContactBox')
        profile_contact_layout = QHBoxLayout(profile_contact_box)
        profile_contact_layout.setContentsMargins(0, 0, 0, 0)
        profile_contact_layout.setSpacing(8)

        # The narrow profile column switches Source identities.
        profile_box = QWidget()
        profile_box.setProperty('role', 'profileListOuterBox')
        profile_layout = QVBoxLayout(profile_box)
        profile_layout.setContentsMargins(0, 0, 0, 0)
        profile_layout.setSpacing(8)
        self.profile_label = QLabel('Profiles')
        self.profile_label.setProperty('role', 'navigationSectionLabel')
        profile_layout.addWidget(self.profile_label)
        self.profiles = ProfileListWidget(accent_color_provider)
        profile_layout.addWidget(self.profiles, stretch=1)
        profile_contact_layout.addWidget(profile_box)

        # The wider conversation column selects contacts, groups, and draft rows.
        contact_box = QWidget()
        contact_box.setProperty('role', 'contactListOuterBox')
        contact_layout = QVBoxLayout(contact_box)
        contact_layout.setContentsMargins(0, 0, 0, 0)
        contact_layout.setSpacing(8)

        self.contact_label = QLabel('Conversations')
        self.contact_label.setProperty('role', 'navigationSectionLabel')
        contact_layout.addWidget(self.contact_label)

        self.contacts = ContactList(accent_color_provider)
        contact_layout.addWidget(self.contacts,       stretch=1)
        profile_contact_layout.addWidget(contact_box, stretch=1)
        layout.addWidget(profile_contact_box,         stretch=1)
