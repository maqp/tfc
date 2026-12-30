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

from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.gui.common.widgets.chrome import Panel
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList, ReceiverProfileList
from src.gui.receiver.main_window.navigation_pane.system_windows import SystemLogIndicator


class ReceiverNavigationPane(Panel):
    """System-window indicators and passive conversation list."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the Receiver navigation pane."""
        super().__init__()
        self.setMinimumWidth(390)

        # Declare the controls updated by ReceiverMainWindow and layout tests.
        self.system_log_indicator : SystemLogIndicator
        self.profile_label        : QLabel
        self.profile_list         : ReceiverProfileList
        self.contact_label        : QLabel
        self.conversation_list    : ReceiverConversationList

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        self._create_system_window_row(layout)
        self._create_profile_conversation_lists(layout)

    def _create_system_window_row(self, layout: QVBoxLayout) -> None:
        """Create the indicator for the Source-selected System Log."""
        indicators = QWidget()
        indicators.setProperty('role', 'panelFill')
        indicators_layout = QHBoxLayout(indicators)
        indicators_layout.setContentsMargins(0, 0, 0, 0)
        indicators_layout.setSpacing(8)

        self.system_log_indicator = SystemLogIndicator()
        indicators_layout.addWidget(self.system_log_indicator)
        indicators_layout.addStretch(1)
        layout.addWidget(indicators)

    def _create_profile_conversation_lists(self, layout: QVBoxLayout) -> None:
        """Create adjacent passive lists for profiles and conversations."""
        profile_contact_box = QWidget()
        profile_contact_box.setProperty('role', 'profileContactBox')
        profile_contact_layout = QHBoxLayout(profile_contact_box)
        profile_contact_layout.setContentsMargins(0, 0, 0, 0)
        profile_contact_layout.setSpacing(8)

        profile_box = QWidget()
        profile_box.setProperty('role', 'profileListOuterBox')
        profile_layout = QVBoxLayout(profile_box)
        profile_layout.setContentsMargins(0, 0, 0, 0)
        profile_layout.setSpacing(8)
        self.profile_label = QLabel('Profiles')
        self.profile_label.setProperty('role', 'navigationSectionLabel')
        profile_layout.addWidget(self.profile_label)
        self.profile_list = ReceiverProfileList()
        profile_layout.addWidget(self.profile_list, stretch=1)
        profile_contact_layout.addWidget(profile_box)

        contact_box = QWidget()
        contact_box.setProperty('role', 'contactListOuterBox')
        contact_layout = QVBoxLayout(contact_box)
        contact_layout.setContentsMargins(0, 0, 0, 0)
        contact_layout.setSpacing(8)

        self.contact_label = QLabel('Conversations')
        self.contact_label.setProperty('role', 'navigationSectionLabel')
        contact_layout.addWidget(self.contact_label)

        self.conversation_list = ReceiverConversationList()
        contact_layout.addWidget(self.conversation_list, stretch=1)
        profile_contact_layout.addWidget(contact_box, stretch=1)
        layout.addWidget(profile_contact_box, stretch=1)
