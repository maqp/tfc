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
from PySide6.QtWidgets import QHBoxLayout, QLabel, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget

from src.gui.common.widgets.chrome import Panel
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.printed_psk_import_view import ReceiverPrintedPSKImportView
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
from src.gui.receiver.main_window.managed_notice import ManagedNoticeLabel


class ReceiverConversationPane(Panel):
    """Container for title, metadata, and ephemeral message log."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the Receiver conversation pane."""
        super().__init__()

        # Declare the persistent controls shared with main-page rendering workflows.
        self.conversation_header : QWidget
        self.conversation_title  : ManagedNoticeLabel
        self.conversation_meta   : QLabel
        self.body_stack          : QStackedWidget
        self.messages            : EphemeralMsgLog
        self.printed_psk_import  : ReceiverPrintedPSKImportView

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        self._create_conversation_header(layout)
        self._create_conversation_views(layout)

    def _create_conversation_header(self, layout: QVBoxLayout) -> None:
        """Create the Source-controlled conversation title and identifier."""
        self.conversation_header = QWidget()
        self.conversation_header.setProperty('role', 'panelFill')
        conversation_header_layout = QHBoxLayout(self.conversation_header)
        conversation_header_layout.setContentsMargins(0, 0, 0, 0)
        conversation_header_layout.setSpacing(8)

        self.conversation_title = ManagedNoticeLabel('No contact selected')
        self.conversation_title.setTextFormat(Qt.TextFormat.PlainText)
        self.conversation_title.setObjectName('pageTitle')
        self.conversation_title.setProperty('role', 'panelFill')
        self.conversation_title.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        conversation_header_layout.addWidget(self.conversation_title)
        conversation_header_layout.addStretch(1)

        layout.addWidget(self.conversation_header)

        self.conversation_meta = QLabel('')
        self.conversation_meta.setTextFormat(Qt.TextFormat.PlainText)
        self.conversation_meta.setObjectName('mutedLabel')
        self.conversation_meta.setProperty('role', 'panelFill')
        self.conversation_meta.setVisible(False)
        layout.addWidget(self.conversation_meta)

    def _create_conversation_views(self, layout: QVBoxLayout) -> None:
        """Create the stacked transcript and contact PSK import views."""
        self.body_stack = QStackedWidget()
        self.body_stack.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self.messages = EphemeralMsgLog()
        self.messages.setReadOnly(True)
        self.messages.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.body_stack.addWidget(self.messages)

        self.printed_psk_import = ReceiverPrintedPSKImportView()
        self.body_stack.addWidget(self.printed_psk_import)

        layout.addWidget(self.body_stack, stretch=1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def show_messages(self) -> None:
        """Show the ephemeral message log."""
        self.body_stack.setCurrentWidget(self.messages)

    def show_printed_psk_import(self) -> None:
        """Show the printed PSK import view."""
        self.body_stack.setCurrentWidget(self.printed_psk_import)
