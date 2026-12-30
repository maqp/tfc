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

from PySide6.QtCore import QPoint, QRectF, Qt
from PySide6.QtGui import QPainter, QPaintEvent, QPalette
from PySide6.QtWidgets import QApplication, QSplitter, QSplitterHandle, QVBoxLayout

from src.gui.common.widgets.chrome import Panel
from src.gui.transmitter.main_window.conversation_pane.conversation_header import ConversationHeader
from src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host import (
    EmbeddedWorkflowHeaderActions,
    EmbeddedWorkflowHost,
)
from src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
from src.gui.transmitter.main_window.conversation_pane.message_composer import COMPACT_COMPOSER_HEIGHT, MessageComposer


class ComposerResizeHandle(QSplitterHandle):
    """Reveal five accent dots while hovering over or dragging the composer divider."""

    def paintEvent(self, event: QPaintEvent) -> None:
        """Paint centered dots, using the light accent while the divider is held."""
        painter = QPainter(self)
        painter.fillRect(self.rect(), self.palette().color(QPalette.ColorRole.Window))
        if not self.underMouse() and self.mouseGrabber() is not self:
            return

        dragging = bool(QApplication.mouseButtons() & Qt.MouseButton.LeftButton)
        role     = QPalette.ColorRole.Highlight if dragging else QPalette.ColorRole.WindowText

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self.palette().color(role))
        for offset in range(-2, 3):
            painter.drawEllipse(QRectF(self.width() / 2 + offset * 6 - 1.5, self.height() / 2 - 1.5, 3, 3))


class ComposerSplitter(QSplitter):
    """Keep native composer resizing with a subtle accent-colored grip."""

    def createHandle(self) -> QSplitterHandle:
        """Create the hover-only grip using colors from the active theme."""
        handle = ComposerResizeHandle(self.orientation(), self)
        handle.setProperty('role', 'composerResizeHandle')
        return handle


class ConversationPane(Panel):
    """Container for selected conversation content."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Presentation and action connections                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 accent_color                   : str,
                 open_contact_details           : Callable[[],       None],
                 go_back_from_psk_disclaimer    : Callable[[],       None],
                 proceed_from_psk_disclaimer    : Callable[[],       None],
                 cancel_add_contact             : Callable[[],       None],
                 submit_add_contact             : Callable[[],       None],
                 cancel_group_form              : Callable[[],       None],
                 submit_group_form              : Callable[[],       None],
                 open_add_contact_help          : Callable[[],       None],
                 accept_key_exchange_public_key : Callable[[],       None],
                 open_key_exchange_help         : Callable[[],       None],
                 return_from_special_window     : Callable[[],       None],
                 activate_key_header_button     : Callable[[],       None],
                 toggle_traffic_masking         : Callable[[],       None],
                 send_message                   : Callable[[],       None],
                 send_whisper_message           : Callable[[],       None],
                 send_file                      : Callable[[],       None],
                 open_send_context_menu         : Callable[[QPoint], None],
                 update_send_button_style       : Callable[...,      None],
                 ) -> None:
        """Create the conversation pane widgets."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        # The header owns identity presentation and delegates workflow actions upward.
        self.header = ConversationHeader(
            accent_color,
            open_contact_details,
            go_back_from_psk_disclaimer,
            proceed_from_psk_disclaimer,
            cancel_add_contact,
            submit_add_contact,
            cancel_group_form,
            submit_group_form,
            open_add_contact_help,
            accept_key_exchange_public_key,
            open_key_exchange_help,
            return_from_special_window,
            activate_key_header_button,
            toggle_traffic_masking,
        )
        self.conversation_title            = self.header.conversation_title
        self.psk_disclaimer_go_back_button = self.header.psk_disclaimer_go_back_button
        self.psk_disclaimer_proceed_button = self.header.psk_disclaimer_proceed_button
        self.add_contact_cancel_button     = self.header.add_contact_cancel_button
        self.add_contact_ok_button         = self.header.add_contact_ok_button
        self.group_cancel_button           = self.header.group_cancel_button
        self.group_submit_button           = self.header.group_submit_button
        self.add_contact_help_button       = self.header.add_contact_help_button
        self.key_exchange_menu_button      = self.header.key_exchange_menu_button
        self.key_exchange_ok_button        = self.header.key_exchange_ok_button
        self.key_exchange_help_button      = self.header.key_exchange_help_button
        self.return_button                 = self.header.return_button
        self.verification_button           = self.header.verification_button
        self.traffic_masking_button        = self.header.traffic_masking_button
        self.conversation_meta             = self.header.conversation_meta
        layout.addWidget(self.header)

        # Header actions remain stable while the content stack swaps embedded workflows.
        self.embedded_workflow_header_actions = EmbeddedWorkflowHeaderActions(
            self.add_contact_cancel_button,
            self.add_contact_ok_button,
            self.add_contact_help_button,
            self.group_cancel_button,
            self.group_submit_button,
            self.psk_disclaimer_go_back_button,
            self.psk_disclaimer_proceed_button,
            self.key_exchange_ok_button,
            self.key_exchange_help_button,
            self.key_exchange_menu_button,
        )

        # Use the transcript as the stack default; feature workflows temporarily replace it.
        self.messages               = EphemeralMsgLog()
        self.messages_viewport      = self.messages.viewport()
        self.embedded_workflow_host = EmbeddedWorkflowHost(self.messages, self.embedded_workflow_header_actions)
        self.conversation_stack     = self.embedded_workflow_host.stack

        # Keep composer availability state-derived inside the adjustable conversation split.
        self.composer = MessageComposer(send_message,
                                        send_whisper_message,
                                        send_file,
                                        open_send_context_menu,
                                        update_send_button_style)

        self.message_input = self.composer.message_input
        self.file_button   = self.composer.file_button
        self.send_button   = self.composer.send_button

        self.composer_splitter = ComposerSplitter(Qt.Orientation.Vertical)
        self.composer_splitter.setProperty('role', 'panelFill')
        self.composer_splitter.setChildrenCollapsible(False)
        self.composer_splitter.setHandleWidth(12)
        self.composer_splitter.addWidget(self.conversation_stack)
        self.composer_splitter.addWidget(self.composer)
        self.composer_splitter.setStretchFactor(0, 1)
        self.composer_splitter.setStretchFactor(1, 0)
        self.composer_splitter.setSizes([600, COMPACT_COMPOSER_HEIGHT])
        self.composer_splitter.handle(1).setToolTip('Drag to resize the message box')
        layout.addWidget(self.composer_splitter, stretch=1)
