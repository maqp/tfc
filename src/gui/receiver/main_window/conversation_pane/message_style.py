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

from typing import Optional as O, TYPE_CHECKING

from src.gui.common.theme.colors import accent_palette, contrast_color, grayscale_contrast_color
from src.gui.common.theme.qss import scrollbar_qss
from src.gui.receiver.common import DEFAULT_MESSAGE_TEXT_CONTRAST, MESSAGE_TEXT_BACKGROUND_GRAY

if TYPE_CHECKING:
    from src.gui.common.widgets.dialogs import AboutPopover
    from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
    from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.printed_psk_import_view import ReceiverPrintedPSKImportView
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
    from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList, ReceiverProfileList


class ReceiverMessageStyleMixin:
    """Message text contrast and accent-color styling."""

    _backend                         : O['ReceiverBackend']
    _conversation_state              : 'ReceiverConversationState'
    _profiles                        : 'ReceiverProfileList'
    _conversations                   : 'ReceiverConversationList'
    _printed_psk_import              : 'ReceiverPrintedPSKImportView'
    _messages                        : 'EphemeralMsgLog'
    _about_popover                   : O['AboutPopover']
    _accent_color                    : str
    _applied_message_style_signature : O[tuple[int, str]] = None

    if TYPE_CHECKING:
        def _render_active_conversation(self,
                                        *,
                                        preserve_scroll         : bool = False,
                                        auto_scroll_near_bottom : bool = False,
                                        ) -> None: ...

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _message_text_contrast(self) -> int:
        """Return the saved transcript contrast."""
        if self._backend is None:
            return DEFAULT_MESSAGE_TEXT_CONTRAST

        return int(self._backend.settings.message_text_contrast)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _message_text_color(self) -> str:
        """Return the current transcript text color."""
        return grayscale_contrast_color(self._message_text_contrast(), MESSAGE_TEXT_BACKGROUND_GRAY)

    def message_timestamp_color(self) -> str:
        """Return a muted timestamp color that remains legible over message bubbles."""
        return grayscale_contrast_color(min(self._message_text_contrast(), 50), MESSAGE_TEXT_BACKGROUND_GRAY)

    def message_bubble_text_color(self, background: str) -> str:
        """Return message text contrast relative to its actual bubble background."""
        return contrast_color(self._message_text_contrast(), background)

    def message_bubble_timestamp_color(self, background: str) -> str:
        """Return capped metadata contrast relative to its actual bubble background."""
        return contrast_color(min(self._message_text_contrast(), 50), background)

    def _message_selection_text_color(self) -> str:
        """Return selected transcript text color with the same contrast over accent."""
        return contrast_color(self._message_text_contrast(), self._accent_color)

    def message_html(self, html_fragment: str) -> str:
        """Wrap transcript HTML with the current contrast color."""
        return f'<div style="color:{self._message_text_color()};">{html_fragment}</div>'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active GUI accent color to transcript-local styling."""
        # Apply the replicated accent to every Receiver surface that renders it locally.
        self._accent_color = accent_palette(accent_color)[0]
        self._profiles.set_accent_color(self._accent_color)
        self._conversations.set_accent_color(self._accent_color)
        self.apply_message_text_contrast()
        self._printed_psk_import.set_accent_color(self._accent_color)
        if self._about_popover is not None:
            self._about_popover.set_accent_color(self._accent_color)

    def apply_message_text_contrast(self) -> None:
        """Apply saved text contrast to the transcript widget."""
        contrast = self._message_text_contrast()
        style_signature = (contrast, self._accent_color)
        previous_signature = self._applied_message_style_signature
        if previous_signature == style_signature:
            return

        self._applied_message_style_signature = style_signature
        self._messages.set_emoji_contrast(contrast)

        # Restyle transcript text, selection, and scrollbar as one coherent palette.
        color = self._message_text_color()
        selection_color = self._message_selection_text_color()
        accent, _accent_highlight, _accent_muted = accent_palette(self._accent_color)
        self._messages.setStyleSheet(f'''
            QTextEdit {{
                color: {color};
                selection-background-color: {accent};
                selection-color: {selection_color};
            }}
            {scrollbar_qss('QTextEdit', self._accent_color)}
        ''')
        if (previous_signature is not None
                and self._backend is not None
                and self._conversation_state.active_uid is not None):
            self._render_active_conversation(preserve_scroll=True)
