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

from datetime import datetime
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtWidgets import QLabel

from src.gui.common.theme.colors import TEXT_DANGER
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay, MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_TITLE, SYSTEM_LOG_UID

if TYPE_CHECKING:
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.managed_notice import ManagedNoticeLabel


class ReceiverSystemLogViewMixin:
    """Appends and renders GUI-local and worker-emitted system events."""

    _conversation_state : 'ReceiverConversationState'
    _conversation_title : 'ManagedNoticeLabel'
    _conversation_meta  : QLabel

    if TYPE_CHECKING:
        def _update_special_window_indicators(self) -> None: ...
        def _close_psk_import_popover(self) -> None: ...
        def _close_printed_psk_import_view(self) -> None: ...
        def _render_messages(self,
                             messages                : list[MessageDisplay],
                             *,
                             file_receptions         : O[list[FileReceptionDisplay]] = None,
                             preserve_scroll         : bool = False,
                             auto_scroll_near_bottom : bool = False,
                             ) -> None: ...
        def _set_messages_html(self,
                               html_fragment           : str,
                               *,
                               preserve_scroll         : bool = False,
                               auto_scroll_near_bottom : bool = False,
                               ) -> None: ...

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def add_local_system_message(self, message: str) -> None:
        """Append a Receiver GUI-local system message."""
        self.add_system_events([
            MessageDisplay(timestamp = datetime.now(),
                           sender    = 'System',
                           content   = message,
                           whisper   = False,
                           system    = True,
                           event     = False)
        ])

    def add_system_events(self, events: list[MessageDisplay]) -> None:
        """Append Receiver system events and refresh System Log when active."""
        if not events:
            return

        self._conversation_state.system_log_messages.extend(events)
        window      = cast('ReceiverMainWindow', cast(object, self))
        log_visible = self._conversation_state.active_uid == SYSTEM_LOG_UID and window.isVisible()

        alert: O[tuple[str, str]] = None
        for event in events:
            color = event.system_alert_color
            if color is None:
                continue
            if not log_visible:
                window.system_log_indicator.add_unread_alert(color)
            if alert is None or color == TEXT_DANGER or alert[1] != TEXT_DANGER:
                alert = (event.content, color)

        if self._conversation_state.active_uid == SYSTEM_LOG_UID:
            self._render_system_log(preserve_scroll=True)
        if alert is not None:
            window.system_alert_requested.emit(*alert)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _render_system_log(self, *, preserve_scroll: bool = False) -> None:
        """Display System Log and close contact-specific import views."""
        window = cast('ReceiverMainWindow', cast(object, self))
        window.close_message_search()
        self._conversation_state.active_uid = SYSTEM_LOG_UID
        if window.isVisible():
            window.system_log_indicator.clear_unread_alerts()
        self._update_special_window_indicators()
        self._conversation_title.setText(SYSTEM_LOG_TITLE)
        self._conversation_title.set_managed_notice_enabled(False)
        self._close_psk_import_popover()
        self._close_printed_psk_import_view()
        self._conversation_meta.clear()
        self._conversation_meta.setVisible(False)

        if self._conversation_state.system_log_messages:
            self._render_messages(self._conversation_state.system_log_messages, preserve_scroll=preserve_scroll)
            return

        self._conversation_state.rendered_messages = []
        self._set_messages_html('System events will appear here.', preserve_scroll=preserve_scroll)
