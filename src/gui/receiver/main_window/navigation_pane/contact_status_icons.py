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
from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon

from src.gui.receiver.backend_and_state.event_models import ReceiverContactStatusEvent

if TYPE_CHECKING:
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList


class ContactStatusMixin:
    """Applies contact online/offline events to visible rows."""

    _conversation_state : 'ReceiverConversationState'
    _conversations      : 'ReceiverConversationList'
    _offline_icon       : QIcon
    _online_icon        : QIcon

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def add_contact_status_events(self, events: list[ReceiverContactStatusEvent]) -> None:
        """Apply Receiver contact online/offline events."""
        if not events:
            return

        for event in events:
            if event.timestamp <= self._conversation_state.contact_status_ts_by_uid.get(event.uid, datetime.min):
                continue

            self._conversation_state.contact_status_ts_by_uid[event.uid] = event.timestamp
            self._conversation_state.contact_online_by_uid[event.uid]    = event.is_online

        self._refresh_contact_status_icons()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _refresh_contact_status_icons(self) -> None:
        """Refresh contact online/offline icons for visible contact rows."""
        for row in range(self._conversations.count()):
            item = self._conversations.item(row)
            uid = str(item.data(Qt.ItemDataRole.UserRole))
            conversation = self._conversation_state.conversations_by_uid.get(uid)
            if conversation is None or conversation.kind != 'contact':
                continue

            item.setIcon(self._contact_status_icon(uid))

    def _contact_status_icon(self, uid: str) -> QIcon:
        """Return the online/offline icon for a contact UID."""
        contact_online = self._conversation_state.contact_online_by_uid.get(uid, False)
        return self._online_icon if contact_online else self._offline_icon
