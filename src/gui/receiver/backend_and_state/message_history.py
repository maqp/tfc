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

from src.backend.receiver.payload_buffer import PayloadBuffer
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.types_custom import IntMsgToLoad
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.backend_and_state.window_state import Message, ReceiverWindowMessage, RxWindow, SystemMessage

if TYPE_CHECKING:
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_logs import MessageLog
    from src.database.db_settings import Settings


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverMessageHistoryLoader:
    """Stored message-history loading and display conversion."""
    settings     : 'Settings'
    contact_list : 'ContactList'
    group_list   : 'GroupList'
    message_log  : 'MessageLog'

    def load_message_history(self,
                             conversation_uid : str,
                             msg_to_load      : int = 0,
                             *,
                             since            : O[int] = None,
                             ) -> list[MessageDisplay]:
        """Return stored Receiver message history for a contact or group."""
        # Recreate the requested window against the backend's current database state.
        window_uid = WindowUID(bytes.fromhex(conversation_uid))
        window     = RxWindow(self.settings,
                              self.contact_list,
                              self.group_list,
                              PayloadBuffer(),
                              window_uid)
        selection = window.message_log_selection

        # Treat missing or inaccessible encrypted history as an empty GUI result.
        try:
            message_log, _conversation_start = self.message_log.collect_logs(self.contact_list,
                                                                             selection,
                                                                             IntMsgToLoad(msg_to_load),
                                                                             since=since)
        except (KeyError, SoftError):
            return []

        return [self._message_display(message) for message in message_log.values()]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _message_display(message: ReceiverWindowMessage) -> MessageDisplay:
        """Convert an RxWindow message object into GUI display data."""
        # System messages intentionally expose no contact or file metadata.
        if isinstance(message, SystemMessage):
            return MessageDisplay(timestamp = message.timestamp,
                                  sender    = 'System',
                                  content   = message.msg_content,
                                  whisper   = False,
                                  system    = True,
                                  event     = False)

        # Contact and group messages carry an explicit authenticated author.
        sender = ReceiverMessageHistoryLoader._message_sender(message)
        if message.is_whispered and not message.is_event_msg:
            sender = f'{sender} (whisper)'

        return MessageDisplay(timestamp    = message.timestamp,
                              sender       = sender,
                              content      = message.msg_content,
                              whisper      = bool(message.is_whispered),
                              system       = False,
                              event        = message.is_event_msg,
                              is_from_user = message.is_from_user,
                              file_name    = message.file_name,
                              file_size    = message.file_size,
                              file_path    = message.file_path,
                              delete_at    = message.delete_at,
                              message_id   = message.message_id,
                              revisions    = message.revisions)

    @staticmethod
    def _message_sender(message: Message) -> str:
        """Return the Receiver GUI sender label for one contact or group message."""
        if message.is_event_msg:
            return 'Event'
        if message.is_from_user:
            return 'You'
        return message.contact.nick.value
