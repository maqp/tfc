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

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional as O

from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, FileReceptionDisplay, FileTransferDisplay, MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(slots=True)
class ReceiverConversationState:
    """Active selection, live messages, history loads, unread counts, and file-transfer snapshot state."""
    conversations_by_uid             : dict[str, ConversationDisplay]  = field(default_factory=dict)
    active_uid                       : O[str]                          = SYSTEM_LOG_UID
    rendered_messages                : list[MessageDisplay]            = field(default_factory=list)
    rendered_transcript_html         : O[str]                          = None
    system_log_messages              : list[MessageDisplay]            = field(default_factory=list)
    pending_files                    : list[PendingFileNotice]         = field(default_factory=list)
    file_transfers                   : list[FileTransferDisplay]       = field(default_factory=list)
    multicast_file_receptions        : dict[str, FileReceptionDisplay] = field(default_factory=dict)
    live_messages_by_uid             : dict[str, list[MessageDisplay]] = field(default_factory=dict)
    history_load_count_by_uid        : dict[str, int]                  = field(default_factory=dict)
    history_load_since_by_uid        : dict[str, int]                  = field(default_factory=dict)
    pending_history_notice_uids      : set[str]                        = field(default_factory=set)
    confirmation_code_by_uid         : dict[str, MessageDisplay]       = field(default_factory=dict)
    unread_by_uid                    : dict[str, int]                  = field(default_factory=dict)
    scroll_by_uid                    : dict[str, int]                  = field(default_factory=dict)
    contact_online_by_uid            : dict[str, bool]                 = field(default_factory=dict)
    contact_status_ts_by_uid         : dict[str, datetime]             = field(default_factory=dict)
    preserve_selection_render_scroll : bool                            = False
