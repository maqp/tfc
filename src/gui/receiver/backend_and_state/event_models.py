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

from dataclasses import dataclass
from datetime import datetime
from typing import Optional as O

from src.common.statics import FieldLength
from src.gui.receiver.backend_and_state.display_models import MessageDisplay


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class ReceiverConversationEvent:
    """Live Receiver conversation event emitted by the output process."""
    uid     : str
    message : MessageDisplay


@dataclass(frozen=True, slots=True)
class ReceiverHistoryLoadEvent:
    """Message-history load request emitted by the Receiver output process."""
    uid         : str
    msg_to_load : int
    since       : O[int] = None


@dataclass(frozen=True, slots=True)
class ReceiverMessageSearchEvent:
    """Authenticated conversation search requested through an encrypted command."""
    uid             : str
    query           : str
    include_history : bool


@dataclass(frozen=True, slots=True)
class ReceiverEmptyLogEvent:
    """Empty Receiver history/export result produced by an encrypted command."""
    uid    : str
    export : bool


@dataclass(frozen=True, slots=True)
class ReceiverContactStatusEvent:
    """Contact online/offline event emitted by Relay Program."""
    timestamp : datetime
    uid       : str
    is_online : bool


@dataclass(frozen=True, slots=True)
class ReceiverProfileStatusEvent:
    """Untrusted Relay observation for one replicated profile."""
    timestamp   : datetime
    address     : str
    is_online   : bool
    generation  : int
    reason_code : int


@dataclass(frozen=True, slots=True)
class ReceiverWhoisGroupMemberEvent:
    """Resolved nickname for a group-member address requested by Relay GUI."""
    timestamp : datetime
    address   : str
    nick      : str

    @property
    def message(self) -> str:
        """Return notification text for the Receiver GUI."""
        return f'Addr: {self.address[:FieldLength.ONION_ADDRESS_TRUNC]}\nNick: {self.nick}'


@dataclass(frozen=True, slots=True)
class ReceiverWhoisGroupIDEvent:
    """Group-name lookup result, with None for a missing profile-owned group."""
    timestamp  : datetime
    group_id   : str
    group_name : O[str]

    @property
    def message(self) -> str:
        """Return the group-name notification text for the Receiver GUI."""
        if self.group_name is None:
            return f'No group with ID {self.group_id}'
        return f'Group ID: {self.group_id}\nGroup name: {self.group_name}'
