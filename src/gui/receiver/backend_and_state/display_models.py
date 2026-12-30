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
from typing import Literal, Optional as O, TypeAlias

from src.common.entities.message_revision import MessageRevision
from src.common.statics import KexType, SECURITY_THREAT_PREFIX
from src.common.types_custom import BytesMessageID, IntOrderNo, IntOrderNoPinned
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_DANGER


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

ConversationKind: TypeAlias = Literal['contact', 'group']


@dataclass(frozen=True, slots=True)
class ConversationDisplay:
    """Contact or group row shown in the Receiver GUI."""
    uid                  : str
    name                 : str
    kind                 : ConversationKind
    detail               : str
    show_unread_counter  : bool
    identifier           : str              = ''
    profile_pub_key      : str              = ''
    uses_psk             : bool             = False
    psk_available        : bool             = False
    kex_type             : KexType          = KexType.HYBRID
    order_no             : IntOrderNo       = IntOrderNo(0)
    order_no_pinned      : IntOrderNoPinned = IntOrderNoPinned(0)
    is_blocked           : bool             = False
    show_message_preview : bool             = False


@dataclass(frozen=True, slots=True)
class ReceiverProfileDisplay:
    """Trusted replicated profile row shown by Receiver navigation."""
    profile_pub_key   : str
    name              : str
    onion_address     : str
    truncated_address : str
    active            : bool
    observed_online   : O[bool]
    unread_count      : int = 0
    order_no_pinned   : IntOrderNoPinned = IntOrderNoPinned(0)


@dataclass(frozen=True, slots=True)
class MessageDisplay:
    """Message row shown in the Receiver GUI ephemeral message log."""
    timestamp        : datetime
    sender           : str
    content          : str
    whisper          : bool
    system           : bool
    event            : bool
    is_from_user     : bool                        = False
    file_name        : O[str]                      = None
    file_size        : O[str]                      = None
    file_path        : O[str]                      = None
    delete_at        : int                         = 0
    message_id       : BytesMessageID              = BytesMessageID(b'')
    revisions        : tuple[MessageRevision, ...] = ()
    group_membership : bool                        = False

    @property
    def system_alert_color(self) -> O[str]:
        """Return the shared log and notification color for a system warning or error."""
        if not self.system:
            return None
        if self.content.startswith(('Error:', 'Error!', 'Critical:', 'Danger!')):
            return TEXT_DANGER
        if self.content.startswith((SECURITY_THREAT_PREFIX, 'Warning:', 'Warning!', 'Alert!')):
            return TEXT_CAUTION
        return None


@dataclass(frozen=True, slots=True)
class FileTransferDisplay:
    """Traffic-masked file-transfer status row shown in the Receiver GUI."""
    file_name : str
    size      : str
    sender    : str
    complete  : str
    percent   : float
    uid       : str


@dataclass(frozen=True, slots=True)
class FileReceptionDisplay:
    """One in-progress file reception shown inside a contact conversation."""
    transfer_id : str
    uid         : str
    sender      : str
    file_name   : str
    size        : str
    percent     : float
    current     : int
    total       : int
    timestamp   : O[datetime] = None
    source      : str         = 'multicast'
