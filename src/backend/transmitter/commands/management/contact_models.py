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

from src.backend.transmitter.key_exchanges.fingerprint_display import format_fingerprint
from src.backend.transmitter.key_exchanges.key_trust_level import (
    KEX_STATUS_DISPLAY_NAMES,
    KEX_STATUS_TO_TRUST_LEVEL,
    PSK_COMPLETE_KEX_STATUSES,
    PUB_KEY_AUTH_KEX_STATUSES,
    TrustLevel,
)
from src.common.entities.contact import Contact
from src.common.statics import FileReceptionMode, KexStatus, KexType
from src.common.types_custom import IntSelfDestructMsgTimer, IntOrderNo, IntOrderNoPinned
from src.common.utils.encoding import b10encode


@dataclass(frozen=True, slots=True)
class ContactDisplay:
    """Presentation-neutral summary of one Transmitter contact."""

    nick                      : str
    address                   : str
    kex_status                : KexStatus
    trust_level               : TrustLevel
    trust_label               : str
    user_fingerprint          : str
    contact_fingerprint       : str
    user_fingerprint_value    : int
    contact_fingerprint_value : int
    fingerprints_visible      : bool
    log_messages              : bool
    file_reception            : FileReceptionMode
    notifications             : bool
    uses_psk                  : bool                    = False
    psk_available             : bool                    = False
    can_be_group_member       : bool                    = False
    self_destruct_msg_timer   : IntSelfDestructMsgTimer = IntSelfDestructMsgTimer(0)
    order_no                  : IntOrderNo              = IntOrderNo(0)
    order_no_pinned           : IntOrderNoPinned        = IntOrderNoPinned(0)
    is_blocked                : bool                    = False
    show_message_preview      : bool                    = False
    respect_whisper_msg       : bool                    = True
    respect_self_destruct_msg : bool                    = True
    respect_msg_del_req       : bool                    = True
    kex_type                  : KexType                 = KexType.HYBRID


def contact_display_from_contact(contact: Contact) -> ContactDisplay:
    """Build an immutable summary of the stored contact."""
    fingerprints_visible = contact.kex_status in PUB_KEY_AUTH_KEX_STATUSES
    uses_psk             = contact.uses_psk()
    trust_level          = KEX_STATUS_TO_TRUST_LEVEL.get(contact.kex_status, TrustLevel.COMPROMISED)

    return ContactDisplay(
        nick                      = contact.nick.value,
        address                   = contact.onion_address,
        kex_status                = contact.kex_status,
        kex_type                  = contact.kex_type,
        trust_level               = trust_level,
        trust_label               = KEX_STATUS_DISPLAY_NAMES[contact.kex_status],
        user_fingerprint          = (format_fingerprint(contact.tx_fingerprint) if fingerprints_visible else ''),
        contact_fingerprint       = (format_fingerprint(contact.rx_fingerprint) if fingerprints_visible else ''),
        user_fingerprint_value    = (int(b10encode(contact.tx_fingerprint))     if fingerprints_visible else 0),
        contact_fingerprint_value = (int(b10encode(contact.rx_fingerprint))     if fingerprints_visible else 0),
        fingerprints_visible      = fingerprints_visible,
        log_messages              = bool(contact.log_messages),
        file_reception            = contact.file_reception,
        notifications             = bool(contact.notifications),
        show_message_preview      = bool(contact.show_message_preview),
        is_blocked                = bool(contact.is_blocked),
        respect_whisper_msg       = bool(contact.respect_whisper_msg),
        respect_self_destruct_msg = bool(contact.respect_self_destruct_msg),
        respect_msg_del_req       = bool(contact.respect_msg_del_req),
        self_destruct_msg_timer   = contact.self_destruct_msg_timer,
        order_no                  = contact.order_no,
        order_no_pinned           = contact.order_no_pinned,
        uses_psk                  = uses_psk,
        psk_available             = contact.kex_status in PSK_COMPLETE_KEX_STATUSES,
        can_be_group_member       = contact.can_be_group_member)
