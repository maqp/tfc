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
from functools import partial
from typing import Optional as O, TypeAlias, TYPE_CHECKING

import nacl.exceptions

from src.common.crypto.pt_ct import (MessageAssemblyPacketContactCT, MessageHeaderContactCT,
                                     MessageAssemblyPacketUserCT,    MessageHeaderUserCT)
from src.common.entities.assembly_packet import (FileAssemblyPacketContact,    FileAssemblyPacketUser,
                                                 MessageAssemblyPacketContact, MessageAssemblyPacketUser)

from src.common.exceptions import SoftError, ValidationError
from src.common.statics import HashRatchet, SECURITY_THREAT_PREFIX
from src.datagrams.tx_rx.message import DatagramOutgoingMessage

if TYPE_CHECKING:
    from src.backend.receiver.messages.ratchet_catchup import RatchetCatchup
    from src.common.entities.contact import Contact
    from src.database.db_keys import KeyStore
    from src.datagrams.tx_rx.message import DatagramIncomingMessage
    from src.gui.receiver.backend_and_state.window_state import RxWindow, WindowList


CatchupAuthorization: TypeAlias = Callable[[int], O[Callable[[int], None]]]


def process_offset(offset            : int,
                   p_type            : str,
                   window            : O['RxWindow']           = None,
                   authorize_catchup : O[CatchupAuthorization] = None,
                   ) -> O[Callable[[int], None]]:
    """Check the authenticated offset and return an optional progress callback."""
    if offset < 0:
        # A resend with its original outer packet number is discarded by the
        # dispatcher. Reaching decryption with stale ratchet state therefore
        # merits a visible security notice (e.g. a fresh-ID replay).
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received {p_type} had an expired hash ratchet counter.',
                        window=window)
    if authorize_catchup is not None:
        return authorize_catchup(offset)
    if offset > HashRatchet.MAX_CATCHUP_OFFSET:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received {p_type} had an excessive hash ratchet offset.',
                        window=window)
    return None


def decrypt_message_datagram(datagram    : 'DatagramIncomingMessage|DatagramOutgoingMessage',
                             window_list : 'WindowList',
                             key_store   : 'KeyStore',
                             contact     : 'Contact',
                             catchup     : O['RatchetCatchup'] = None,
                             ) -> MessageAssemblyPacketUser | MessageAssemblyPacketContact | FileAssemblyPacketUser | FileAssemblyPacketContact:
    """Decrypt message datagram from contact/local Transmitter."""
    authorize = None if catchup is None else partial(catchup.authorize, datagram, contact)
    if isinstance(datagram, DatagramOutgoingMessage):
        return decrypt_assembly_packet_from_user(window_list, key_store, contact, datagram.ct_header,
                                                 datagram.ct_packet, authorize)
    return decrypt_assembly_packet_from_contact(window_list, key_store, contact, datagram.ct_header,
                                                datagram.ct_packet, authorize)


def decrypt_assembly_packet_from_user(window_list        : 'WindowList',
                                      key_store          : 'KeyStore',
                                      contact            : 'Contact',
                                      ct_header          : MessageHeaderUserCT,
                                      ct_assembly_packet : MessageAssemblyPacketUserCT,
                                      authorize_catchup  : O[CatchupAuthorization] = None,
                                      ) -> MessageAssemblyPacketUser | FileAssemblyPacketUser:
    """Decrypt assembly packet from user."""
    sys_msg_win = window_list.sys_msg_win
    try:
        offset = key_store.auth_and_decrypt_sent_packet_header(contact.onion_pub_key,
                                                               contact.profile_pub_key,
                                                               ct_header)
    except ValidationError as error:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet sent to {contact.nick} had a malformed encrypted header.',
                        window=sys_msg_win) from error
    except nacl.exceptions.CryptoError:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet sent to {str(contact.nick)} had an invalid header MAC.', window=sys_msg_win)

    progress = process_offset(offset, 'packet', sys_msg_win, authorize_catchup)

    try:
        assembly_packet_pt = key_store.auth_and_decrypt_sent_assembly_packet(contact.onion_pub_key,
                                                                             contact.profile_pub_key,
                                                                             ct_assembly_packet,
                                                                             offset     = offset,
                                                                             max_offset = offset,
                                                                             progress   = progress)
    except ValidationError as error:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet sent to {contact.nick} had malformed encrypted payload data.',
                        window=sys_msg_win) from error
    except nacl.exceptions.CryptoError:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet sent to {str(contact.nick)} had an invalid MAC.', window=sys_msg_win)

    try:
        return MessageAssemblyPacketUser.from_bytes(assembly_packet_pt.pt_bytes)
    except ValidationError as error:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet sent to {contact.nick} had malformed assembly packet data.',
                        window=sys_msg_win) from error


def decrypt_assembly_packet_from_contact(window_list        : 'WindowList',
                                         key_store          : 'KeyStore',
                                         contact            : 'Contact',
                                         ct_header          : MessageHeaderContactCT,
                                         ct_assembly_packet : MessageAssemblyPacketContactCT,
                                         authorize_catchup  : O[CatchupAuthorization] = None,
                                         ) -> MessageAssemblyPacketContact | FileAssemblyPacketContact:
    """Decrypt assembly packet from contact."""
    sys_msg_win = window_list.sys_msg_win
    try:
        offset = key_store.auth_and_decrypt_received_packet_header(contact.onion_pub_key,
                                                                   contact.profile_pub_key,
                                                                   ct_header)
    except ValidationError as error:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet from {contact.nick} had a malformed encrypted header.',
                        window=sys_msg_win) from error
    except nacl.exceptions.CryptoError:
        message = f'{SECURITY_THREAT_PREFIX} Received packet from {contact.nick} had an invalid header MAC.'
        if contact.uses_psk():
            message += ("\n\nIt could also be the case you have installed the wrong Pre-Shared Key for the contact; "
                        'either the one you generated yourself, or the PSK some other contact gave you. '
                        "To correct this, you'll have to perform a new Key Exchange with "
                        f'{contact.nick}.')
        raise SoftError(message, window=sys_msg_win)

    progress = process_offset(offset, 'packet', sys_msg_win, authorize_catchup)

    try:
        assembly_packet = key_store.auth_and_decrypt_received_assembly_packet(contact.onion_pub_key,
                                                                              contact.profile_pub_key,
                                                                              ct_assembly_packet,
                                                                              offset     = offset,
                                                                              max_offset = offset,
                                                                              progress   = progress)
    except ValidationError as error:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet from {contact.nick} had malformed encrypted payload data.',
                        window=sys_msg_win) from error
    except nacl.exceptions.CryptoError:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet from {str(contact.nick)} had an invalid MAC.', window=sys_msg_win)

    try:
        return MessageAssemblyPacketContact.from_bytes(assembly_packet.pt_bytes)
    except ValidationError as error:
        raise SoftError(f'{SECURITY_THREAT_PREFIX} Received packet from {contact.nick} had malformed assembly packet data.',
                        window=sys_msg_win) from error
