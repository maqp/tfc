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

import time

from datetime import datetime
from typing import TYPE_CHECKING

from src.backend.receiver.messages.decrypt_message_datagram import decrypt_message_datagram
from src.backend.receiver.messages.file_key_message import process_file_key_message
from src.backend.receiver.messages.group_message import apply_received_delete, apply_received_edit, process_group_message
from src.backend.receiver.payload_buffer import PayloadKey
from src.common.entities.assembly_packet import (
    AssemblyPacket,
    FileAssemblyPacketContact,
    FileAssemblyPacketUser,
    MessageAssemblyPacketContact,
    MessageAssemblyPacketUser,
)
from src.common.entities.payload import FilePayload, MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import FieldLength, FileReceptionMode, MessageFlags, MessageHeader, Origin, TrafficMaskingData
from src.common.types_custom import BoolDatagramDompleted, BoolIsWhisperedMessage, BytesAssembledMessage, BytesMessageID, BytesMsgDeleteAt
from src.common.utils.encoding import bytes_to_int
from src.common.utils.strings import separate_headers
from src.database.db_logs import MessageLog

if TYPE_CHECKING:
    from src.backend.receiver.payload_buffer import PayloadBuffer
    from src.common.entities.contact import Contact
    from src.common.types_compound import FileKeyDict
    from src.common.types_custom import BoolLogMessages
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_settings import Settings
    from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
    from src.gui.receiver.backend_and_state.window_state import WindowList


def handle_message_datagram(datagram     : 'DatagramIncomingMessage|DatagramOutgoingMessage',
                            window_list  : 'WindowList',
                            payload_buf  : 'PayloadBuffer',
                            contact_list : 'ContactList',
                            key_store    : 'KeyStore',
                            group_list   : 'GroupList',
                            settings     : 'Settings',
                            file_keys    : 'FileKeyDict',
                            message_log  : MessageLog,
                            ) -> None:
    """Process received message packet."""
    onion_pub_key   = datagram.pub_key_contact
    profile_pub_key = datagram.profile_pub_key
    if profile_pub_key is None:
        raise SoftError('Discarded message without a local profile.', output=False)

    contact = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)

    if contact.is_blocked and not datagram.is_from_user:
        raise SoftError('Discarded message from blocked contact.', output=False)

    payload_key     = PayloadKey(contact.profile_pub_key, contact.onion_pub_key)
    assembly_packet = decrypt_message_datagram(datagram, window_list, key_store, contact, window_list.ratchet_catchup)
    logging         = contact.log_messages
    origin          = assembly_packet.origin

    if origin == Origin.USER and not assembly_packet.is_noise_packet:
        settings.last_user_activity = time.monotonic()

    payload: MessagePayload | FilePayload
    if   isinstance(assembly_packet, MessageAssemblyPacketUser):    payload = payload_buf.get_message_payload_from_user   (payload_key)
    elif isinstance(assembly_packet, MessageAssemblyPacketContact): payload = payload_buf.get_message_payload_from_contact(payload_key)
    elif isinstance(assembly_packet, FileAssemblyPacketUser):       payload = payload_buf.get_file_payload_from_user      (payload_key)
    elif isinstance(assembly_packet, FileAssemblyPacketContact):    payload = payload_buf.get_file_payload_from_contact   (payload_key)
    else: raise SoftError('Could not determine assembly packet payload type.', output=False)

    if isinstance(assembly_packet, FileAssemblyPacketContact):
        if payload_buf.should_ignore_contact_file_packet(payload_key, assembly_packet):
            log_ignored_file_packet(contact, origin, logging, settings, message_log)
            return

        if (contact.file_reception == FileReceptionMode.REJECT_AUTOMATICALLY
                and (assembly_packet.is_short_payload or assembly_packet.is_first_of_long_payload)):
            if not payload.has_packets:
                payload_buf.reject_contact_file_start(payload_key, assembly_packet)

            log_ignored_file_packet(contact, origin, logging, settings, message_log)
            raise SoftError(f'Alert! Discarded file from {contact.nick} as file reception for them is disabled.',
                            window=window_list.sys_msg_win, bold=True, ts=datagram.ts)

    try:
        payload_buf.validate_assembly_packet(payload, assembly_packet)
        payload.add_assembly_packet(assembly_packet)
    except SoftError:
        log_masking_packets(contact, origin, logging, settings, payload, message_log)
        if assembly_packet.is_cancel_of_payload:
            process_cancelled_payload(datagram.ts, contact, origin, payload, window_list)
            return
        raise
    log_masking_packets(contact, origin, logging, settings, payload, message_log)

    # The payload timestamp is the timestamp of the last assembly packet.
    ts = datagram.ts

    if payload.is_complete:
        process_complete_message_payload(ts, contact, origin, logging, payload, window_list,
                                         group_list, settings, message_log, file_keys)


def process_complete_message_payload(ts          : 'datetime',
                                     contact     : 'Contact',
                                     origin      : Origin,
                                     logging     : 'BoolLogMessages',
                                     payload     : FilePayload | MessagePayload,
                                     window_list : 'WindowList',
                                     group_list  : 'GroupList',
                                     settings    : 'Settings',
                                     message_log : MessageLog,
                                     file_keys   : 'FileKeyDict'
                                     ) -> None:
    """Process complete message payload.

    The assembled message payload might contain
        * a 1:1 message
        * a group message
        * a multi-cast file decryption key
        * a file if the sender has traffic masking enabled
    """
    try:
        if isinstance(payload, FilePayload):
            payload.assemble_and_store_file(ts, contact, window_list)
            raise SoftError('File storage complete.', output=False)  # Raising allows calling log_masking_packets

        if isinstance(payload, MessagePayload):
            process_message(ts, contact, origin, logging, payload, window_list,
                            group_list, message_log, file_keys)

    except (SoftError, UnicodeError):
        log_masking_packets(contact, origin, logging, settings, payload, message_log, completed=BoolDatagramDompleted(True))
        raise

    finally:
        payload.clear_assembly_packets()


def process_message(ts          : datetime,
                    contact     : 'Contact',
                    origin      : Origin,
                    logging     : 'BoolLogMessages',
                    payload     : MessagePayload,
                    window_list : 'WindowList',
                    group_list  : 'GroupList',
                    message_log : MessageLog,
                    file_keys   : 'FileKeyDict'
                    ) -> None:
    """Process message packet.

    The received message might be a private or group message, or it
    might contain decryption key for file received earlier.

    Each received message contains a whisper flag that allows the
    sender to request the message to not be logged. This request will
    be obeyed according to the recipient's settings for this contact,
    in both direct messages and groups. The sender cannot guarantee
    that a whispered message is never logged.
    """
    flags_byte, message_id_bytes, header, delete_at_bytes, assembled_bytes = separate_headers(
        payload.assemble_message_packet(live=True),
        [FieldLength.ENCODED_BYTE, FieldLength.MESSAGE_ID,
         FieldLength.MESSAGE_HEADER, FieldLength.ENCODED_INTEGER])

    assembled = BytesAssembledMessage(assembled_bytes)

    if len(flags_byte) != FieldLength.ENCODED_BYTE:
        raise SoftError('Error: Message from contact had invalid flags.')

    flags = flags_byte[0]

    if flags & ~int(MessageFlags.EDIT_MESSAGE | MessageFlags.WHISPER | MessageFlags.DELETE_MESSAGE):
        raise SoftError('Error: Message from contact had invalid flags.')
    if len(message_id_bytes) != FieldLength.MESSAGE_ID:
        raise SoftError('Error: Message from contact had an invalid message ID.')
    if len(delete_at_bytes) != FieldLength.ENCODED_INTEGER:
        raise SoftError('Error: Message from contact had an invalid deletion deadline.')

    whisper    = BoolIsWhisperedMessage(bool(flags & MessageFlags.WHISPER))
    delete_at  = BytesMsgDeleteAt(delete_at_bytes)
    message_id = BytesMessageID(message_id_bytes)

    is_delete = bool(flags & MessageFlags.DELETE_MESSAGE)
    if is_delete and (flags != MessageFlags.DELETE_MESSAGE or bytes_to_int(delete_at)):
        raise SoftError('Error: Message deletion had invalid flags or deadline.')

    # Ignore sender expiry requests before displaying or storing the message.
    if origin == Origin.CONTACT and not contact.respect_self_destruct_msg:
        delete_at = BytesMsgDeleteAt(bytes(FieldLength.ENCODED_INTEGER))

    if header == MessageHeader.GROUP_MESSAGE:
        if is_delete:
            process_group_message(ts, assembled, contact, origin, whisper, group_list, window_list,
                                  message_id=message_id,
                                  delete_log=message_log)
            return
        if flags & MessageFlags.EDIT_MESSAGE:
            logging = process_group_message(ts, assembled, contact, origin, whisper, group_list, window_list,
                                            delete_at  = bytes_to_int(delete_at),
                                            message_id = message_id,
                                            edit_log   = message_log)
        else:
            logging = process_group_message(ts, assembled, contact, origin, whisper, group_list, window_list,
                                            delete_at  = bytes_to_int(delete_at),
                                            message_id = message_id)

    elif header == MessageHeader.PRIVATE_MESSAGE:

        try:
            message = assembled.decode()
        except UnicodeDecodeError as error:
            raise SoftError('Error: Received an invalid private message.') from error

        if len(message) > FieldLength.MESSAGE_MAX_LEN:
            raise SoftError(f'Error: Received message exceeds {FieldLength.MESSAGE_MAX_LEN:,} characters.')

        window = window_list.get_or_create_window(WindowUID.for_contact(contact))

        if is_delete:
            if message:
                raise SoftError('Error: Message deletion had unexpected content.')
            apply_received_delete(window, message_log, contact, origin, message_id)
            return

        if flags & MessageFlags.EDIT_MESSAGE:
            apply_received_edit(window, message_log, contact, origin, message_id,
                                message, whisper, bytes_to_int(delete_at), timestamp=ts)
        else:
            window.add_new_message(ts, contact, origin, message,
                                   whisper    = whisper,
                                   delete_at  = bytes_to_int(delete_at),
                                   message_id = message_id)

    elif header == MessageHeader.FILE_KEY:
        if flags & (MessageFlags.EDIT_MESSAGE | MessageFlags.DELETE_MESSAGE):
            raise SoftError('Error: File decryption keys cannot be edited.')

        try:
            nick = process_file_key_message(assembled, contact, origin, file_keys)
        except SoftError as error:
            raise SoftError(error.message, window=window_list.sys_msg_win) from error

        raise SoftError(f'Received file decryption key from {nick}', window=window_list.sys_msg_win)

    else:
        raise SoftError('Error: Message from contact had an invalid header.')

    # Logging
    if whisper and (origin == Origin.USER or contact.respect_whisper_msg):
        raise SoftError('Whisper message complete.', output=False)

    if logging:
        for assembly_packet in payload:
            MessageLog.write_log_entry(assembly_packet,
                                       contact.profile_pub_key,
                                       contact.onion_pub_key,
                                       message_log,
                                       origin,
                                       timestamp=ts,
                                       delete_at=delete_at)


def process_cancelled_payload(ts          : 'datetime',
                              contact     : 'Contact',
                              origin      : Origin,
                              payload     : MessagePayload | FilePayload,
                              window_list : 'WindowList',
                              ) -> None:
    """Record a canceled message or file payload in Receiver System Log."""
    if origin == Origin.USER:
        message = f'Cancelled {payload.payload_type_hr} transmission to {contact.nick.value}.'
    else:
        message = f'Contact cancelled {payload.payload_type_hr} transmission.'

    window_list.sys_msg_win.add_new_system_message(ts, message)


def log_masking_packets(contact     : 'Contact',
                        origin      : Origin,
                        logging     : 'BoolLogMessages',
                        settings    : 'Settings',
                        payload     : MessagePayload | FilePayload,
                        message_log : MessageLog,
                        completed   : BoolDatagramDompleted = BoolDatagramDompleted(False),  # When True, logs placeholder data for completed message
                        ) -> None:
    """Add masking packets to log file.

    If logging and log file masking are enabled, this function will
    in case of erroneous transmissions, store the correct number of
    placeholder data packets to log file. This hides the quantity of
    communication that log file observation would otherwise reveal.
    """
    if logging and settings.log_file_masking and (payload.log_masking_ctr or completed):
        no_masking_packets = len(payload) if completed else payload.log_masking_ctr
        for _ in range(no_masking_packets):
            MessageLog.write_log_entry(AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA),
                                       contact.profile_pub_key,
                                       contact.onion_pub_key,
                                       message_log,
                                       origin)
    payload.log_masking_ctr = 0


def log_ignored_file_packet(contact     : 'Contact',
                            origin      : Origin,
                            logging     : 'BoolLogMessages',
                            settings    : 'Settings',
                            message_log : MessageLog,
                            ) -> None:
    """Log one placeholder for an ignored traffic-masked file packet."""
    if logging and settings.log_file_masking:
        MessageLog.write_log_entry(AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA),
                                   contact.profile_pub_key,
                                   contact.onion_pub_key,
                                   message_log,
                                   origin)
