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

import os

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.sender.packet_tracking import (
    command_queue_data,
    command_to_receiver_metadata,
    make_queued_tracking_context,
    message_to_receiver_metadata,
    standard_message_queue_data,
)
from src.common.entities.contact import Contact
from src.common.entities.payload import CommandPayload, FilePayload, MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import FieldLength, MessageFlags, MessageHeader
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogAsPlaceHolder, BoolLogMessages, BytesMessage, BytesMessageID, BytesMsgDeleteAt, BytesWindowUID, StrPlaintextMessage
from src.common.utils.encoding import int_to_bytes, timestamp_to_bytes

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.entities.assembly_packet import MessageAssemblyPacket
    from src.common.entities.group import Group
    from src.common.entities.payload import Payload
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.packet_tracking import PacketTrackingMetadata
    from src.common.queues import TxQueue
    from src.database.db_settings import Settings

TM_CANCEL_BATCH_ID_LENGTH = 8
TM_NOISE_BATCH_ID = bytes(TM_CANCEL_BATCH_ID_LENGTH)


@dataclass(frozen=True, slots=True)
class MessageRequest:
    """Plaintext, stable message ID, creation time, and sender preferences."""
    plaintext  : StrPlaintextMessage
    is_whisper : BoolIsWhisperedMessage = BoolIsWhisperedMessage(False)
    timestamp  : datetime               = field(default_factory=datetime.now)
    delete_at  : int                    = 0
    message_id : BytesMessageID         = field(
        default_factory=lambda: BytesMessageID(os.getrandom(FieldLength.MESSAGE_ID)))

    is_edit   : bool = False
    is_delete : bool = False

    def __post_init__(self) -> None:
        """Check the text limit before creating any packets."""
        if len(self.plaintext) > FieldLength.MESSAGE_MAX_LEN:
            raise SoftError(f'Error: Messages must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters.')

    @property
    def flags_bytes(self) -> bytes:
        """Serialize message flags including the recipient-side no-log request."""
        flags = MessageFlags.WHISPER if self.is_whisper else MessageFlags.NORMAL
        if self.is_edit:
            flags |= MessageFlags.EDIT_MESSAGE
        if self.is_delete:
            flags |= MessageFlags.DELETE_MESSAGE
        return bytes([flags])

    @property
    def plaintext_bytes(self) -> bytes:
        """Return UTF-8 encoded message plaintext."""
        return self.plaintext.encode()


class MessageInput(Protocol):
    """Message fields consumed by packet construction."""

    @property
    def message_id(self) -> BytesMessageID:
        """Return the message ID shared by every packet and recipient."""

    @property
    def timestamp(self) -> datetime:
        """Return the message creation time shared by its logged packets."""

    @property
    def delete_at(self) -> int:
        """Return the Unix deletion deadline, or zero to retain the message."""

    @property
    def flags_bytes(self) -> bytes:
        """Return serialized message flags including the no-log request."""

    @property
    def plaintext_bytes(self) -> bytes:
        """Return encoded message plaintext."""


@dataclass(slots=True)
class GeneratedMessageWindow:
    """Explicit recipients used by internally generated message delivery."""
    window_uid          : WindowUID
    window_contacts     : list[Contact]
    group               : O['Group'] = None
    traffic_masking_uid : O[bytes]   = None

    @property
    def is_group_window(self) -> bool:
        """Return whether the explicit recipients belong to a group conversation."""
        return self.group is not None

    @property
    def uid_bytes(self) -> bytes:
        """Return the profile-scoped generated window identity."""
        return self.window_uid.raw_bytes

    @property
    def uid_tbytes(self) -> BytesWindowUID:
        """Return the window ID as BytesWindowUID."""
        return BytesWindowUID(self.uid_bytes)

    @property
    def log_messages_tbytes(self) -> BoolLogMessages:
        """Return the destination conversation's message-logging setting."""
        target = self.group if self.group is not None else self.window_contacts[0]
        return BoolLogMessages(target.log_messages)

    def __iter__(self) -> Iterator[Contact]:
        """Iterate over explicit delivery contacts."""
        yield from self.window_contacts

    def __len__(self) -> int:
        """Return the number of explicit delivery contacts."""
        return len(self.window_contacts)


class PacketWindow(Protocol):
    """Selected-recipient state required by packet construction."""
    group               : O['Group']
    traffic_masking_uid : O[bytes]

    @property
    def window_contacts(self) -> list[Contact]:
        """Return contacts addressed by this window."""

    @property
    def is_group_window(self) -> bool:
        """Return whether this is a group conversation."""

    @property
    def uid_bytes(self) -> bytes:
        """Return the profile-scoped window identity."""

    @property
    def uid_tbytes(self) -> 'BytesWindowUID':
        """Return the window ID as BytesWindowUID."""

    @property
    def log_messages_tbytes(self) -> 'BoolLogMessages':
        """Return whether message logging is enabled for the recipients."""

    def __iter__(self) -> Iterator['Contact']:
        """Iterate over recipient contacts."""

    def __len__(self) -> int:
        """Return the number of recipient contacts."""


def queue_message(settings   : 'Settings',
                  queues     : 'TxQueue',
                  window     : PacketWindow,
                  message    : MessageInput,
                  msg_header : O[MessageHeader]     = None,
                  log_as_ph  : BoolLogAsPlaceHolder = BoolLogAsPlaceHolder(False),
                  ) -> O[bytes]:
    """\
    Prepend header to message, construct the MessagePayload object and
    queue its assembly packets.

    In this function the Transmitter Program adds the headers that allow
    the recipient's Receiver Program to redirect the received message to
    the correct window.

    Each message starts with a one-byte flags field and an eight-byte random
    message ID. Bit zero marks a message edit; bit one requests no logging
    (whisper). Edits reuse the original message ID and deletion deadline.

    These fields precede a one-byte message type and an eight-byte Unix
    deletion deadline. A zero deadline means the message is retained.
    PRIVATE_MESSAGE directs the Receiver Program to the sender's window.

    After the deletion deadline, group messages carry two additional headers:

        1) 4-byte Group ID that tells to what group the message was
           intended to. If the Receiver Program has not whitelisted the
           group ID, the group message will be ignored. The group ID
           space was chosen so that the birthday bound is at 65536
           because it's unlikely a user will ever have that many groups.

        2) 16-byte group message ID. This random ID is not important for
           the recipient. Instead, it is used by the sender's Receiver
           Program to detect what group messages are copies sent to other
           members of the group (these will be ignored from ephemeral and
           persistent message log). The message ID space was chosen so
           that the birthday bound is 2^64 (the same as the hash ratchet
           counter space).
    """
    delete_at = BytesMsgDeleteAt(int_to_bytes(message.delete_at))
    if msg_header is None:
        if window.is_group_window and window.group is not None:
            header = (bytes(MessageHeader.GROUP_MESSAGE)
                      + delete_at
                      + window.group.group_id.raw_bytes
                      + os.urandom(FieldLength.GROUP_MSG_ID))
        else:
            header = bytes(MessageHeader.PRIVATE_MESSAGE) + delete_at
    else:
        header = bytes(msg_header) + delete_at

    message_prefix = message.flags_bytes + message.message_id

    payload_bytes   = BytesMessage(message_prefix + header + message.plaintext_bytes)
    message_payload = MessagePayload.from_bytes(payload_bytes)

    return queue_payload(message_payload, settings, queues, window, log_as_ph,
                         timestamp=message.timestamp, delete_at=delete_at)


def queue_command(settings : 'Settings',
                  queues   : 'TxQueue',
                  command  : 'SerializedCommand',
                  ) -> None:
    """Split a command into assembly packets and queue them for sender processes."""
    payload = CommandPayload.from_bytes(command)
    queue_payload(payload, settings, queues)


def queue_payload(payload   : 'Payload',
                  settings  : 'Settings',
                  queues    : 'TxQueue',
                  window    : O[PacketWindow]      = None,
                  log_as_ph : BoolLogAsPlaceHolder = BoolLogAsPlaceHolder(False),
                  timestamp : O[datetime]          = None,
                  delete_at : BytesMsgDeleteAt     = BytesMsgDeleteAt(bytes(FieldLength.ENCODED_INTEGER)),
                  ) -> O[bytes]:
    """Queue payload assembly packets to sender processes.

    This is the final packet-building boundary in the Transmitter backend.
    It feeds assembly packets to multiprocessing queues along with metadata
    required for transmission and message logging. The queued data is read by the
    sender-side code in `process_sender()`, `normal_sender()`,
    and `traffic_masking_sender()`.
    """
    # Encode one creation time for every packet and recipient before crossing IPC.
    if timestamp is None:
        timestamp = datetime.now()

    timestamp_bytes = timestamp_to_bytes(timestamp)

    if isinstance(payload, CommandPayload):
        queue = queues.tm_command_packet if settings.traffic_masking else queues.command_packet
        for cmd_assembly_packet in payload:
            metadata, correlation_id = make_queued_tracking_context(queues.packet_tracking_events,
                                                                    command_to_receiver_metadata())
            queue.put(command_queue_data(cmd_assembly_packet, metadata, correlation_id, timestamp_bytes))
        return None

    if window is None:
        raise SoftError('Error: Window is required for message and file payloads.', clear_before=True)

    if any(contact.is_blocked for contact in window):
        raise SoftError('Contact is currently blocked, no messages can be sent.', output=False)

    if settings.traffic_masking:
        if window.traffic_masking_uid is None or window.traffic_masking_uid != window.uid_bytes:
            raise SoftError('Error: Traffic masking is locked to another conversation.', clear_before=True)

    if isinstance(payload, MessagePayload):
        if settings.traffic_masking:
            batch_id     = os.urandom(TM_CANCEL_BATCH_ID_LENGTH)
            packet_count = len(payload)
            for packet_index, assembly_packet in enumerate(payload):
                queues.tm_message_packet.put((
                    assembly_packet,
                    window.log_messages_tbytes,
                    log_as_ph,
                    batch_id,
                    packet_index,
                    packet_count,
                    _traffic_masking_tracking_contexts(queues, assembly_packet, window),
                    timestamp_bytes,
                    delete_at))
            return batch_id
        else:
            for contact in window:
                for assembly_packet in payload:
                    metadata = message_to_receiver_metadata(assembly_packet,
                                                            contact.onion_pub_key,
                                                            nick=contact.nick.value)
                    metadata, correlation_id = make_queued_tracking_context(queues.packet_tracking_events, metadata)
                    queues.message_packet.put(standard_message_queue_data(assembly_packet,
                                                                          contact.profile_pub_key,
                                                                          contact.onion_pub_key,
                                                                          window.log_messages_tbytes,
                                                                          log_as_ph,
                                                                          window.uid_tbytes,
                                                                          metadata,
                                                                          correlation_id,
                                                                          timestamp_bytes,
                                                                          delete_at))
        return None

    if isinstance(payload, FilePayload):
        if settings.traffic_masking:
            batch_id     = os.urandom(TM_CANCEL_BATCH_ID_LENGTH)
            packet_count = len(payload)

            for packet_index, assembly_packet in enumerate(payload):
                queues.tm_file_packet.put((assembly_packet,
                                           window.log_messages_tbytes,
                                           log_as_ph,
                                           batch_id,
                                           packet_index,
                                           packet_count,
                                           _traffic_masking_tracking_contexts(queues, assembly_packet, window),
                                           timestamp_bytes,
                                           delete_at))
            return batch_id
        else:
            for contact in window:
                for assembly_packet in payload:
                    metadata = message_to_receiver_metadata(assembly_packet, contact.onion_pub_key,
                                                            nick=contact.nick.value)

                    metadata, correlation_id = make_queued_tracking_context(queues.packet_tracking_events, metadata)
                    queues.message_packet.put(standard_message_queue_data(assembly_packet,
                                                                          contact.profile_pub_key,
                                                                          contact.onion_pub_key,
                                                                          window.log_messages_tbytes,
                                                                          log_as_ph,
                                                                          window.uid_tbytes,
                                                                          metadata,
                                                                          correlation_id,
                                                                          timestamp_bytes,
                                                                          delete_at))
        return None

    raise SoftError('Error: Unsupported payload type.', clear_before=True)


def _traffic_masking_tracking_contexts(queues          : 'TxQueue',
                                       assembly_packet : 'MessageAssemblyPacket',
                                       window          : PacketWindow,
                                       ) -> list[tuple['OnionPublicKeyContact', 'PacketTrackingMetadata', bytes]]:
    """Return per-recipient tracking contexts for one traffic-masked queue item."""
    tracking_contexts = []
    for contact in window:
        metadata = message_to_receiver_metadata(assembly_packet, contact.onion_pub_key, nick=contact.nick.value)

        metadata, correlation_id = make_queued_tracking_context(queues.packet_tracking_events, metadata)
        tracking_contexts.append((contact.onion_pub_key, metadata, correlation_id))
    return tracking_contexts
