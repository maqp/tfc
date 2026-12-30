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
from queue import Empty
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.queue_packet.queue_packet import PacketWindow, TM_NOISE_BATCH_ID
from src.backend.transmitter.sender.packet_tracking import (
    make_queued_tracking_context,
    message_to_receiver_metadata,
    standard_message_queue_data,
    unpack_standard_message_queue_data,
)
from src.common.entities.assembly_packet import FileAssemblyPacketUser, MessageAssemblyPacket
from src.common.entities.window_name import WindowName
from src.common.exceptions import SoftError
from src.common.statics import AsmPacket, CryptoVarLength, FieldLength, PayloadType
from src.common.types_custom import BoolLogAsPlaceHolder, BoolLogMessages, BytesMsgDeleteAt, BytesWindowUID
from src.common.utils.encoding import timestamp_to_bytes

if TYPE_CHECKING:
    from multiprocessing import Queue

    from src.common.queues import TxQueue
    from src.common.types_compound import StandardPacketQueueData, TrafficMaskingMessageQueueData
    from src.database.db_settings import Settings


class CancellationWindow(PacketWindow, Protocol):
    """Selected-window state required to cancel queued payloads."""

    @property
    def log_messages(self) -> bool:
        """Return whether message logging is enabled for the selected window."""

    @property
    def window_type_hr(self) -> str:
        """Return the user-facing selected-window type."""

    @property
    def window_name(self) -> str | WindowName:
        """Return the user-facing selected-window name."""


def cancel_message(settings : 'Settings',
                   queues   : 'TxQueue',
                   window   : CancellationWindow,
                   ) -> None:
    """Cancel sent message to contact/group."""
    cancel_packet(window, settings, queues, PayloadType.MESSAGE)


def cancel_file(settings : 'Settings',
                queues   : 'TxQueue',
                window   : CancellationWindow,
                ) -> None:
    """Cancel sent file to contact/group."""
    cancel_packet(window, settings, queues, PayloadType.FILE)


def cancel_packet(window   : CancellationWindow,
                  settings : 'Settings',
                  queues   : 'TxQueue',
                  p_type   : PayloadType
                  ) -> None:
    """Cancel sent message/file to contact/group.

    In cases where the assembly packets have not yet been encrypted or
    output to Networked Computer, the queued messages or files to active
    window can be canceled. Any single-packet message and file this
    function removes from the queue/transfer buffer are unavailable to
    recipient. However, in the case of multi-packet transmissions, if
    only the last assembly packet is canceled, the recipient might
    obtain large enough section of the key that protects the inner
    encryption layer to allow them to brute force the rest of the key,
    and thus, decryption of the packet. There is simply no way to
    prevent this kind of attack without making TFC proprietary and
    re-writing it in a compiled language (which is very bad for users'
    rights).
    """
    if not settings.traffic_masking and p_type == PayloadType.FILE:
        raise SoftError('Files are only queued during traffic masking.', clear_before=True)

    if settings.traffic_masking:
        cancel_traffic_masking_packet(p_type, queues)
    else:
        cancel_standard_packet(p_type, queues, window)


def cancel_standard_packet(p_type : PayloadType,
                           queues : 'TxQueue',
                           window : CancellationWindow,
                           ) -> None:
    """Cancel standard packet."""
    queue = queues.message_packet

    found_queued_packets_to_window = False

    packet_buffer : list['StandardPacketQueueData'] = []
    while queue.qsize():
        queue_data = queue.get()
        _, _, _, _, _, window_uid_bytes, _, _, _, _ = unpack_standard_message_queue_data(queue_data)

        # Put messages unrelated to the active window into the buffer
        if window_uid_bytes != window.uid_bytes:
            packet_buffer.append(queue_data)
        else:
            found_queued_packets_to_window = True

    # Insert cancel packets to the queue
    if found_queued_packets_to_window:
        timestamp = timestamp_to_bytes(datetime.now())
        for contact in window:
            cancel_packet_           = _build_cancel_packet(p_type)
            metadata                 = message_to_receiver_metadata(cancel_packet_, contact.onion_pub_key, nick=contact.nick.value)
            metadata, correlation_id = make_queued_tracking_context(queues.packet_tracking_events, metadata)

            queue.put(standard_message_queue_data(cancel_packet_,
                                                  contact.profile_pub_key,
                                                  contact.onion_pub_key,
                                                  BoolLogMessages(window.log_messages),
                                                  BoolLogAsPlaceHolder(True),
                                                  BytesWindowUID(window.uid_bytes),
                                                  metadata,
                                                  correlation_id,
                                                  timestamp,
                                                  BytesMsgDeleteAt(bytes(FieldLength.ENCODED_INTEGER))))

    # Put unrelated packets back to queue
    for packet in packet_buffer:
        queue.put(packet)

    # ---

    if found_queued_packets_to_window:
        message = f'Cancelled queued {p_type}s to {window.window_type_hr} {window.window_name}.'
    else:
        message = f'No {p_type}s queued for {window.window_type_hr} {window.window_name}.'
    raise SoftError(message, clear_before=True)


def cancel_traffic_masking_packet(p_type : PayloadType,
                                  queues : 'TxQueue',
                                  ) -> None:
    """Cancel traffic masking packet."""
    is_msg = p_type == PayloadType.MESSAGE
    queue  = queues.tm_message_packet if is_msg else queues.tm_file_packet

    # Initial values
    log_messages = BoolLogMessages(False)
    message      = f'No {p_type}s to cancel.'

    if queue.qsize():
        message = f'Cancelled {p_type}s for active window.'

        # Consume the message or file queue for the window
        while queue.qsize():
            log_messages = queue.get()[1] # Consuming gives access to most up-to-date log messages setting on input-process side.

        # Put only the cancel packet into the queue
        queue.put((_build_cancel_packet(p_type),
                   log_messages,
                   BoolLogAsPlaceHolder(True),
                   TM_NOISE_BATCH_ID,
                   0,
                   1,
                   [],
                   timestamp_to_bytes(datetime.now()),
                   BytesMsgDeleteAt(bytes(FieldLength.ENCODED_INTEGER))))

    raise SoftError(message, clear_before=True)


def cancel_traffic_masking_batch(p_type   : PayloadType,
                                 queues   : 'TxQueue',
                                 batch_id : bytes,
                                 ) -> tuple[bool, str]:
    """Cancel a specific traffic-masked message/file batch if enough packets remain."""
    queue = queues.tm_message_packet if p_type == PayloadType.MESSAGE else queues.tm_file_packet

    drained_packets: list['TrafficMaskingMessageQueueData'] = []
    while True:
        try:
            drained_packets.append(queue.get_nowait())
        except Empty:
            break

    target_entries = [packet for packet in drained_packets if _tm_batch_id(packet) == batch_id]
    if not target_entries:
        _restore_traffic_masking_packets(queue, drained_packets)
        return False, f'Too late to cancel {p_type}.'

    packet_count = _tm_packet_count(target_entries[0])
    remaining    = len(target_entries)
    cancelable   = (packet_count == 1 and remaining == 1) or (packet_count > 1 and remaining > 2)
    if not cancelable:
        _restore_traffic_masking_packets(queue, drained_packets)
        return False, f'Too late to cancel {p_type}.'

    cancel_packet_ : 'TrafficMaskingMessageQueueData' = (_build_cancel_packet(p_type),
                                                       target_entries[0][1],
                                                       BoolLogAsPlaceHolder(True),
                                                       TM_NOISE_BATCH_ID,
                                                       0,
                                                       1,
                                                       [],
                                                       timestamp_to_bytes(datetime.now()),
                                                       BytesMsgDeleteAt(bytes(FieldLength.ENCODED_INTEGER)))
    restored_packets: list['TrafficMaskingMessageQueueData'] = []
    cancel_inserted = False
    for packet in drained_packets:
        if _tm_batch_id(packet) != batch_id:
            restored_packets.append(packet)
            continue

        if not cancel_inserted:
            restored_packets.append(cancel_packet_)
            cancel_inserted = True

    _restore_traffic_masking_packets(queue, restored_packets)
    return True, f'Cancelled queued {p_type}.'


def _restore_traffic_masking_packets(queue   : 'Queue[TrafficMaskingMessageQueueData]',
                                     packets : list['TrafficMaskingMessageQueueData']) -> None:
    """Put drained traffic-masking packets back into their queue in order."""
    for packet in packets:
        queue.put(packet)


def _tm_batch_id(packet: 'TrafficMaskingMessageQueueData') -> O[bytes]:
    """Return traffic-masking batch ID from a queue entry, if present."""
    if len(packet) < 6:
        return None
    batch_id = packet[3]
    return batch_id if isinstance(batch_id, bytes) else None


def _tm_packet_count(packet: 'TrafficMaskingMessageQueueData') -> int:
    """Return the original traffic-masking batch packet count."""
    if len(packet) < 6:
        return 0
    return int(packet[5])


def _build_cancel_packet(p_type: PayloadType) -> MessageAssemblyPacket | FileAssemblyPacketUser:
    """Create a cancel packet for the payload type."""
    if p_type == PayloadType.FILE:
        return FileAssemblyPacketUser(AsmPacket.F_C_HEADER + bytes(CryptoVarLength.PADDING))
    return MessageAssemblyPacket(AsmPacket.M_C_HEADER + bytes(CryptoVarLength.PADDING))
