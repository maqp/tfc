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

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.files.attachment import read_attachment, reject_database_file
from src.backend.transmitter.files.file_normal import queue_normal_file
from src.backend.transmitter.files.file_traffic_masking import TrafficMaskedFile
from src.backend.transmitter.queue_packet.queue_packet import MessageRequest, PacketWindow, queue_command, queue_message, queue_payload
from src.backend.transmitter.sender.packet_tracking import (
    command_queue_data,
    command_to_receiver_metadata,
    make_queued_tracking_context,
    queue_relay_datagram,
)
from src.common.entities.group_id import GroupID
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.statics import FieldLength, RxCommand
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogAsPlaceHolder, BytesMessageID, StrPlaintextMessage
from src.common.utils.conversion import human_readable_size
from src.common.utils.encoding import timestamp_to_bytes
from src.datagrams.tx_rp.classify_file_token import DatagramClassifyFileToken
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile
from src.datagrams.tx_rx.passthrough_file import pack_passthrough_file, serialize_passthrough_file

if TYPE_CHECKING:
    from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
    from src.common.queues import TxQueue
    from src.database.db_settings import Settings


@dataclass(frozen=True, slots=True)
class MessageSendDisplay:
    """Result of queueing one plaintext message."""
    cancel_batch_id : str            = ''
    delete_at       : int            = 0
    message_id      : BytesMessageID = BytesMessageID(b'')


def queue_text_message(settings  : 'Settings',
                       queues    : 'TxQueue',
                       window    : PacketWindow,
                       plaintext : str,
                       timestamp : datetime,
                       *,
                       whisper   : bool = False,
                       ) -> MessageSendDisplay:
    """Queue text with the conversation's logging and expiry policy."""
    delete_at = 0
    # Groups have no self-destruct timer.
    if not window.is_group_window:
        self_destruct_seconds = window.window_contacts[0].self_destruct_msg_timer
        if self_destruct_seconds:
            delete_at = int(timestamp.timestamp()) + self_destruct_seconds

    message = MessageRequest(StrPlaintextMessage(plaintext), BoolIsWhisperedMessage(whisper), timestamp, delete_at)

    batch_id = queue_message(settings, queues, window, message, log_as_ph=BoolLogAsPlaceHolder(whisper))
    return MessageSendDisplay(cancel_batch_id = batch_id.hex() if batch_id is not None else '',
                              delete_at       = delete_at,
                              message_id      = message.message_id)


@dataclass(frozen=True, slots=True)
class FileSendDisplay:
    """Result of queueing one file delivery."""
    file_name       : str
    file_size       : str
    cancel_batch_id : str = ''


@dataclass(frozen=True, slots=True)
class TrafficMaskedFilePreparation:
    """Prepared masked file and the estimates shown before queueing."""
    recipient               : str | GroupID
    path                    : Path
    packet_count            : int
    estimated_delivery_time : str
    traffic_masked_file     : TrafficMaskedFile = field(repr=False)


class OutboundDeliveryBackend:
    """Own high-level message and file queueing for a selected conversation."""
    settings : 'Settings'
    queues   : 'TxQueue'
    window   : PacketWindow

    def classify_file(self) -> None:
        """Authorize one import prompt on Receiver and open it on Relay."""
        if self.settings.traffic_masking:
            raise SoftError('Classify is disabled during Traffic Masking.')
        token = os.getrandom(32)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.CLASSIFY_FILE, token))
        queue_relay_datagram(self.queues, DatagramClassifyFileToken(token))

    def declassify_file(self, path: Path) -> None:
        """Queue the explicitly approved plaintext file for local Relay export."""
        if self.settings.traffic_masking:
            raise SoftError('Declassify is disabled during Traffic Masking.')
        file_data = read_attachment(path)
        queue_relay_datagram(self.queues, DatagramDeclassifyFile(path.name, file_data))

    def passthrough_file(self, path: Path) -> None:
        """Queue one file for encryption with the sender's current local key."""
        if self.settings.traffic_masking:
            raise SoftError('Passthrough is disabled during Traffic Masking.')
        file_data = read_attachment(path)
        plaintext = serialize_passthrough_file(path.name, file_data)
        if len(plaintext) > self.settings.max_decompress_size_mb * 1_000_000:
            raise SoftError('Passthrough file exceeds the maximum decompressed file size.')

        packed = pack_passthrough_file(plaintext)
        metadata, correlation_id = make_queued_tracking_context(self.queues.packet_tracking_events,
                                                                command_to_receiver_metadata())
        self.queues.command_packet.put(command_queue_data(packed, metadata, correlation_id,
                                                          timestamp_to_bytes(datetime.now())))

    def send_message(self,
                     recipient : str | GroupID,
                     plaintext : str,
                     *,
                     whisper   : bool = False,
                     ) -> MessageSendDisplay:
        """Queue plaintext through the established packet-construction path."""
        if plaintext.strip() == '':
            return MessageSendDisplay()

        self._prepare_outbound_recipient(recipient)
        return queue_text_message(self.settings, self.queues, self.window, plaintext, datetime.now(), whisper=whisper)

    def edit_message(self,
                     recipient : str | GroupID,
                     original  : 'MessageHistoryDisplay',
                     plaintext : str,
                     ) -> datetime:
        """Queue an edit with the original ID, whisper setting, and expiry."""
        timestamp = datetime.now()
        if (not original.is_from_user or original.system or original.event
                or original.file_name is not None or original.canceled
                or len(original.message_id) != FieldLength.MESSAGE_ID):
            raise ValueError('Only sent text messages can be edited.')
        if original.delete_at and original.delete_at <= int(timestamp.timestamp()):
            raise ValueError('This message has expired.')
        if not plaintext.strip():
            raise ValueError('The edited message cannot be empty.')

        self._prepare_outbound_recipient(recipient)
        message = MessageRequest(StrPlaintextMessage(plaintext),
                                 BoolIsWhisperedMessage(original.whisper),
                                 timestamp,
                                 original.delete_at,
                                 original.message_id,
                                 is_edit=True)
        queue_message(self.settings, self.queues, self.window, message,
                       log_as_ph=BoolLogAsPlaceHolder(original.whisper))
        return timestamp

    def delete_message(self,
                       recipient : str | GroupID,
                       original  : 'MessageHistoryDisplay',
                       ) -> None:
        """Queue deletion of a sent text message through both Receiver paths."""
        if (not original.is_from_user
                or original.system
                or original.event
                or original.file_name is not None
                or original.canceled
                or len(original.message_id) != FieldLength.MESSAGE_ID):
            raise ValueError('Only sent text messages can be deleted.')
        if original.delete_at and original.delete_at <= int(datetime.now().timestamp()):
            raise ValueError('This message has expired.')
        self._prepare_outbound_recipient(recipient)
        message = MessageRequest(StrPlaintextMessage(''),
                                 message_id=original.message_id, is_delete=True)
        queue_message(self.settings, self.queues, self.window, message)

    def prepare_traffic_masked_file(self,
                                    recipient : str | GroupID,
                                    path      : str,
                                    ) -> TrafficMaskedFilePreparation:
        """Prepare a masked file once and return its delivery estimates."""
        if not self.settings.traffic_masking:
            raise RuntimeError('Traffic masking is not enabled.')

        self._prepare_outbound_recipient(recipient)
        selected_path = Path(path)
        reject_database_file(selected_path)
        traffic_masked_file = TrafficMaskedFile(selected_path, self.window, self.settings)

        return TrafficMaskedFilePreparation(
            recipient               = recipient,
            path                    = selected_path,
            packet_count            = traffic_masked_file.count_number_of_packets(),
            estimated_delivery_time = traffic_masked_file.time_hr,
            traffic_masked_file     = traffic_masked_file)

    def send_file(self,
                  recipient   : str | GroupID,
                  path        : str,
                  *,
                  preparation : O[TrafficMaskedFilePreparation] = None,
                  ) -> FileSendDisplay:
        """Queue a file through normal or traffic-masked packet delivery."""
        self._prepare_outbound_recipient(recipient)
        selected_path = Path(path)
        reject_database_file(selected_path)

        if not self.settings.traffic_masking:
            queue_normal_file(selected_path, self.settings, self.queues, self.window)
            return FileSendDisplay(file_name=selected_path.name,
                                   file_size=human_readable_size(selected_path.stat().st_size))

        traffic_masked_file = self._resolve_prepared_file(recipient,
                                                         selected_path,
                                                         preparation)
        batch_id = queue_payload(traffic_masked_file.to_payload(),
                                 self.settings,
                                 self.queues,
                                 self.window,
                                 BoolLogAsPlaceHolder(True))

        return FileSendDisplay(file_name       = traffic_masked_file.file_name,
                               file_size       = traffic_masked_file.file_size_hr,
                               cancel_batch_id = batch_id.hex() if batch_id is not None else '')

    def _prepare_outbound_recipient(self, recipient: str | GroupID) -> None:
        """Enforce the masking lock and select the requested conversation."""
        self._require_traffic_masking_recipient(recipient)
        if not self._window_matches_recipient(recipient):
            self._select_recipient(recipient)

        if any(contact.is_blocked for contact in self.window):
            raise RuntimeError('Contact is currently blocked, no messages can be sent.')

    def _resolve_prepared_file(self,
                               recipient     : str | GroupID,
                               selected_path : Path,
                               preparation   : O[TrafficMaskedFilePreparation],
                               ) -> TrafficMaskedFile:
        """Return matching prepared ciphertext or construct it once now."""
        if preparation is None:
            return TrafficMaskedFile(selected_path, self.window, self.settings)
        if preparation.recipient != recipient or preparation.path != selected_path:
            raise RuntimeError('Prepared file does not match the selected file and recipient.')
        return preparation.traffic_masked_file

    def _require_traffic_masking_recipient(self, recipient: str | GroupID) -> None:
        """Reject a recipient outside the composed backend's masking lock."""
        raise NotImplementedError

    def _window_matches_recipient(self, recipient: str | GroupID) -> bool:
        """Return whether the selected window matches a recipient selector."""
        raise NotImplementedError

    def _select_recipient(self,
                          recipient      : str | GroupID,
                          *,
                          queue_receiver : O[bool] = None,
                          ) -> None:
        """Select a recipient through the composed backend."""
        raise NotImplementedError
