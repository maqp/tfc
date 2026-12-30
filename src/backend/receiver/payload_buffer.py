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
from typing import Iterator, Optional as O

from src.backend.receiver.files.classify_file import ClassifyFileImport
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.assembly_packet import AssemblyPacket
from src.common.entities.payload import CommandPayload, FilePayload, MessagePayload
from src.common.exceptions import SoftError
from src.common.statics import CompoundFieldLength, FieldLength, ReceiverLimits
from src.common.utils.encoding import bytes_to_int


@dataclass(frozen=True, slots=True)
class PayloadKey:
    """Unique key for per-profile contact."""
    profile_pub_key : OnionPublicKeyProfile
    contact_pub_key : OnionPublicKeyContact


class PayloadBuffer:
    """PayloadBuffer stores the incomplete payload from contacts until they're ready to be displayed."""

    def __init__(self) -> None:
        """Create empty command, message, and file payload buffers."""
        self.__command_payload = CommandPayload()
        self.classify_import   = ClassifyFileImport()

        self._payload_dict_message_origin_user    : dict[PayloadKey, MessagePayload] = {}
        self._payload_dict_message_origin_contact : dict[PayloadKey, MessagePayload] = {}
        self._payload_dict_file_origin_user       : dict[PayloadKey, FilePayload]    = {}
        self._payload_dict_file_origin_contact    : dict[PayloadKey, FilePayload]    = {}
        self._ignored_contact_file_start_packets  : dict[PayloadKey, O[bytes]]       = {}

    def clear(self) -> None:
        """Release pending command, message and file assemblies after cache clearing."""
        self.__command_payload.clear_assembly_packets()
        self.classify_import.clear()
        self._payload_dict_message_origin_user   .clear()
        self._payload_dict_message_origin_contact.clear()
        self._payload_dict_file_origin_user      .clear()
        self._payload_dict_file_origin_contact   .clear()
        self._ignored_contact_file_start_packets .clear()

    def get_command_payload(self) -> CommandPayload:
        """Get the command payload."""
        return self.__command_payload

    def get_message_payload_from_user(self, payload_key: PayloadKey) -> MessagePayload:
        """Get message payload from user."""
        return self._payload_dict_message_origin_user.setdefault(payload_key, MessagePayload())

    def get_message_payload_from_contact(self, payload_key: PayloadKey) -> MessagePayload:
        """Get message payload from contact."""
        return self._payload_dict_message_origin_contact.setdefault(payload_key, MessagePayload())

    def get_file_payload_from_user(self, payload_key: PayloadKey) -> FilePayload:
        """Get file payload from user."""
        return self._payload_dict_file_origin_user.setdefault(payload_key, FilePayload())

    def get_file_payload_from_contact(self, payload_key: PayloadKey) -> FilePayload:
        """Get file payload from contact."""
        return self._payload_dict_file_origin_contact.setdefault(payload_key, FilePayload())

    def validate_assembly_packet(self,
                                 payload : MessagePayload | FilePayload,
                                 packet  : AssemblyPacket,
                                 ) -> None:
        """Reject received packets that exceed assembly budgets or a long file's declared count.

        Fixed-size assembly packets make these byte budgets packet-count bounds too.
        Count the cached payloads directly so completion and cancellation need no
        separate addressing state. Clear rejected payloads and count their packets
        for log masking. Leave control and dropped-packet handling to Payload.
        """
        if packet.is_cancel_of_payload or packet.is_noise_packet or payload.packet_indicates_packet_drop(packet):
            return

        packet_count = len(payload) + 1
        total_count  = 1
        for payloads in (self._payload_dict_message_origin_user,
                         self._payload_dict_message_origin_contact,
                         self._payload_dict_file_origin_user,
                         self._payload_dict_file_origin_contact):
            total_count += sum(len(p) for p in payloads.values())

        error = ''
        if (packet_count * CompoundFieldLength.ASSEMBLY_PACKET_PT > ReceiverLimits.PAYLOAD_BYTES
                or total_count * CompoundFieldLength.ASSEMBLY_PACKET_PT > ReceiverLimits.PAYLOAD_TOTAL_BYTES):
            error = 'Error: Payload assembly exceeded Receiver buffer limits.'

        if isinstance(payload, FilePayload) and not packet.is_short_payload:
            first_packet = packet if packet.is_first_of_long_payload else payload.first_packet
            assert first_packet is not None  # Dropped continuations were excluded above.
            start = FieldLength.ASSEMBLY_PACKET_HEADER
            total = bytes_to_int(first_packet.raw_bytes[start:start + FieldLength.FILE_PACKET_CTR])
            if (total < 2
                    or total * CompoundFieldLength.ASSEMBLY_PACKET_PT > ReceiverLimits.PAYLOAD_BYTES
                    or packet_count > total
                    or (packet.is_append_of_long_payload and packet_count >= total)
                    or (packet.is_end_of_long_payload and packet_count != total)):
                error = 'Error: File payload had an invalid packet count.'

        if error:
            payload.log_masking_ctr += packet_count
            payload.clear_assembly_packets()
            raise SoftError(error)

    def should_ignore_contact_file_packet(self,
                                          payload_key : PayloadKey,
                                          packet      : AssemblyPacket,
                                          ) -> bool:
        """Return True if a rejected contact file packet should be ignored."""
        if payload_key not in self._ignored_contact_file_start_packets:
            return False

        ignored_start_packet = self._ignored_contact_file_start_packets[payload_key]
        if packet.is_short_payload or packet.is_first_of_long_payload:
            if ignored_start_packet == packet.raw_bytes:
                return True

            del self._ignored_contact_file_start_packets[payload_key]
            return False

        return True

    def reject_contact_file_start(self,
                                  payload_key : PayloadKey,
                                  packet      : AssemblyPacket,
                                  ) -> None:
        """Ignore a rejected contact file until a different file starts."""
        payload = self._payload_dict_file_origin_contact.get(payload_key)
        if payload is not None and not payload.has_packets:
            payload.clear_assembly_packets()

        self._ignored_contact_file_start_packets[payload_key] = packet.raw_bytes

    def iter_contact_file_payloads(self) -> Iterator[tuple[PayloadKey, FilePayload]]:
        """Iterate over in-progress file payloads from contacts."""
        for payload_key, payload in self._payload_dict_file_origin_contact.items():
            if payload.has_packets:
                yield payload_key, payload
