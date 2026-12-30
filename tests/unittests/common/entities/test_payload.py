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

import hashlib
import zlib

from datetime import datetime
from unittest import mock

from src.common.crypto.algorithms.padding import byte_padding
from src.common.entities.assembly_packet import CommandAssemblyPacket, FileAssemblyPacketUser, MessageAssemblyPacketUser
from src.common.entities.payload import CommandPayload, FilePayload, MessagePayload, Payload
from src.common.entities.serialized_command import SerializedCommand
from src.common.statics import Origin, AsmPacket, CompoundFieldLength, PayloadType, RxCommand, Separator
from src.common.types_custom import BytesAssembledFile, BytesFile, BytesMessage
from src.common.utils.encoding import int_to_bytes
from tests.utils import TFCTestCase


def message_packet(header: AsmPacket) -> MessageAssemblyPacketUser:
    """Build a valid fixed-size user-origin message packet."""
    return MessageAssemblyPacketUser(header.value + b'x' * (CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))


def command_packet(header: AsmPacket) -> CommandAssemblyPacket:
    """Build a valid fixed-size command packet."""
    return CommandAssemblyPacket(header.value + b'x' * (CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))


def metadata_packet(packet_total: int, eta: int, size: int, file_name: bytes) -> FileAssemblyPacketUser:
    """Build a long-file start packet containing transfer metadata."""
    metadata = int_to_bytes(packet_total) + int_to_bytes(eta) + int_to_bytes(size) + file_name + Separator.US_BYTE
    return FileAssemblyPacketUser(AsmPacket.F_L_HEADER + byte_padding(metadata))


class GenericMessagePayload(Payload):
    """Concrete payload used to exercise the base iterator."""

    PAYLOAD_TYPE  = PayloadType.MESSAGE
    PACKET_TYPE   = MessageAssemblyPacketUser
    VALID_HEADERS = frozenset({AsmPacket.M_S_HEADER})


class TestPayloadConstruction(TFCTestCase):
    """Test payload splitting, reassembly, and packet-sequence validation."""

    def test_message_payload_round_trips_short_and_long_compressed_messages(self) -> None:
        """Reassemble both a compact message and one requiring encrypted multipart delivery."""
        long_message = BytesMessage(
            b''.join(hashlib.sha256(number.to_bytes(2)).digest() for number in range(32)))
        for message in (BytesMessage(b'Hello Alice'), long_message):
            with self.subTest(length=len(message)):
                payload = MessagePayload.from_bytes(message)
                self.assertEqual(payload.assemble_message_packet(), message)
                self.assertTrue(payload.is_complete)

    def test_command_payload_round_trips_short_and_long_serialized_commands(self) -> None:
        """Preserve command header and bytes through compression and multipart hashing."""
        long_command = b''.join(hashlib.sha256(number.to_bytes(2)).digest() for number in range(32))
        for command_bytes in (None, b'Alice', long_command):
            with self.subTest(command_bytes=command_bytes):
                command = SerializedCommand(RxCommand.CH_NICKNAME, command_bytes)
                payload = CommandPayload.from_bytes(command)
                header, restored = payload.assemble_command(max_decompress_size_mb=1)
                self.assertEqual(header, RxCommand.CH_NICKNAME)
                self.assertEqual(restored, command)

    def test_file_payload_splits_short_and_long_files_into_correct_packet_families(self) -> None:
        """Create user-origin file wrappers with short or first/append/end headers."""
        short_payload = FilePayload.from_bytes(BytesFile(b'file'))
        long_payload  = FilePayload.from_bytes(BytesFile(
            b''.join(hashlib.sha256(number.to_bytes(2)).digest() for number in range(16))))

        self.assertEqual([packet.header for packet in short_payload], [AsmPacket.F_S_HEADER])
        long_headers = [packet.header for packet in long_payload]
        self.assertEqual(long_headers[0], AsmPacket.F_L_HEADER)
        self.assertEqual(long_headers[-1], AsmPacket.F_E_HEADER)

    def test_payload_rejects_wrong_packet_type(self) -> None:
        """Reject a packet whose wrapper does not match the payload family."""
        payload = MessagePayload()
        self.assert_se("Can't add invalid packet to message payload.",
                       payload.add_assembly_packet, command_packet(AsmPacket.C_S_HEADER))
        self.assertFalse(payload.has_packets)
        self.assertEqual(payload.log_masking_ctr, 0)

    def test_payload_detects_dropped_packet_sequences(self) -> None:
        """Clear state when starts, continuations, and completions arrive out of order."""
        message = 'message payload construction failed due to dropped packet.'
        for header in (AsmPacket.M_A_HEADER, AsmPacket.M_E_HEADER):
            with self.subTest(empty_header=header):
                payload = MessagePayload()
                self.assert_se(message, payload.add_assembly_packet, message_packet(header))
                self.assertFalse(payload.has_packets)

        for previous, invalid in ((AsmPacket.M_L_HEADER, AsmPacket.M_S_HEADER),
                                  (AsmPacket.M_A_HEADER, AsmPacket.M_L_HEADER),
                                  (AsmPacket.M_S_HEADER, AsmPacket.M_A_HEADER),
                                  (AsmPacket.M_E_HEADER, AsmPacket.M_E_HEADER)):
            with self.subTest(previous=previous, invalid=invalid):
                payload = MessagePayload()
                if previous is AsmPacket.M_A_HEADER:
                    payload.add_assembly_packet(message_packet(AsmPacket.M_L_HEADER))
                elif previous is AsmPacket.M_E_HEADER:
                    payload.add_assembly_packet(message_packet(AsmPacket.M_L_HEADER))
                    payload.add_assembly_packet(message_packet(AsmPacket.M_A_HEADER))
                payload.add_assembly_packet(message_packet(previous))
                packet_count = len(payload)

                self.assert_se(message, payload.add_assembly_packet, message_packet(invalid))
                self.assertFalse(payload.has_packets)
                self.assertEqual(payload.log_masking_ctr, packet_count)

        complete = MessagePayload([message_packet(AsmPacket.M_L_HEADER),
                                   message_packet(AsmPacket.M_A_HEADER),
                                   message_packet(AsmPacket.M_E_HEADER)])
        self.assertTrue(complete.is_complete)

    def test_cancel_and_noise_packets_clear_state_and_update_masking_counter(self) -> None:
        """Count discarded packets and suppress output for deliberate control packets."""
        for header, message in (
                (AsmPacket.M_C_HEADER, 'message payload transmission was cancelled.'),
                (AsmPacket.P_N_HEADER, 'message payload construction received a noise packet.')):
            with self.subTest(header=header):
                payload = MessagePayload([message_packet(AsmPacket.M_L_HEADER)])
                self.assert_se(message, payload.add_assembly_packet, message_packet(header))
                self.assertFalse(payload.has_packets)
                self.assertEqual(payload.log_masking_ctr, 2)

    def test_message_assembly_translates_crypto_and_decompression_failures(self) -> None:
        """Expose stable recoverable errors for invalid encrypted and compressed messages."""
        long_message = BytesMessage(
            b''.join(hashlib.sha256(number.to_bytes(2)).digest() for number in range(32)))
        packets      = list(MessagePayload.from_bytes(long_message))
        raw          = packets[0].raw_bytes
        packets[0]   = MessageAssemblyPacketUser(raw[:1] + bytes([raw[1] ^ 1]) + raw[2:])
        self.assert_se('Error: Decryption of message failed.',
                       MessagePayload(packets).assemble_message_packet)

        short_payload = MessagePayload.from_bytes(BytesMessage(b'Hello Alice'))
        with mock.patch('src.common.entities.payload.decompress', side_effect=zlib.error):
            self.assert_se('Error: Decompression of message failed.', short_payload.assemble_message_packet)

    def test_message_assembly_rejects_invalid_padding(self) -> None:
        """Translate malformed message padding into a recoverable payload error."""
        packet  = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
        payload = MessagePayload([packet])

        self.assert_se('Error: Message payload had invalid padding.', payload.assemble_message_packet)

    def test_command_assembly_rejects_tampering_decompression_failure_and_invalid_header(self) -> None:
        """Reject corrupted multipart commands and malformed decompressed commands."""
        long_command = b''.join(hashlib.sha256(number.to_bytes(2)).digest() for number in range(32))
        packets      = list(CommandPayload.from_bytes(SerializedCommand(RxCommand.CH_NICKNAME, long_command)))
        raw           = packets[0].raw_bytes
        packets[0]    = CommandAssemblyPacket(raw[:1] + bytes([raw[1] ^ 1]) + raw[2:])
        self.assert_se('Error: Received an invalid command.',
                       CommandPayload(packets).assemble_command, 1)

        short_payload = CommandPayload.from_bytes(SerializedCommand(RxCommand.CH_NICKNAME, b'Alice'))
        with mock.patch('src.common.entities.payload.decompress', side_effect=zlib.error):
            self.assert_se('Error: Decompression of command failed.', short_payload.assemble_command, 1)

        invalid_command = zlib.compress(b'??command')
        invalid_packet  = CommandAssemblyPacket(AsmPacket.C_S_HEADER + byte_padding(invalid_command))
        self.assert_se('Error: Received command had an invalid header.',
                       CommandPayload([invalid_packet]).assemble_command, 1)

    def test_command_assembly_rejects_invalid_padding(self) -> None:
        """Translate malformed command padding into a recoverable payload error."""
        packet  = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
        payload = CommandPayload([packet])

        self.assert_se('Error: Command payload had invalid padding.', payload.assemble_command, 1)

    def test_file_transfer_metadata_handles_valid_incomplete_and_malformed_starts(self) -> None:
        """Parse display metadata only from a valid long-file start packet."""
        self.assertIsNone(FilePayload().transfer_metadata)
        self.assertIsNone(FilePayload.from_bytes(BytesFile(b'file')).transfer_metadata)
        self.assertEqual(FilePayload([metadata_packet(3, 65, 1234, b'report.txt')]).transfer_metadata,
                         ('report.txt', '1.2KiB', 3))
        self.assertIsNone(FilePayload([metadata_packet(0, 65, 1234, b'report.txt')]).transfer_metadata)
        self.assertIsNone(FilePayload([metadata_packet(3, 65, 1234, b'\xff')]).transfer_metadata)

    @mock.patch('src.backend.receiver.files.file_traffic_masking.process_assembled_file')
    def test_file_assembly_strips_transport_fields_and_calls_file_processor(self, process_file: mock.Mock) -> None:
        """Pass only assembled file contents and the complete receiver context to storage."""
        timestamp   = datetime(2026, 1, 2, 3, 4, 5)
        contact     = mock.MagicMock()
        window_list = mock.MagicMock()
        long_file   = b''.join(hashlib.sha256(number.to_bytes(2)).digest() for number in range(16))

        for file_contents in (b'short file', long_file):
            with self.subTest(length=len(file_contents)):
                process_file.reset_mock()
                transport_fields = int_to_bytes(65) + int_to_bytes(len(file_contents))
                payload          = FilePayload.from_bytes(BytesFile(transport_fields + file_contents))
                payload.assemble_and_store_file(timestamp, contact, window_list)

                process_file.assert_called_once_with(timestamp, BytesAssembledFile(file_contents), contact,
                                                     contact.nick, window_list.settings, window_list, origin=Origin.USER)

    @mock.patch('src.backend.receiver.files.file_traffic_masking.process_assembled_file')
    def test_file_assembly_rejects_invalid_padding_before_storage(self, process_file: mock.Mock) -> None:
        """Reject malformed file padding before passing any contents to storage."""
        packet  = FileAssemblyPacketUser(AsmPacket.F_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
        payload = FilePayload([packet])

        self.assert_se('Error: File payload had invalid padding.', payload.assemble_and_store_file,
                       datetime(2026, 1, 2, 3, 4, 5), mock.MagicMock(), mock.MagicMock())
        process_file.assert_not_called()

    def test_payload_accessors_expose_empty_state_and_can_clear_packets(self) -> None:
        """Report empty payload boundaries and clear accumulated packet state."""
        payload = MessagePayload()
        self.assertIsNone(payload.first_packet)
        self.assertIsNone(payload.most_recent_packet)
        payload.add_assembly_packet(message_packet(AsmPacket.M_S_HEADER))
        self.assertEqual(list(payload), [payload.first_packet])
        payload.clear_assembly_packets()
        self.assertFalse(payload.has_packets)

        generic_packet  = message_packet(AsmPacket.M_S_HEADER)
        generic_payload = GenericMessagePayload([generic_packet])
        self.assertEqual(list(generic_payload), [generic_packet])
