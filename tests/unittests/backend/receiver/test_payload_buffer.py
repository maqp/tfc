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

import unittest

from unittest.mock import patch

from src.backend.receiver.payload_buffer import PayloadBuffer, PayloadKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.assembly_packet import (
    FileAssemblyPacketContact,
    FileAssemblyPacketUser,
    MessageAssemblyPacketContact,
    MessageAssemblyPacketUser,
)
from src.common.exceptions import SoftError
from src.common.statics import AsmPacket, CompoundFieldLength, FieldLength, ReceiverLimits
from src.common.utils.encoding import int_to_bytes
from tests.utils import nick_to_onion_address


def build_payload_key(profile_name: str, contact_name: str) -> PayloadKey:
    """Build one deterministic profile/contact buffer identity."""
    return PayloadKey(OnionPublicKeyProfile.from_onion_address(nick_to_onion_address(profile_name)),
                      OnionPublicKeyContact.from_onion_address(nick_to_onion_address(contact_name)))


def packet(header: AsmPacket, fill: bytes = b'x') -> FileAssemblyPacketContact:
    """Build one valid fixed-size contact-origin file assembly packet."""
    return FileAssemblyPacketContact(
        header + fill * (CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))


def long_file_start(total: int) -> FileAssemblyPacketContact:
    """Build a long file start declaring the given total packet count."""
    padding_length = CompoundFieldLength.ASSEMBLY_PACKET_PT - FieldLength.ASSEMBLY_PACKET_HEADER - FieldLength.FILE_PACKET_CTR
    return FileAssemblyPacketContact(AsmPacket.F_L_HEADER + int_to_bytes(total) + bytes(padding_length))


class TestPayloadLookup(unittest.TestCase):
    """Test stable payload lookup and stream isolation."""

    def test_accessors_cache_separate_payloads_by_kind_origin_and_identity(self) -> None:
        """Keep commands, origins, contacts, and local profiles isolated."""
        buffer        = PayloadBuffer()
        alice         = build_payload_key('Work', 'Alice')
        bob           = build_payload_key('Work', 'Bob')
        other_profile = build_payload_key('Cypherpunks', 'Alice')

        self.assertIs(buffer.get_command_payload(), buffer.get_command_payload())

        self.assertIs(buffer.get_message_payload_from_user(alice),
                      buffer.get_message_payload_from_user(alice))

        self.assertIsNot(buffer.get_message_payload_from_user(alice),
                         buffer.get_message_payload_from_contact(alice))

        self.assertIsNot(buffer.get_file_payload_from_user(alice),
                         buffer.get_file_payload_from_contact(alice))

        self.assertIsNot(buffer.get_file_payload_from_contact(alice),
                         buffer.get_file_payload_from_contact(bob))

        self.assertIsNot(buffer.get_file_payload_from_contact(alice),
                         buffer.get_file_payload_from_contact(other_profile))

        old_payload = buffer.get_message_payload_from_user(alice)
        buffer.classify_import.authorize(b't' * 32)
        buffer.clear()
        self.assertIsNot(buffer.get_message_payload_from_user(alice), old_payload)
        self.assertEqual(list(buffer.iter_contact_file_payloads()), [])
        self.assertIsNone(buffer.classify_import.token)


class TestPayloadValidation(unittest.TestCase):
    """Test assembly byte budgets and declared long-file packet counts."""

    def setUp(self) -> None:
        """Create an empty buffer and one scoped contact identity."""
        self.buffer = PayloadBuffer()
        self.key    = build_payload_key('Work', 'Alice')

    def test_control_and_dropped_packets_leave_validation_to_payload(self) -> None:
        """Bypass budgets without clearing or counting packets owned by Payload."""
        for header in (AsmPacket.M_C_HEADER, AsmPacket.P_N_HEADER,
                       AsmPacket.M_L_HEADER, AsmPacket.M_S_HEADER,
                       AsmPacket.M_A_HEADER, AsmPacket.M_E_HEADER):
            with self.subTest(header=header):
                payload = self.buffer.get_message_payload_from_contact(self.key)
                payload.clear_assembly_packets()
                if header not in (AsmPacket.M_A_HEADER, AsmPacket.M_E_HEADER):
                    payload.add_assembly_packet(
                        MessageAssemblyPacketContact(AsmPacket.M_L_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)))

                existing = list(payload)
                incoming = MessageAssemblyPacketContact(header + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))

                with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                           PAYLOAD_BYTES=0, PAYLOAD_TOTAL_BYTES=0):
                    self.buffer.validate_assembly_packet(payload, incoming)

                self.assertEqual(list(payload), existing)
                self.assertEqual(payload.log_masking_ctr, 0)

    def test_message_budget_accepts_boundary_and_clears_overflow(self) -> None:
        """Accept the exact per-payload budget and count all rejected packets."""
        payload = self.buffer.get_message_payload_from_contact(self.key)
        first   = MessageAssemblyPacketContact(AsmPacket.M_L_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
        append  = MessageAssemblyPacketContact(AsmPacket.M_A_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
        payload.add_assembly_packet(first)

        payload.log_masking_ctr = 7

        with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                   PAYLOAD_BYTES       = 2 * CompoundFieldLength.ASSEMBLY_PACKET_PT,
                   PAYLOAD_TOTAL_BYTES = ReceiverLimits.PAYLOAD_TOTAL_BYTES):
            self.buffer.validate_assembly_packet(payload, append)
            self.assertEqual(list(payload), [first])
            self.assertEqual(payload.log_masking_ctr, 7)
            payload.add_assembly_packet(append)

            with self.assertRaisesRegex(SoftError, 'Payload assembly exceeded Receiver buffer limits'):
                self.buffer.validate_assembly_packet(payload, append)

        self.assertFalse(payload.has_packets)
        self.assertEqual(payload.log_masking_ctr, 10)

    def test_shared_budget_counts_all_four_streams_and_preserves_other_payloads(self) -> None:
        """Include both origins and payload kinds when enforcing the shared budget."""
        padding = bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)

        user_message    = self.buffer.get_message_payload_from_user(self.key)
        contact_message = self.buffer.get_message_payload_from_contact(self.key)
        user_file       = self.buffer.get_file_payload_from_user(self.key)
        contact_file    = self.buffer.get_file_payload_from_contact(self.key)
        user_message.add_assembly_packet(MessageAssemblyPacketUser(AsmPacket.M_L_HEADER + padding))
        contact_message.add_assembly_packet(MessageAssemblyPacketContact(AsmPacket.M_L_HEADER + padding))
        user_file.add_assembly_packet(FileAssemblyPacketUser(long_file_start(3).raw_bytes))
        contact_file.add_assembly_packet(long_file_start(3))

        incoming = MessageAssemblyPacketContact(AsmPacket.M_A_HEADER + padding)

        with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                   PAYLOAD_BYTES       = ReceiverLimits.PAYLOAD_BYTES,
                   PAYLOAD_TOTAL_BYTES = 5 * CompoundFieldLength.ASSEMBLY_PACKET_PT):
            self.buffer.validate_assembly_packet(contact_message, incoming)
            self.assertEqual(len(contact_message), 1)

        with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                   PAYLOAD_BYTES       = ReceiverLimits.PAYLOAD_BYTES,
                   PAYLOAD_TOTAL_BYTES = 4 * CompoundFieldLength.ASSEMBLY_PACKET_PT):
            with self.assertRaisesRegex(SoftError, 'Payload assembly exceeded Receiver buffer limits'):
                self.buffer.validate_assembly_packet(contact_message, incoming)

        self.assertFalse(contact_message.has_packets)
        self.assertEqual(contact_message.log_masking_ctr, 2)
        for other_payload in (user_message, user_file, contact_file):
            self.assertEqual(len(other_payload), 1)
            self.assertEqual(other_payload.log_masking_ctr, 0)

    def test_short_file_needs_no_declared_packet_count(self) -> None:
        """Accept a short file at the byte limit without interpreting its content as a count."""
        payload = self.buffer.get_file_payload_from_contact(self.key)

        with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                   PAYLOAD_BYTES       = CompoundFieldLength.ASSEMBLY_PACKET_PT,
                   PAYLOAD_TOTAL_BYTES = ReceiverLimits.PAYLOAD_TOTAL_BYTES):
            self.buffer.validate_assembly_packet(payload, packet(AsmPacket.F_S_HEADER))

        self.assertFalse(payload.has_packets)
        self.assertEqual(payload.log_masking_ctr, 0)

    def test_long_files_accept_exact_declared_count_and_byte_budget(self) -> None:
        """Accept starts, continuations, and ends for two- and three-packet files."""
        for total in (2, 3):
            with self.subTest(total=total):
                payload = self.buffer.get_file_payload_from_contact(self.key)
                payload.clear_assembly_packets()

                packets = [long_file_start(total)]
                if total == 3:
                    packets.append(packet(AsmPacket.F_A_HEADER))
                packets.append(packet(AsmPacket.F_E_HEADER))

                with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                           PAYLOAD_BYTES       = total * CompoundFieldLength.ASSEMBLY_PACKET_PT,
                           PAYLOAD_TOTAL_BYTES = ReceiverLimits.PAYLOAD_TOTAL_BYTES):
                    for incoming in packets:
                        self.buffer.validate_assembly_packet(payload, incoming)
                        payload.add_assembly_packet(incoming)

                self.assertEqual(list(payload), packets)
                self.assertTrue(payload.is_complete)
                self.assertEqual(payload.log_masking_ctr, 0)

    def test_invalid_declared_file_counts_are_rejected_before_buffering(self) -> None:
        """Reject counts below two and above the per-file byte budget."""
        for total in (0, 1, 4):
            with self.subTest(total=total):
                payload = self.buffer.get_file_payload_from_contact(self.key)

                payload.log_masking_ctr = 3

                with patch('src.backend.receiver.payload_buffer.ReceiverLimits',
                           PAYLOAD_BYTES       = 3 * CompoundFieldLength.ASSEMBLY_PACKET_PT,
                           PAYLOAD_TOTAL_BYTES = ReceiverLimits.PAYLOAD_TOTAL_BYTES):
                    with self.assertRaisesRegex(SoftError, 'File payload had an invalid packet count'):
                        self.buffer.validate_assembly_packet(payload, long_file_start(total))

                self.assertFalse(payload.has_packets)
                self.assertEqual(payload.log_masking_ctr, 4)

    def test_inconsistent_file_continuations_clear_buffered_packets(self) -> None:
        """Reject early ends, appends in the final slot, and counts beyond the declaration."""
        cases = ((3, 0, AsmPacket.F_E_HEADER),
                 (2, 0, AsmPacket.F_A_HEADER),
                 (2, 1, AsmPacket.F_E_HEADER))
        for total, append_count, header in cases:
            with self.subTest(total=total, append_count=append_count, header=header):
                payload = self.buffer.get_file_payload_from_contact(self.key)
                payload.add_assembly_packet(long_file_start(total))
                for _ in range(append_count):
                    payload.add_assembly_packet(packet(AsmPacket.F_A_HEADER))

                payload.log_masking_ctr = 5

                with self.assertRaisesRegex(SoftError, 'File payload had an invalid packet count'):
                    self.buffer.validate_assembly_packet(payload, packet(header))

                self.assertFalse(payload.has_packets)
                self.assertEqual(payload.log_masking_ctr, 5 + 2 + append_count)


class TestRejectedContactFiles(unittest.TestCase):
    """Test state used to discard an unauthorized file transmission."""

    def test_rejected_file_is_ignored_until_a_different_start_arrives(self) -> None:
        """Ignore matching starts and continuations, then accept a new transfer."""
        buffer      = PayloadBuffer()
        key         = build_payload_key('Work', 'Alice')
        rejected    = packet(AsmPacket.F_L_HEADER)
        replacement = packet(AsmPacket.F_S_HEADER)
        append      = packet(AsmPacket.F_A_HEADER)

        buffer.reject_contact_file_start(key, rejected)

        self.assertTrue( buffer.should_ignore_contact_file_packet(key, rejected))
        self.assertTrue( buffer.should_ignore_contact_file_packet(key, append))
        self.assertFalse(buffer.should_ignore_contact_file_packet(key, replacement))
        self.assertFalse(buffer.should_ignore_contact_file_packet(key, append))

    def test_different_long_start_also_releases_rejection(self) -> None:
        """Compare complete start bytes rather than treating all long starts alike."""
        buffer      = PayloadBuffer()
        key         = build_payload_key('Work', 'Alice')
        rejected    = packet(AsmPacket.F_L_HEADER)
        replacement = packet(AsmPacket.F_L_HEADER, b'y')

        buffer.reject_contact_file_start(key, rejected)

        self.assertFalse(buffer.should_ignore_contact_file_packet(key, replacement))
        self.assertFalse(buffer.should_ignore_contact_file_packet(key, rejected))

    def test_rejection_preserves_existing_payload_and_accepts_uncached_key(self) -> None:
        """Do not discard received packets while recording rejected file starts."""
        buffer       = PayloadBuffer()
        filled_key   = build_payload_key('Work', 'Alice')
        uncached_key = build_payload_key('Work', 'Bob')
        existing = packet(AsmPacket.F_L_HEADER)
        rejected = packet(AsmPacket.F_S_HEADER)
        payload  = buffer.get_file_payload_from_contact(filled_key)
        payload.add_assembly_packet(existing)

        buffer.reject_contact_file_start(filled_key, rejected)
        buffer.reject_contact_file_start(uncached_key, rejected)

        self.assertEqual(list(payload), [existing])
        self.assertTrue(buffer.should_ignore_contact_file_packet(filled_key,   rejected))
        self.assertTrue(buffer.should_ignore_contact_file_packet(uncached_key, rejected))

    def test_empty_cached_payload_is_cleared_before_rejection(self) -> None:
        """Reset stale empty payload state before recording the rejected transfer."""
        buffer  = PayloadBuffer()
        key     = build_payload_key('Work', 'Alice')
        payload = buffer.get_file_payload_from_contact(key)

        payload.log_masking_ctr = 3

        buffer.reject_contact_file_start(key, packet(AsmPacket.F_S_HEADER))

        self.assertEqual(list(payload),          [])
        self.assertEqual(payload.log_masking_ctr, 3)

    def test_iterator_yields_only_nonempty_contact_file_payloads(self) -> None:
        """Exclude empty, outgoing, and message payloads from file-progress scans."""
        buffer     = PayloadBuffer()
        empty_key  = build_payload_key('Work', 'Alice')
        filled_key = build_payload_key('Work', 'Bob')

        buffer.get_file_payload_from_contact(empty_key)

        payload = buffer.get_file_payload_from_contact(filled_key)
        payload.add_assembly_packet(packet(AsmPacket.F_S_HEADER))

        buffer.get_file_payload_from_user(filled_key).add_assembly_packet(packet(AsmPacket.F_S_HEADER))

        self.assertEqual(list(buffer.iter_contact_file_payloads()),
                         [(filled_key, payload)])


if __name__ == '__main__':
    unittest.main()
