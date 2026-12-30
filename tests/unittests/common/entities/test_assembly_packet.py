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

from unittest import mock
from unittest.mock import MagicMock

from src.common.entities.assembly_packet import (
    AssemblyPacket,
    CommandAssemblyPacket,
    FileAssemblyPacket,
    FileAssemblyPacketContact,
    FileAssemblyPacketUser,
    MessageAssemblyPacket,
    MessageAssemblyPacketContact,
    MessageAssemblyPacketUser,
)
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import AsmPacket, CompoundFieldLength, Origin


def packet(header: AsmPacket) -> bytes:
    """Return a correctly sized assembly packet with `header`."""
    return header.value + b'x' * (CompoundFieldLength.ASSEMBLY_PACKET_PT - len(header.value))


class TestAssemblyPacket(unittest.TestCase):
    """Test assembly-packet construction, routing, and packet state."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Construction and Routing                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_from_bytes_selects_the_matching_payload_wrapper(self) -> None:
        """Route file, contact, and command headers to their base wrapper types."""
        cases = ((AsmPacket.F_S_HEADER, FileAssemblyPacket),
                 (AsmPacket.M_S_HEADER, MessageAssemblyPacket),
                 (AsmPacket.C_S_HEADER, CommandAssemblyPacket))

        for header, expected_type in cases:
            with self.subTest(header=header):
                assembly_packet = AssemblyPacket.from_bytes(packet(header))

                self.assertIs(type(assembly_packet), expected_type)
                self.assertEqual(assembly_packet.header, header)
                self.assertEqual(assembly_packet.raw_bytes, packet(header))
                self.assertEqual(str(assembly_packet), f'{expected_type.__name__}()')
                self.assertEqual(repr(assembly_packet), f'{expected_type.__name__}()')

    def test_origin_specific_factories_preserve_origin_and_file_type(self) -> None:
        """Create user/contact packet wrappers, including their file specializations."""
        cases = ((MessageAssemblyPacketUser, AsmPacket.M_S_HEADER, MessageAssemblyPacketUser, Origin.USER),
                 (MessageAssemblyPacketUser, AsmPacket.F_S_HEADER, FileAssemblyPacketUser, Origin.USER),
                 (MessageAssemblyPacketContact, AsmPacket.M_S_HEADER, MessageAssemblyPacketContact, Origin.CONTACT),
                 (MessageAssemblyPacketContact, AsmPacket.F_S_HEADER, FileAssemblyPacketContact, Origin.CONTACT))

        for factory, header, expected_type, origin in cases:
            with self.subTest(factory=factory.__name__, header=header):
                assembly_packet = factory.from_bytes(packet(header))

                self.assertIs(type(assembly_packet), expected_type)
                self.assertEqual(assembly_packet.origin, origin)
                self.assertEqual(assembly_packet.is_from_user, origin == Origin.USER)

    @mock.patch('src.common.exceptions.graceful_exit')
    def test_constructors_reject_invalid_headers_and_packet_lengths(self, mock_exit: MagicMock) -> None:
        """Fail closed when a wrapper receives another family's header or malformed packet."""
        with self.assertRaisesRegex(CriticalError, 'Invalid CommandAssemblyPacket header: a'):
            CommandAssemblyPacket(packet(AsmPacket.M_S_HEADER))

        with self.assertRaisesRegex(CriticalError, 'Invalid AssemblyPacket header: z'):
            AssemblyPacket.from_bytes(packet_bytes := b'z' + packet(AsmPacket.M_S_HEADER)[1:])

        invalid_packets = (packet_bytes[:-1], packet_bytes + b'x', 'not bytes')
        for invalid_packet in invalid_packets:
            with self.subTest(invalid_packet=invalid_packet):
                with self.assertRaises(ValidationError):
                    AssemblyPacket.from_bytes(invalid_packet)  # type: ignore[arg-type]

        self.assertEqual(mock_exit.call_count, 2)

    def test_contact_factory_rejects_command_and_unknown_headers(self) -> None:
        """Reject non-contact headers as recoverable validation errors."""
        for header in (bytes(AsmPacket.C_S_HEADER), b'z', b'\xff'):
            with self.subTest(header=header):
                invalid_packet = header + packet(AsmPacket.M_S_HEADER)[1:]

                with self.assertRaises(ValidationError) as context:
                    MessageAssemblyPacketContact.from_bytes(invalid_packet)

                self.assertEqual(str(context.exception),
                                 f'Invalid contact assembly packet header: {header.hex()}')

    def test_user_factory_rejects_command_and_unknown_headers(self) -> None:
        """Reject non-contact outgoing headers as recoverable validation errors."""
        for header in (bytes(AsmPacket.C_S_HEADER), b'z', b'\xff'):
            with self.subTest(header=header):
                invalid_packet = header + packet(AsmPacket.M_S_HEADER)[1:]

                with self.assertRaises(ValidationError) as context:
                    MessageAssemblyPacketUser.from_bytes(invalid_packet)

                self.assertEqual(str(context.exception),
                                 f'Invalid outgoing assembly packet header: {header.hex()}')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Packet State                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_header_properties_describe_each_packet_state(self) -> None:
        """Expose the exact assembly state represented by each protocol header."""
        expectations = {
            AsmPacket.M_S_HEADER: (True,  False, False, False, False, False),
            AsmPacket.F_L_HEADER: (False, True,  False, False, False, False),
            AsmPacket.C_A_HEADER: (False, False, True,  False, False, False),
            AsmPacket.M_E_HEADER: (False, False, False, True,  False, False),
            AsmPacket.F_C_HEADER: (False, False, False, False, True,  False),
            AsmPacket.C_N_HEADER: (False, False, False, False, False, True),
        }

        for header, expected in expectations.items():
            with self.subTest(header=header):
                assembly_packet = AssemblyPacket.from_bytes(packet(header))
                actual = (assembly_packet.is_short_payload,
                          assembly_packet.is_first_of_long_payload,
                          assembly_packet.is_append_of_long_payload,
                          assembly_packet.is_end_of_long_payload,
                          assembly_packet.is_cancel_of_payload,
                          assembly_packet.is_noise_packet)
                self.assertEqual(actual, expected)

    def test_equality_and_inequality_compare_only_packet_bytes(self) -> None:
        """Treat wrappers with equal bytes alike and reject foreign values."""
        assembly_packet = AssemblyPacket.from_bytes(packet(AsmPacket.M_S_HEADER))
        equal_packet    = AssemblyPacket.from_bytes(packet(AsmPacket.M_S_HEADER))
        other_packet    = AssemblyPacket.from_bytes(packet(AsmPacket.M_L_HEADER))

        self.assertTrue(assembly_packet == equal_packet)
        self.assertFalse(assembly_packet == other_packet)
        self.assertFalse(assembly_packet == packet(AsmPacket.M_S_HEADER))
        self.assertFalse(assembly_packet != equal_packet)
        self.assertTrue(assembly_packet != other_packet)
        self.assertTrue(assembly_packet != packet(AsmPacket.M_S_HEADER))
