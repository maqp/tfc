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

from unittest.mock import patch

from src.common.crypto.pt_ct import CommandAssemblyPacketCT, CommandHeaderCT, MessageAssemblyPacketUserCT, MessageHeaderUserCT
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CompoundFieldLength, DatagramHeader, DatagramTypeHR
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from tests.unittests.datagrams.helpers import TIMESTAMP, TIMESTAMP_BYTES, unchecked
from tests.utils import TFCTestCase


HEADER_BYTES = b'h' * CompoundFieldLength.CT_HEADER
PACKET_BYTES = b'p' * CompoundFieldLength.CT_ASSEMBLY_PACKET


class TestDatagramReceiverCommand(TFCTestCase):
    """Test command ciphertext roles, local-link framing, and validation."""

    def setUp(self) -> None:
        """Create distinct typed command fields."""
        self.header = CommandHeaderCT(HEADER_BYTES)
        self.packet = CommandAssemblyPacketCT(PACKET_BYTES)

    def test_properties_and_exact_transport_formats(self) -> None:
        """Preserve command ciphertext roles and prepend each required link field."""
        datagram = DatagramReceiverCommand(self.header, self.packet, TIMESTAMP)

        self.assertIs(datagram.DATAGRAM_TYPE_HR,    DatagramTypeHR.COMMAND)
        self.assertIs(datagram.ct_header,           self.header)
        self.assertIs(datagram.ct_assembly_packet,  self.packet)
        self.assertIs(datagram.ts,                  TIMESTAMP)
        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.COMMAND + HEADER_BYTES + PACKET_BYTES)
        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         DatagramHeader.COMMAND + TIMESTAMP_BYTES + HEADER_BYTES + PACKET_BYTES)

    def test_each_parser_reconstructs_exact_command_roles(self) -> None:
        """Parse the common stripped payload independently in both local directions."""
        payload = HEADER_BYTES + PACKET_BYTES
        restored_cases = (
            ('transmitter-to-relay', DatagramReceiverCommand.from_txp_rep_bytes(TIMESTAMP, payload)),
            ('relay-to-receiver', DatagramReceiverCommand.from_rep_rxp_bytes(TIMESTAMP, payload)),
        )

        for direction, restored in restored_cases:
            with self.subTest(direction=direction):
                self.assertIs(type(restored.ct_header),          CommandHeaderCT)
                self.assertIs(type(restored.ct_assembly_packet), CommandAssemblyPacketCT)
                self.assertEqual(restored.ct_header.ct_bytes,          HEADER_BYTES)
                self.assertEqual(restored.ct_assembly_packet.ct_bytes, PACKET_BYTES)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_other_ciphertext_roles(self) -> None:
        """Fail closed when message ciphertext is supplied as a command field."""
        cases = ((unchecked(MessageHeaderUserCT(HEADER_BYTES)), self.packet,
                  'Received packet was not CommandHeaderCT'),
                 (self.header, unchecked(MessageAssemblyPacketUserCT(PACKET_BYTES)),
                  'Received packet was not CommandAssemblyPacketCT'))

        for header, packet, message in cases:
            with self.subTest(message=message):
                with patch('src.common.exceptions.graceful_exit'):
                    with self.assertRaisesRegex(CriticalError, message):
                        DatagramReceiverCommand(header, packet)

    def test_parsers_reject_truncated_and_trailing_payload_bytes(self) -> None:
        """Require one exact header ciphertext followed by one exact packet ciphertext."""
        payloads = (b'',
                    HEADER_BYTES + PACKET_BYTES[:-1],
                    HEADER_BYTES + PACKET_BYTES + b'x')

        for payload in payloads:
            with self.subTest(direction='transmitter-to-relay', length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'bytes'):
                    DatagramReceiverCommand.from_txp_rep_bytes(TIMESTAMP, payload)
            with self.subTest(direction='relay-to-receiver', length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'bytes'):
                    DatagramReceiverCommand.from_rep_rxp_bytes(TIMESTAMP, payload)

    def test_receiver_serialization_requires_a_timestamp(self) -> None:
        """Report a missing Relay receive timestamp before forwarding the command."""
        datagram = DatagramReceiverCommand(self.header, self.packet)

        self.assert_se('Timestamp field is not set.', datagram.to_rep_rxp_bytes)
