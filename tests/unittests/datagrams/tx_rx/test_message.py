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

import base64
import unittest

from unittest.mock import patch

from src.common.crypto.pt_ct import (
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketUserCT,
    MessageHeaderContactCT,
    MessageHeaderUserCT,
)
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import CompoundFieldLength, DatagramHeader, DatagramTypeHR, Origin
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramIncomingNoiseMessage, DatagramOutgoingMessage
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


USER_HEADER_BYTES    = b'u' * CompoundFieldLength.CT_HEADER
USER_PACKET_BYTES    = b'U' * CompoundFieldLength.CT_ASSEMBLY_PACKET
CONTACT_HEADER_BYTES = b'c' * CompoundFieldLength.CT_HEADER
CONTACT_PACKET_BYTES = b'C' * CompoundFieldLength.CT_ASSEMBLY_PACKET


class TestDatagramOutgoingMessage(unittest.TestCase):
    """Test user-origin message roles, framing, and validation."""

    def setUp(self) -> None:
        """Create distinct user-role ciphertext fields."""
        self.header = MessageHeaderUserCT(USER_HEADER_BYTES)
        self.packet = MessageAssemblyPacketUserCT(USER_PACKET_BYTES)

    def test_properties_and_exact_wire_formats(self) -> None:
        """Preserve outgoing roles across each supported transport representation."""
        datagram = DatagramOutgoingMessage(WORK, ALICE, self.header, self.packet, TIMESTAMP)
        payload  = ALICE.serialize() + USER_HEADER_BYTES + USER_PACKET_BYTES

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.MESSAGE)
        self.assertIs(datagram.pub_key_contact,  ALICE)
        self.assertIs(datagram.ct_header,        self.header)
        self.assertIs(datagram.ct_packet,        self.packet)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertIs(datagram.origin_header, Origin.USER)
        self.assertTrue(datagram.is_from_user)
        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.MESSAGE + WORK.public_bytes_raw + payload)
        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         DatagramHeader.MESSAGE + TIMESTAMP_BYTES + WORK.public_bytes_raw + ALICE.serialize()
                         + Origin.USER + USER_HEADER_BYTES + USER_PACKET_BYTES)
        self.assertEqual(datagram.to_server_b85(), DatagramHeader.MESSAGE + base64.b85encode(payload))

    def test_profiled_transmitter_payload_parses_with_user_roles(self) -> None:
        """Preserve local profile scope while reconstructing outgoing ciphertext types."""
        payload = WORK.public_bytes_raw + ALICE.serialize() + USER_HEADER_BYTES + USER_PACKET_BYTES

        restored = DatagramOutgoingMessage.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertIs(type(restored),           DatagramOutgoingMessage)
        self.assertEqual(restored.pub_key_contact, ALICE)
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertIs(type(restored.ct_header), MessageHeaderUserCT)
        self.assertIs(type(restored.ct_packet), MessageAssemblyPacketUserCT)
        self.assertEqual(restored.ct_header.ct_bytes, USER_HEADER_BYTES)
        self.assertEqual(restored.ct_packet.ct_bytes, USER_PACKET_BYTES)
        self.assertIs(restored.ts, TIMESTAMP)
        self.assertEqual(restored.to_txp_rep_bytes(), DatagramHeader.MESSAGE + payload)

    def test_unprofiled_transmitter_payload_is_rejected(self) -> None:
        """Reject local outgoing messages that omit required profile ownership."""
        payload = ALICE.serialize() + USER_HEADER_BYTES + USER_PACKET_BYTES

        with self.assertRaises(ValidationError):
            DatagramOutgoingMessage.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_constructor_rejects_wrong_identity_ciphertext_and_metadata_roles(self) -> None:
        """Fail closed when Transmitter output fields have the wrong domain type."""
        cases = ((unchecked(WORK), self.header, self.packet, None, None, 'public key'),
                 (ALICE, unchecked(MessageHeaderContactCT(CONTACT_HEADER_BYTES)), self.packet,
                  None, None, 'header CT'),
                 (ALICE, self.header, unchecked(MessageAssemblyPacketContactCT(CONTACT_PACKET_BYTES)),
                  None, None, 'assembly packet CT'),
                 (ALICE, self.header, self.packet, unchecked('timestamp'), None, 'timestamp'),
                 (ALICE, self.header, self.packet, None, unchecked(ALICE), 'profile ID'))

        for contact, header, packet, timestamp, profile, message in cases:
            with self.subTest(message=message):
                with patch('src.common.exceptions.graceful_exit'):
                    with self.assertRaisesRegex(CriticalError, message):
                        DatagramOutgoingMessage(unchecked(profile), contact, header, packet, timestamp)

    def test_constructor_rejects_falsey_non_datetime_timestamp(self) -> None:
        """Reject every non-datetime timestamp, including falsey scalar values."""
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'timestamp'):
                DatagramOutgoingMessage(WORK, ALICE, self.header, self.packet, unchecked(0))

    def test_receiver_serialization_requires_a_timestamp(self) -> None:
        """Reject forwarding an outgoing message before Relay timestamps it."""
        datagram = DatagramOutgoingMessage(WORK, ALICE, self.header, self.packet)

        with self.assertRaisesRegex(ValueError, '^Message datagram was missing timestamp\\.$'):
            datagram.to_rep_rxp_bytes()


class TestDatagramIncomingMessage(unittest.TestCase):
    """Test contact-origin messages and Receiver origin dispatch."""

    def setUp(self) -> None:
        """Create distinct contact-role ciphertext fields."""
        self.header = MessageHeaderContactCT(CONTACT_HEADER_BYTES)
        self.packet = MessageAssemblyPacketContactCT(CONTACT_PACKET_BYTES)

    def test_properties_and_exact_wire_formats(self) -> None:
        """Preserve incoming roles across local and server representations."""
        datagram = DatagramIncomingMessage(ALICE, self.header, self.packet, TIMESTAMP)
        payload  = ALICE.serialize() + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.MESSAGE)
        self.assertIs(datagram.pub_key_contact,  ALICE)
        self.assertIs(datagram.ct_header,        self.header)
        self.assertIs(datagram.ct_packet,        self.packet)
        self.assertIsNone(datagram.profile_pub_key)
        self.assertIs(datagram.origin_header, Origin.CONTACT)
        self.assertFalse(datagram.is_from_user)
        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.MESSAGE + payload)
        with self.assertRaisesRegex(ValidationError, 'no profile key'):
            datagram.to_rep_rxp_bytes()

        attributed = DatagramIncomingMessage(ALICE, self.header, self.packet, TIMESTAMP, WORK)
        self.assertEqual(attributed.to_rep_rxp_bytes(),
                         DatagramHeader.MESSAGE + TIMESTAMP_BYTES + WORK.public_bytes_raw
                         + ALICE.serialize() + Origin.CONTACT + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES)

    def test_transmitter_and_server_parsers_preserve_the_requested_subclass(self) -> None:
        """Use the class factory for incoming messages and cover-traffic messages."""
        payload = ALICE.serialize() + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES
        encoded = base64.b85encode(payload)

        for datagram_type, parser, arguments in (
                (DatagramIncomingMessage,      DatagramIncomingMessage.from_txp_rep_bytes,      (TIMESTAMP, payload)),
                (DatagramIncomingMessage,      DatagramIncomingMessage.from_server_b85,         (TIMESTAMP, encoded)),
                (DatagramIncomingNoiseMessage, DatagramIncomingNoiseMessage.from_txp_rep_bytes, (TIMESTAMP, payload)),
                (DatagramIncomingNoiseMessage, DatagramIncomingNoiseMessage.from_server_b85,    (TIMESTAMP, encoded))):
            with self.subTest(datagram_type=datagram_type.__name__, parser=parser.__name__):
                restored = parser(*arguments)

                self.assertIs(type(restored), datagram_type)
                self.assertEqual(restored.pub_key_contact, ALICE)
                self.assertIs(type(restored.ct_header), MessageHeaderContactCT)
                self.assertIs(type(restored.ct_packet), MessageAssemblyPacketContactCT)
                self.assertEqual(restored.ct_header.ct_bytes, CONTACT_HEADER_BYTES)
                self.assertEqual(restored.ct_packet.ct_bytes, CONTACT_PACKET_BYTES)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_receiver_parser_selects_class_and_ciphertext_roles_from_origin(self) -> None:
        """Dispatch loopback and contact messages without losing profile ownership."""
        cases = ((Origin.USER, USER_HEADER_BYTES, USER_PACKET_BYTES,
                  DatagramOutgoingMessage, MessageHeaderUserCT, MessageAssemblyPacketUserCT),
                 (Origin.CONTACT, CONTACT_HEADER_BYTES, CONTACT_PACKET_BYTES,
                  DatagramIncomingMessage, MessageHeaderContactCT, MessageAssemblyPacketContactCT))

        for origin, header_bytes, packet_bytes, datagram_type, header_type, packet_type in cases:
            with self.subTest(origin=origin):
                payload = (WORK.public_bytes_raw + ALICE.serialize()
                           + origin + header_bytes + packet_bytes)

                restored = DatagramIncomingMessage.from_rep_rxp_bytes(TIMESTAMP, payload)

                self.assertIs(type(restored),          datagram_type)
                self.assertEqual(restored.pub_key_contact, ALICE)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(type(restored.ct_header), header_type)
                self.assertIs(type(restored.ct_packet), packet_type)
                self.assertEqual(restored.ct_header.ct_bytes, header_bytes)
                self.assertEqual(restored.ct_packet.ct_bytes, packet_bytes)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_an_invalid_profile_role(self) -> None:
        """Reject contact identity where a local profile identity is required."""
        with self.assertRaisesRegex(ValidationError, 'profile ID'):
            DatagramIncomingMessage(ALICE, self.header, self.packet, TIMESTAMP, unchecked(ALICE))

    def test_receiver_serialization_requires_a_timestamp(self) -> None:
        """Reject forwarding an incoming message before Relay timestamps it."""
        datagram = DatagramIncomingMessage(ALICE, self.header, self.packet)

        with self.assertRaisesRegex(ValueError, '^Message datagram was missing timestamp\\.$'):
            datagram.to_rep_rxp_bytes()

    def test_parsers_reject_truncated_extended_and_incomplete_profile_payloads(self) -> None:
        """Require complete, exactly sized encrypted fields on every parsed link."""
        tx_payload = ALICE.serialize() + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES
        rx_payload = WORK.public_bytes_raw + ALICE.serialize() + Origin.CONTACT + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES
        cases = ((DatagramIncomingMessage.from_txp_rep_bytes, tx_payload[:-1]),
                 (DatagramIncomingMessage.from_txp_rep_bytes, tx_payload + b'x'),
                 (DatagramOutgoingMessage.from_txp_rep_bytes, b'\x01' + tx_payload[:-1]),
                 (DatagramIncomingMessage.from_rep_rxp_bytes, rx_payload[:-1]),
                 (DatagramIncomingMessage.from_rep_rxp_bytes, rx_payload + b'x'),
                 (DatagramIncomingMessage.from_rep_rxp_bytes, b'\x01' + rx_payload[:-1]))

        for parser, payload in cases:
            with self.subTest(parser=parser.__qualname__, length=len(payload)):
                with self.assertRaises(ValidationError):
                    parser(TIMESTAMP, payload)

    def test_parsers_reject_invalid_profile_contact_and_origin_fields(self) -> None:
        """Validate identities and the origin discriminator at their wire boundaries."""
        tx_tail = ALICE.serialize() + USER_HEADER_BYTES + USER_PACKET_BYTES

        with self.assertRaises(ValidationError):
            DatagramOutgoingMessage.from_txp_rep_bytes(TIMESTAMP, bytes(32) + tx_tail)
        with self.assertRaises(CheckInputError):
            DatagramIncomingMessage.from_txp_rep_bytes(
                TIMESTAMP, b'a' * 56 + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES)
        with self.assertRaisesRegex(ValidationError, 'invalid origin header x'):
            DatagramIncomingMessage.from_rep_rxp_bytes(
                TIMESTAMP, WORK.public_bytes_raw + ALICE.serialize() + b'x' + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES)

    def test_receiver_parser_translates_non_ascii_origin_to_validation_error(self) -> None:
        """Reject a non-ASCII origin without leaking a Unicode decoding exception."""
        payload = WORK.public_bytes_raw + ALICE.serialize() + b'\xff' + CONTACT_HEADER_BYTES + CONTACT_PACKET_BYTES

        with self.assertRaisesRegex(ValidationError, 'invalid origin header'):
            DatagramIncomingMessage.from_rep_rxp_bytes(TIMESTAMP, payload)

    def test_server_parser_rejects_malformed_base85_and_payload_framing(self) -> None:
        """Reject invalid encoding and decoded messages with incomplete fields."""
        with self.assertRaises(ValueError):
            DatagramIncomingMessage.from_server_b85(TIMESTAMP, b'\xff')
        with self.assertRaises(ValidationError):
            DatagramIncomingMessage.from_server_b85(TIMESTAMP, base64.b85encode(b'too short'))
