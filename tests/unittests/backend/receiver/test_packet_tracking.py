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
import queue
import unittest

from datetime import datetime
from multiprocessing.queues import Queue as ProcessQueue
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

# noinspection PyProtectedMember
from src.backend.receiver.packet_tracking import (
    _best_effort_corrupt_packet_number,
    emit_receiver_corrupt,
    emit_receiver_corrupt_packet_id,
    emit_receiver_missed,
    emit_receiver_received,
    receiver_metadata,
)
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.common.statics import DatagramHeader, FieldLength, Origin, ProgramID
from src.common.utils.encoding import int_to_bytes
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from tests.factories import nick_to_contact_pub_key

NOW = datetime(2026, 9, 22, 8, 15)


def gateway(*, qubes: bool = False, error_correction: bool = False) -> Any:
    """Create the Gateway surface used by corrupt-packet recovery."""
    value = Mock()
    value.settings = SimpleNamespace(program_id                      = ProgramID.RX,
                                     qubes                           = qubes,
                                     session_serial_error_correction = error_correction)
    return value


def typed_mock(cls: type[Any], **attributes: Any) -> Any:
    """Create an isinstance-compatible datagram double with public fields."""
    value = Mock(spec=cls)
    for name, attribute in attributes.items():
        setattr(value, name, attribute)
    return value


class TestReceiverMetadata(unittest.TestCase):
    """Test display-safe Receiver packet classification."""

    def test_source_and_relay_commands_have_fixed_origins(self) -> None:
        """Distinguish Source commands from Relay-owned status traffic."""
        source = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.FROM, src_dst='Source')
        relay  = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.FROM, src_dst='Relay')

        for header in (DatagramHeader.LOCAL_KEY, DatagramHeader.COMMAND):
            with self.subTest(header=header):
                self.assertEqual(receiver_metadata(header, b'ignored'), source)

        for header in (DatagramHeader.CONTACT_STATUS,
                       DatagramHeader.PROFILE_STATUS,
                       DatagramHeader.WHOIS_GROUP_MEMBER,
                       b'?'):
            with self.subTest(header=header):
                self.assertEqual(receiver_metadata(header, b'ignored'), relay)

    def test_typed_message_metadata_preserves_contact_and_direction(self) -> None:
        """Describe outgoing copies and incoming messages from their typed datagrams."""
        contact = nick_to_contact_pub_key('Alice')
        cases   = ((DatagramOutgoingMessage, PacketTrafficDirection.TO),
                   (DatagramIncomingMessage, PacketTrafficDirection.FROM))

        for cls, direction in cases:
            with self.subTest(cls=cls):
                datagram = typed_mock(cls, pub_key_contact=contact)
                self.assertEqual(
                    receiver_metadata(DatagramHeader.MESSAGE, b'ignored', datagram),
                    PacketTrackingMetadata(PacketType.MESSAGE, direction,
                                           src_dst      = contact.short_address,
                                           src_dst_full = contact.onion_address))

    def test_raw_message_metadata_decodes_both_origins(self) -> None:
        """Recover contact metadata from validated message payload framing."""
        contact = nick_to_contact_pub_key('Alice')
        for origin, direction in ((Origin.USER, PacketTrafficDirection.TO),
                                  (Origin.CONTACT, PacketTrafficDirection.FROM)):
            with self.subTest(origin=origin):
                payload   = contact.serialize() + bytes(origin) + b'ciphertext'
                metadata = receiver_metadata(DatagramHeader.MESSAGE, payload)
                self.assertEqual(metadata,
                                 PacketTrackingMetadata(PacketType.MESSAGE,
                                                        direction,
                                                        src_dst      = contact.short_address,
                                                        src_dst_full = contact.onion_address))

    def test_invalid_raw_message_is_redacted(self) -> None:
        """Keep malformed contact data out of display metadata."""
        self.assertEqual(receiver_metadata(DatagramHeader.MESSAGE, b'invalid'),
                         PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.FROM))

    def test_typed_and_raw_file_metadata_preserve_contact(self) -> None:
        """Describe multicast file fragments from typed or serialized identity."""
        contact  = nick_to_contact_pub_key('Alice')
        expected = PacketTrackingMetadata(PacketType.MC_FILE,
                                          PacketTrafficDirection.FROM,
                                          src_dst      = contact.short_address,
                                          src_dst_full = contact.onion_address)

        datagram = typed_mock(DatagramFileMulticastFragment, pub_key_contact=contact)
        self.assertEqual(receiver_metadata(DatagramHeader.FILE, b'ignored', datagram),              expected)
        self.assertEqual(receiver_metadata(DatagramHeader.FILE, contact.serialize() + b'fragment'), expected)

    def test_invalid_raw_file_is_redacted(self) -> None:
        """Fall back to direction and type when a file sender cannot be decoded."""
        self.assertEqual(receiver_metadata(DatagramHeader.FILE, b'invalid'),
                         PacketTrackingMetadata(PacketType.MC_FILE, PacketTrafficDirection.FROM))


class TestReceiverEvents(unittest.TestCase):
    """Test received, missed and corrupt Receiver events."""

    def setUp(self) -> None:
        """Create a synchronous GUI event queue."""
        self.events = cast('ProcessQueue[PacketTrackingEvent]', cast(object, queue.Queue()))

    def test_received_event_contains_metadata_and_persists_before_queueing(self) -> None:
        """Record accepted packet identity, metadata and namespace."""
        contact = nick_to_contact_pub_key('Alice')
        payload = contact.serialize() + bytes(Origin.CONTACT) + b'ciphertext'

        with patch('src.backend.receiver.packet_tracking.persist_packet_tracking_event') as persist:
            emit_receiver_received(self.events, NOW, 7, DatagramHeader.MESSAGE, payload,
                                   namespace=ProgramID.RX)

        event = self.events.get_nowait()
        self.assertEqual((event.direction, event.status, event.timestamp, event.packet_id),
                         (PacketDirection.RECEIVER_FROM_RELAY, PacketStatus.RECEIVED, NOW, 7))
        self.assertEqual(cast(PacketTrackingMetadata, event.metadata).src_dst_full, contact.onion_address)
        persist.assert_called_once_with(ProgramID.RX, event)

    def test_sparse_events_preserve_exact_fields(self) -> None:
        """Emit missed and correlation-resolution rows exactly."""
        emit_receiver_missed(           self.events, NOW,     8)
        emit_receiver_corrupt_packet_id(self.events, NOW, 10, b'correlation', ProgramID.RX)

        missed, corrupt = [self.events.get_nowait() for _ in range(2)]

        self.assertEqual((missed.status, missed.packet_id), (PacketStatus.MISSED, 8))

        self.assertEqual((corrupt.status, corrupt.packet_id, corrupt.correlation_id),
                         (PacketStatus.CORRUPT, 10, b'correlation'))

    def test_corrupt_event_uses_recovered_id_or_random_correlation(self) -> None:
        """Prefer a recoverable number and correlate an unknown packet for later repair."""
        packet = (int_to_bytes(17)
                  + b'payload'
                  + b'c' * FieldLength.PACKET_CHECKSUM)

        recovered = emit_receiver_corrupt(self.events, NOW, base64.b85encode(packet), gateway(qubes=True))
        with patch('src.backend.receiver.packet_tracking.os.urandom', return_value=b'R' * 16):
            unknown = emit_receiver_corrupt(self.events, NOW, b'bad', gateway(error_correction=True))

        recovered_event = self.events.get_nowait()
        unknown_event   = self.events.get_nowait()

        self.assertEqual(recovered, (17, None))
        self.assertTrue(recovered_event.best_effort_packet_id)
        self.assertEqual(unknown, (None, b'R' * 16))
        self.assertEqual(unknown_event.correlation_id, b'R' * 16)
        self.assertFalse(unknown_event.best_effort_packet_id)

    def test_full_gui_queue_preserves_persisted_event_and_existing_rows(self) -> None:
        """Keep durable history when the GUI cannot accept another tracking row."""
        events : queue.Queue[PacketTrackingEvent] = queue.Queue(maxsize=1)

        process_events = Mock(spec=ProcessQueue, wraps=events)
        emit_receiver_missed(process_events, NOW, 3)
        existing = events.get_nowait()
        events.put_nowait(existing)

        with patch('src.backend.receiver.packet_tracking.persist_packet_tracking_event') as persist:
            emit_receiver_missed(process_events, NOW, 4, ProgramID.RX)

        persist.assert_called_once()
        namespace, event = persist.call_args.args
        self.assertEqual(namespace, ProgramID.RX)
        self.assertEqual((event.status, event.packet_id), (PacketStatus.MISSED, 4))
        self.assertIs(events.get_nowait(), existing)
        self.assertTrue(events.empty())

    def test_event_can_persist_without_gui_queue(self) -> None:
        """Keep durable tracking when the optional GUI queue is absent."""
        with patch('src.backend.receiver.packet_tracking.persist_packet_tracking_event') as persist:
            emit_receiver_missed(None, NOW, 4, ProgramID.RX)

        self.assertEqual(persist.call_count, 1)


class TestCorruptPacketNumberRecovery(unittest.TestCase):
    """Test bounded best-effort parsing of corrupt transport packets."""

    def test_error_correction_disables_guessing_outside_qubes(self) -> None:
        """Avoid parsing bytes before Reed-Solomon recovery has completed."""
        self.assertIsNone(_best_effort_corrupt_packet_number(b'ignored', gateway(error_correction=True)))

    def test_qubes_packet_is_decoded_before_number_recovery(self) -> None:
        """Decode the Qubes base85 wrapper before stripping its checksum."""
        packet = (int_to_bytes(44) + b'payload' + b'c' * FieldLength.PACKET_CHECKSUM)

        self.assertEqual(_best_effort_corrupt_packet_number(base64.b85encode(packet), gateway(qubes=True)), 44)

    def test_malformed_transport_has_no_best_effort_number(self) -> None:
        """Treat invalid Qubes and numbered-packet framing as unknown identity."""
        with patch('src.backend.receiver.packet_tracking.base64.b85decode', side_effect=ValueError):
            self.assertIsNone(_best_effort_corrupt_packet_number(b'bad', gateway(qubes=True)))

        with patch('src.backend.receiver.packet_tracking.separate_trailer', side_effect=TypeError):
            self.assertIsNone(_best_effort_corrupt_packet_number(b'bad', gateway(qubes=True)))


if __name__ == '__main__':
    unittest.main()
