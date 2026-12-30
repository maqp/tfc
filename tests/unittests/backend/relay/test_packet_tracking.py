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
from unittest import mock

# noinspection PyProtectedMember
from src.backend.relay.packet_tracking import (
    _best_effort_corrupt_packet_number,
    _short_address_from_payload,
    _source_file_recipients_from_payload,
    emit_relay_source_blocked,
    emit_relay_source_corrupt,
    emit_relay_source_corrupt_packet_id,
    emit_relay_source_missed,
    emit_relay_source_received,
    record_relay_destination_send,
    relay_destination_metadata,
    relay_source_metadata,
    write_rxp_datagram_with_tracking,
)
from src.backend.relay.relay_program import RelayProgram
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.common.statics import DatagramHeader, FieldLength, ProgramID
from src.common.types_custom import IntAutoreplayTimes
from src.common.utils.encoding import int_to_bytes
from src.datagrams.datagram import Datagram
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from tests.factories import nick_to_contact_pub_key


NOW = datetime(2026, 2, 3, 4, 5, 6)


def gateway(*, qubes: bool = False, error_correction: bool = False) -> Any:
    """Create the Gateway surface used by tracking helpers."""
    settings = SimpleNamespace(program_id=ProgramID.RP,
                               qubes=qubes,
                               session_serial_error_correction=error_correction)
    value = mock.Mock()
    value.settings = settings
    return value


def typed_mock(cls: type[Any], **attributes: Any) -> Any:
    """Create an isinstance-compatible mock with selected public fields."""
    value = mock.Mock(spec=cls)
    for name, attribute in attributes.items():
        setattr(value, name, attribute)
    return value


class TestRelayPacketMetadata(unittest.TestCase):
    """Test display-safe metadata classification at both Relay boundaries."""

    def test_destination_command_origins_are_classified_exactly(self) -> None:
        """Distinguish Source-originated and Relay-originated control traffic."""
        source_expected = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.FROM, src_dst='Source')
        relay_expected  = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.FROM, src_dst='Relay')

        for cls in (DatagramReceiverLocalKey, DatagramReceiverCommand):
            with unittest.TestCase.subTest(self, cls=cls):
                self.assertEqual(relay_destination_metadata(typed_mock(cls)), source_expected)

        for cls in (DatagramContactOnlineStatus, DatagramWhoisGroupMember):
            with unittest.TestCase.subTest(self, cls=cls):
                self.assertEqual(relay_destination_metadata(typed_mock(cls)), relay_expected)

    def test_destination_message_and_file_metadata_preserves_contact_direction(self) -> None:
        """Expose only the contact account and the correct traffic direction/type."""
        contact = nick_to_contact_pub_key('Alice')
        cases = ((DatagramOutgoingMessage,       PacketType.MESSAGE, PacketTrafficDirection.TO),
                 (DatagramIncomingMessage,       PacketType.MESSAGE, PacketTrafficDirection.FROM),
                 (DatagramFileMulticastFragment, PacketType.MC_FILE, PacketTrafficDirection.FROM))
        for cls, packet_type, direction in cases:
            with unittest.TestCase.subTest(self, cls=cls):
                datagram = typed_mock(cls, pub_key_contact=contact)
                self.assertEqual(relay_destination_metadata(datagram),
                                 PacketTrackingMetadata(packet_type,
                                                        direction,
                                                        src_dst      = contact.short_address,
                                                        src_dst_full = contact.onion_address))

    def test_destination_unknown_datagram_falls_back_to_relay_command(self) -> None:
        """Give unclassified Relay datagrams a safe generic label."""
        self.assertEqual(relay_destination_metadata(cast(Datagram, object())),
                         PacketTrackingMetadata(PacketType.COMMAND,
                                                PacketTrafficDirection.FROM,
                                                src_dst='Relay'))

    def test_source_command_and_unknown_headers_use_safe_fixed_labels(self) -> None:
        """Classify Receiver controls and unknown Relay controls without payload parsing."""
        receiver = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.TO, src_dst='Receiver')
        relay    = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.TO, src_dst='Relay')

        for header in (DatagramHeader.LOCAL_KEY, DatagramHeader.COMMAND):
            self.assertEqual(relay_source_metadata(header, b'ignored'), receiver)
        self.assertEqual(relay_source_metadata(b'?', b'ignored'), relay)

    def test_source_message_and_public_key_metadata_extracts_valid_address(self) -> None:
        """Decode destination identity for message and key-delivery headers."""
        contact = nick_to_contact_pub_key('Alice')
        payload = contact.serialize() + b'payload'

        for header, packet_type in ((DatagramHeader.MESSAGE,           PacketType.MESSAGE),
                                    (DatagramHeader.HYBRID_PUBLIC_KEY, PacketType.COMMAND)):
            with unittest.TestCase.subTest(self, header=header):
                self.assertEqual(relay_source_metadata(header, payload),
                                 PacketTrackingMetadata(packet_type,
                                                        PacketTrafficDirection.TO,
                                                        src_dst      = contact.short_address,
                                                        src_dst_full = contact.onion_address))

    def test_invalid_source_address_is_redacted(self) -> None:
        """Do not expose malformed address bytes as packet metadata."""
        self.assertEqual(_short_address_from_payload(b'x'), ('', ''))
        self.assertEqual(relay_source_metadata(DatagramHeader.MESSAGE, b'x'),
                         PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.TO,
                                                src_dst='', src_dst_full=''))

    def test_source_file_metadata_distinguishes_one_many_and_invalid_recipients(self) -> None:
        """Show a single account, a bounded count, or a generic fallback."""
        contact      = nick_to_contact_pub_key('Alice')
        one_payload  = int_to_bytes(1) + contact.serialize()
        many_payload = int_to_bytes(3) + b'ignored'

        self.assertEqual(_source_file_recipients_from_payload(one_payload),
                         (contact.short_address, contact.onion_address))
        self.assertEqual(_source_file_recipients_from_payload(many_payload), ('3 Receivers', ''))
        self.assertEqual(_source_file_recipients_from_payload(int_to_bytes(0)), ('Receiver', ''))

        with mock.patch('src.backend.relay.packet_tracking.bytes_to_int', side_effect=ValueError):
            self.assertEqual(_source_file_recipients_from_payload(b'ignored'), ('Receiver', ''))
        self.assertEqual(relay_source_metadata(DatagramHeader.FILE, many_payload),
                         PacketTrackingMetadata(PacketType.MC_FILE, PacketTrafficDirection.TO,
                                                src_dst='3 Receivers', src_dst_full=''))


class TestRelaySourceTracking(unittest.TestCase):
    """Test received, missed, corrupt, and blocked Source events."""

    def setUp(self) -> None:
        """Create a synchronous event queue."""
        self.events = cast('ProcessQueue[PacketTrackingEvent]', cast(object, queue.Queue()))

    def test_received_event_contains_metadata_and_persists_when_drained(self) -> None:
        """Preserve packet identity and metadata through encrypted persistence at the GUI drain."""
        contact = nick_to_contact_pub_key('Alice')
        emit_relay_source_received(self.events, NOW, 7, DatagramHeader.MESSAGE, contact.serialize())

        event = self.events.get_nowait()
        self.assertEqual((event.direction, event.status, event.timestamp, event.packet_id),
                         (PacketDirection.RELAY_FROM_SOURCE, PacketStatus.RECEIVED, NOW, 7))
        self.assertIsNotNone(event.metadata)
        self.assertEqual(cast(PacketTrackingMetadata, event.metadata).src_dst_full, contact.onion_address)
        relay = typed_mock(RelayProgram,
                           buffer_key=BufferKey(b'B' * 32),
                           launch_arguments=SimpleNamespace(program_id=ProgramID.RP),
                           queues=SimpleNamespace(packet_tracking_events=self.events))
        relay._drain_queue.return_value = [event]
        with mock.patch('src.backend.relay.relay_program.persist_packet_tracking_event') as persist:
            self.assertEqual(RelayProgram.drain_packet_tracking_events(relay), [event])
        persist.assert_called_once_with(ProgramID.RP, event, buffer_key=relay.buffer_key)

    def test_missed_blocked_and_corrupt_id_events_preserve_exact_fields(self) -> None:
        """Emit sparse shadow, dependency, and correlation-resolution rows."""
        emit_relay_source_missed(self.events, NOW, 8)
        emit_relay_source_blocked(self.events, NOW, 9, 8)
        emit_relay_source_corrupt_packet_id(self.events, NOW, 10, b'correlation')

        missed, blocked, corrupt = [self.events.get_nowait() for _ in range(3)]
        self.assertEqual((missed.status, missed.packet_id), (PacketStatus.MISSED, 8))

        self.assertEqual((blocked.status, blocked.packet_id, blocked.blocked_by_packet_id),
                         (PacketStatus.BLOCKED, 9, 8))
        self.assertEqual((corrupt.status, corrupt.packet_id, corrupt.correlation_id),
                         (PacketStatus.CORRUPT, 10, b'correlation'))

    def test_corrupt_packet_uses_best_effort_id_or_random_correlation(self) -> None:
        """Prefer a recoverable number and otherwise correlate a later inferred ID."""
        numbered       = int_to_bytes(17) + b'payload'
        packet         = numbered + b'c' * FieldLength.PACKET_CHECKSUM
        direct_gateway = gateway(qubes=True)

        recovered = emit_relay_source_corrupt(self.events, NOW, base64.b85encode(packet), direct_gateway)
        with mock.patch('src.backend.relay.packet_tracking.os.urandom', return_value=b'r' * 16):
            unknown = emit_relay_source_corrupt(self.events, NOW, b'bad', gateway(error_correction=True))

        recovered_event = self.events.get_nowait()
        unknown_event   = self.events.get_nowait()
        self.assertEqual(recovered, (17, None))
        self.assertTrue(recovered_event.best_effort_packet_id)
        self.assertEqual(unknown, (None, b'r' * 16))
        self.assertEqual(unknown_event.correlation_id, b'r' * 16)
        self.assertFalse(unknown_event.best_effort_packet_id)

    def test_event_without_a_gui_queue_does_not_persist(self) -> None:
        """Leave storage to the key-owning drain when no GUI event queue exists."""
        with mock.patch('src.backend.relay.relay_program.persist_packet_tracking_event') as persist:
            emit_relay_source_missed(None, NOW, 4)
            relay_gateway = gateway()
            record_relay_destination_send(None, relay_gateway, int_to_bytes(4) + b'packet', IntAutoreplayTimes(2))
        relay_gateway.send_numbered_packet.assert_called_once_with(int_to_bytes(4) + b'packet', finish=False)
        persist.assert_not_called()


class TestRelayDestinationTracking(unittest.TestCase):
    """Test destination writes, autoreplay, and progress events."""

    def setUp(self) -> None:
        """Create a synchronous event queue and configured gateway mock."""
        self.events = cast('ProcessQueue[PacketTrackingEvent]', cast(object, queue.Queue()))
        self.gateway = gateway()

    def test_write_records_exact_datagram_arguments_and_send_progress(self) -> None:
        """Return the assigned number and emit all configured resend progress."""
        contact  = nick_to_contact_pub_key('Alice')
        datagram = typed_mock(DatagramOutgoingMessage, pub_key_contact=contact)
        packet = int_to_bytes(21) + b'packet'
        self.gateway.write_rxp_datagram.return_value = packet

        with mock.patch('src.backend.relay.packet_tracking.datetime') as dt:
            dt.now.return_value = NOW
            packet_number = write_rxp_datagram_with_tracking(self.events,
                                                              self.gateway,
                                                              datagram,
                                                              IntAutoreplayTimes(3))

        self.assertEqual(packet_number, 21)
        self.gateway.write_rxp_datagram.assert_called_once_with(datagram)
        self.assertEqual(self.gateway.send_numbered_packet.call_args_list,
                         [mock.call(packet, finish=False), mock.call(packet, finish=False)])
        events = [self.events.get_nowait() for _ in range(4)]
        self.assertEqual([(event.status, event.progress_current, event.progress_total) for event in events],
                         [(PacketStatus.SENDING, 1, 3),
                          (PacketStatus.SENDING, 2, 3),
                          (PacketStatus.SENDING, 3, 3),
                          (PacketStatus.SENT,    3, 3)])
        self.assertTrue(all(cast(PacketTrackingMetadata, event.metadata).src_dst_full == contact.onion_address
                            for event in events))

    def test_zero_replays_still_records_one_initial_send_and_completion(self) -> None:
        """Clamp invalidly low replay settings to the already-performed write."""
        metadata = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.FROM, src_dst='custom')

        record_relay_destination_send(self.events,
                                      self.gateway,
                                      int_to_bytes(2) + b'packet',
                                      IntAutoreplayTimes(0),
                                      metadata=metadata)

        sending, sent = self.events.get_nowait(), self.events.get_nowait()
        self.assertEqual((sending.progress_current, sending.progress_total), (1, 1))
        self.assertEqual(sent.metadata, metadata)
        self.gateway.send_numbered_packet.assert_not_called()

    def test_destination_events_persist_when_drained_with_the_buffer_key(self) -> None:
        """Persist queued progress under the shared Relay storage key."""
        record_relay_destination_send(self.events, self.gateway, int_to_bytes(5) + b'packet', IntAutoreplayTimes(1))
        events = [self.events.get_nowait() for _ in range(2)]
        relay = typed_mock(RelayProgram,
                           buffer_key=BufferKey(b'B' * 32),
                           launch_arguments=SimpleNamespace(program_id=ProgramID.RP),
                           queues=SimpleNamespace(packet_tracking_events=self.events))
        relay._drain_queue.return_value = events
        with mock.patch('src.backend.relay.relay_program.persist_packet_tracking_event') as persist:
            self.assertEqual(RelayProgram.drain_packet_tracking_events(relay), events)
        self.assertEqual(persist.call_args_list,
                         [mock.call(ProgramID.RP, event, buffer_key=relay.buffer_key) for event in events])

    def test_destination_events_skip_persistence_without_the_buffer_key(self) -> None:
        """Deliver progress to the GUI without writing unencrypted Relay history."""
        record_relay_destination_send(self.events, self.gateway, int_to_bytes(6) + b'packet', IntAutoreplayTimes(1))
        events = [self.events.get_nowait() for _ in range(2)]
        relay = typed_mock(RelayProgram, buffer_key=None,
                           queues=SimpleNamespace(packet_tracking_events=self.events))
        relay._drain_queue.return_value = events
        with mock.patch('src.backend.relay.relay_program.persist_packet_tracking_event') as persist:
            self.assertEqual(RelayProgram.drain_packet_tracking_events(relay), events)
        persist.assert_not_called()
        self.assertEqual([event.status for event in events], [PacketStatus.SENDING, PacketStatus.SENT])


class TestCorruptPacketNumberRecovery(unittest.TestCase):
    """Test the bounded best-effort parser for corrupt transport packets."""

    def test_serial_error_correction_disables_guessing_outside_qubes(self) -> None:
        """Avoid reading a number before Reed-Solomon recovery has completed."""
        self.assertIsNone(_best_effort_corrupt_packet_number(b'ignored', gateway(error_correction=True)))

    def test_qubes_packet_is_base85_decoded_before_number_recovery(self) -> None:
        """Decode the Qubes transport wrapper before stripping checksum bytes."""
        packet = int_to_bytes(44) + b'payload' + b'c' * FieldLength.PACKET_CHECKSUM

        self.assertEqual(_best_effort_corrupt_packet_number(base64.b85encode(packet), gateway(qubes=True)), 44)

    def test_malformed_transport_returns_no_best_effort_number(self) -> None:
        """Treat invalid Qubes and numbered packet framing as unknown identity."""
        with mock.patch('src.backend.relay.packet_tracking.base64.b85decode', side_effect=ValueError):
            self.assertIsNone(_best_effort_corrupt_packet_number(b'bad', gateway(qubes=True)))
        with mock.patch('src.backend.relay.packet_tracking.separate_trailer', side_effect=TypeError):
            self.assertIsNone(_best_effort_corrupt_packet_number(b'bad', gateway(qubes=True)))
