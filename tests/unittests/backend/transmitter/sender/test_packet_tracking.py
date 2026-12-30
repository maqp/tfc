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

from datetime import datetime
from multiprocessing.queues import Queue as ProcessQueue
from queue import Queue
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import call, patch

# noinspection PyProtectedMember
from src.backend.transmitter.sender.packet_tracking import (
    _emit_tx_event,
    _is_sequence,
    command_queue_data,
    command_to_receiver_metadata,
    make_queued_tracking_context,
    message_to_receiver_metadata,
    metadata_for_tx_datagram,
    queue_relay_datagram,
    record_initial_send,
    relay_datagram_queue_data,
    resend_cached_packets_with_tracking,
    standard_message_queue_data,
    traffic_masking_tracking_context,
    unpack_command_queue_data,
    unpack_relay_datagram_queue_data,
    unpack_standard_message_queue_data,
)
from src.backend.transmitter.sender.public_key_input import PublicKeyInputUpdate
from src.common.crypto.pt_ct import LocalKeySetCT, MulticastFileCT
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.assembly_packet import CommandAssemblyPacket, FileAssemblyPacketUser, MessageAssemblyPacketUser
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.packet_tracking import (
    PacketDirection,
    PacketStatus,
    PacketTrackingEvent,
    PacketTrackingMetadata,
    PacketTrackingSignal,
    PacketTrafficDirection,
    PacketType,
)
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, CryptoVarLength, FieldLength, KeyLength
from src.common.types_compound import TrafficMaskingMessageQueueData
from src.common.types_custom import BoolAllowContactRequests, BoolLogAsPlaceHolder, BoolLogMessages, BytesMsgDeleteAt, BytesWindowUID, IntAutoreplayTimes
from src.common.utils.encoding import int_to_bytes, timestamp_to_bytes
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


COMMAND = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CryptoVarLength.PADDING))
MESSAGE = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + bytes(CryptoVarLength.PADDING))
FILE    = FileAssemblyPacketUser(AsmPacket.F_S_HEADER + bytes(CryptoVarLength.PADDING))
PROFILE = nick_to_profile_pub_key('Work')
ALICE   = nick_to_contact_pub_key('Alice')
BOB     = nick_to_contact_pub_key('Bob')

MESSAGE_METADATA = PacketTrackingMetadata(packet_type       =PacketType.MESSAGE,
                                          traffic_direction =PacketTrafficDirection.TO,
                                          nick              ='Alice',
                                          src_dst='alice')
COMMAND_METADATA = PacketTrackingMetadata(packet_type       = PacketType.COMMAND,
                                          traffic_direction = PacketTrafficDirection.TO,
                                          src_dst           = 'Receiver')


class TrackingQueues(TxQueue):
    """Expose deterministic synchronous queues for sender tracking helpers."""

    # noinspection PyMissingConstructor
    def __init__(self) -> None:
        self.packet_tracking_events : Queue[Any] = Queue()
        self.relay_packet           : Queue[Any] = Queue()


class GatewayRecorder:
    """Record replay operations at the gateway boundary."""

    def __init__(self) -> None:
        self.settings = SimpleNamespace(program_id='tx-tracking')
        self.replayed_packet_numbers : list[int] = []
        self.numbered_packets        : list[bytes] = []

        self.finished_sends = 0

    def finish_serial_send(self) -> None:
        """Record completion of all serial copies in one send."""
        self.finished_sends += 1

    def resend_cached_packet(self, packet_number: int) -> None:
        """Record an automatic replay by packet number."""
        self.replayed_packet_numbers.append(packet_number)

    def send_numbered_packet(self, packet: bytes) -> None:
        """Record an already-numbered cached packet."""
        self.numbered_packets.append(packet)


class TestTrackingMetadata(unittest.TestCase):
    """Test display metadata derived from real packets, identities, and datagrams."""

    def test_command_and_message_metadata_preserve_destination_and_packet_type(self) -> None:
        """Distinguish commands, messages, and traffic-masked files."""
        command = command_to_receiver_metadata()
        message = message_to_receiver_metadata(MESSAGE, ALICE, nick='Alice')
        file    = message_to_receiver_metadata(FILE, ALICE)

        self.assertEqual(command, COMMAND_METADATA)
        self.assertEqual(message.packet_type, PacketType.MESSAGE)
        self.assertEqual(message.nick, 'Alice')
        self.assertEqual(message.src_dst, ALICE.short_address)
        self.assertEqual(message.src_dst_full, ALICE.onion_address)
        self.assertEqual(file.packet_type, PacketType.TM_FILE)

    def test_direct_datagram_metadata_distinguishes_file_local_and_relay_routes(self) -> None:
        """Describe the destination and type owned by each direct datagram route."""
        file_datagram = DatagramFileMulticast(
            MulticastFileCT(b'x' * (KeyLength.XCHACHA20_NONCE
                                    + FieldLength.ENCODED_BOOLEAN
                                    + CryptoVarLength.POLY1305_TAG)),
            recipient_list=(ALICE,))
        local_datagram = DatagramReceiverLocalKey(LocalKeySetCT(b'l' * CompoundFieldLength.LOCAL_KEY_CT))
        relay_datagram = DatagramReceiverCommand.__new__(DatagramReceiverCommand)

        file_metadata  = metadata_for_tx_datagram(file_datagram)
        local_metadata = metadata_for_tx_datagram(local_datagram)
        relay_metadata = metadata_for_tx_datagram(relay_datagram)

        self.assertEqual((file_metadata.packet_type, file_metadata.src_dst),
                         (PacketType.MC_FILE, 'Receiver'))
        self.assertEqual((local_metadata.packet_type, local_metadata.src_dst),
                         (PacketType.COMMAND, 'Receiver'))
        self.assertEqual((relay_metadata.packet_type, relay_metadata.src_dst),
                         (PacketType.COMMAND, 'Relay'))


class TestTrackingEvents(unittest.TestCase):
    """Test queued, initial, automatic, and manual replay event sequences."""

    def test_queued_context_uses_one_correlation_id_and_emits_complete_event(self) -> None:
        """Return the supplied metadata alongside the generated tracking correlation."""
        tracking       = Queue[PacketTrackingEvent]()
        event_queue    = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, tracking))
        correlation_id = b'Q' * 16

        with patch('src.backend.transmitter.sender.packet_tracking.os.urandom', return_value=correlation_id):
            metadata, returned_id = make_queued_tracking_context(event_queue, MESSAGE_METADATA)

        event = tracking.get_nowait()
        self.assertIs(metadata, MESSAGE_METADATA)
        self.assertEqual(returned_id, correlation_id)
        self.assertEqual(event.direction, PacketDirection.TX_TO_RELAY)
        self.assertEqual(event.status, PacketStatus.QUEUED)
        self.assertIsNone(event.packet_id)
        self.assertIs(event.metadata, MESSAGE_METADATA)
        self.assertEqual(event.correlation_id, correlation_id)

    def test_initial_send_tracks_each_configured_copy_and_clamps_zero(self) -> None:
        """Emit ordered progress and request every replay after the initial write."""
        gateway     = GatewayRecorder()
        tracking    = Queue[PacketTrackingEvent]()
        event_queue = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, tracking))
        with patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event') as persist:
            record_initial_send(event_queue, cast(Gateway, cast(object, gateway)), 7, IntAutoreplayTimes(3),
                                metadata=MESSAGE_METADATA, correlation_id=b'id')

        events = [tracking.get_nowait() for _ in range(4)]
        self.assertEqual([event.status for event in events],
                         [PacketStatus.SENDING, PacketStatus.SENDING,
                          PacketStatus.SENDING, PacketStatus.SENT])
        self.assertEqual([event.progress_current for event in events], [1, 2, 3, 3])
        self.assertEqual([event.progress_total   for event in events], [3, 3, 3, 3])
        self.assertEqual(gateway.replayed_packet_numbers, [7, 7])
        self.assertEqual(persist.call_count, 4)
        self.assertEqual(gateway.finished_sends, 1)

        clamped     = Queue[PacketTrackingEvent]()
        event_queue = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, clamped))
        with patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event'):
            record_initial_send(event_queue, cast(Gateway, cast(object, gateway)), 8, IntAutoreplayTimes(0))
        self.assertEqual([clamped.get_nowait().status, clamped.get_nowait().status],
                         [PacketStatus.SENDING, PacketStatus.SENT])
        self.assertEqual(gateway.finished_sends, 2)

    def test_emit_persists_with_namespace_and_allows_absent_gui_queue(self) -> None:
        """Persist optional history independently from delivery to the GUI queue."""
        with patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event') as persist:
            _emit_tx_event(None, PacketStatus.SENT, 4, namespace='tx')
            event = persist.call_args.args[1]
            self.assertEqual(persist.call_args.args[0], 'tx')
            self.assertIsInstance(event.timestamp, datetime)
            self.assertEqual(event.packet_id, 4)
            self.assertEqual(event.direction, PacketDirection.TX_TO_RELAY)

        tracking    = Queue[PacketTrackingEvent]()
        event_queue = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, tracking))
        with patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event') as persist:
            _emit_tx_event(event_queue, PacketStatus.SENDING, 5)
        persist.assert_not_called()
        self.assertEqual(tracking.get_nowait().packet_id, 5)

    def test_manual_resend_skips_missing_cache_entries_and_tracks_successes(self) -> None:
        """Continue across missing requested packets and count only sent ciphertexts."""
        gateway     = GatewayRecorder()
        tracking    = Queue[PacketTrackingEvent]()
        event_queue = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, tracking))
        cached_packet = int_to_bytes(2) + b'ciphertext'
        missing       = SoftError('missing')

        with patch('src.backend.transmitter.sender.packet_tracking.load_cached_outgoing_packet',
                   side_effect=[missing, cached_packet]), \
                patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event'):
            resent = resend_cached_packets_with_tracking(event_queue, cast(Gateway, cast(object, gateway)), [1, 2])

        self.assertEqual(resent, 1)
        self.assertEqual(gateway.numbered_packets, [cached_packet])
        events = [tracking.get_nowait(), tracking.get_nowait()]
        self.assertEqual([event.status for event in events], [PacketStatus.RESENDING, PacketStatus.SENT])
        self.assertEqual([event.packet_id for event in events], [2, 2])

    def test_manual_resend_range_sends_only_cached_packets_inside_requested_bounds(self) -> None:
        """Filter cached numbers by the requested range, including an empty intersection."""
        cases = (((1, 2, 4, 5), (2, 4)),
                 ((1, 5),       ()),
                 ((),           ()))
        for cached_numbers, expected_numbers in cases:
            with self.subTest(cached_numbers=cached_numbers):
                gateway = GatewayRecorder()
                packets = [int_to_bytes(number) + b'ciphertext' for number in expected_numbers]

                with patch('src.backend.transmitter.sender.packet_tracking.packet_numbers_from_cache',
                           return_value=cached_numbers) as cached, \
                        patch('src.backend.transmitter.sender.packet_tracking.load_cached_outgoing_packet',
                              side_effect=packets) as load, \
                        patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event') as persist:
                    resent = resend_cached_packets_with_tracking(None, cast(Gateway, cast(object, gateway)), range(2, 5))

                cached.assert_called_once_with(gateway.settings.program_id)
                self.assertEqual(load.call_args_list,
                                 [call(gateway.settings.program_id, number) for number in expected_numbers])
                self.assertEqual(resent, len(expected_numbers))
                self.assertEqual(gateway.numbered_packets, packets)
                self.assertEqual(persist.call_count, 2 * len(expected_numbers))

                events = iter(entry.args[1] for entry in persist.call_args_list)
                for number in expected_numbers:
                    resending = next(events)
                    sent      = next(events)
                    self.assertEqual((resending.packet_id, resending.status), (number, PacketStatus.RESENDING))
                    self.assertEqual((sent.packet_id, sent.status),           (number, PacketStatus.SENT))


class TestTrackingQueueData(unittest.TestCase):
    """Test tracked queue layouts and optional tracking context."""

    def test_profile_setup_queues_untracked_buffer_key_before_tracked_snapshot(self) -> None:
        """Deliver the storage key before Relay receives its profile snapshot."""
        queues = TrackingQueues()
        record = RelayProfileSetupRecord(onion_private_key = OnionServicePrivateKey(b'K' * 32),
                                         buffer_key        = BufferKey(b'B' * 32),
                                         confirmation_code = ConfirmationCode(b'C'),
                                         desired_online    = True)
        datagram = DatagramRelaySetupProfiles(profiles=(record,), allow_contact_requests=BoolAllowContactRequests(False))

        queue_relay_datagram(queues, datagram)

        bootstrap = queues.relay_packet.get_nowait()
        self.assertIsInstance(bootstrap, DatagramRelayBufferKey)
        self.assertIs(bootstrap.buffer_key, record.buffer_key)
        snapshot, metadata, correlation_id = unpack_relay_datagram_queue_data(queues.relay_packet.get_nowait())
        self.assertIs(snapshot, datagram)
        self.assertIsNotNone(metadata)
        assert metadata is not None
        self.assertEqual((metadata.packet_type, metadata.src_dst), (PacketType.COMMAND, 'Relay'))
        event = queues.packet_tracking_events.get_nowait()
        self.assertEqual(event.correlation_id, correlation_id)
        self.assertEqual(event.status, PacketStatus.QUEUED)
        self.assertTrue(queues.packet_tracking_events.empty())
        self.assertTrue(queues.relay_packet.empty())

    def test_local_key_is_queued_without_packet_log_context(self) -> None:
        """Keep Local Key bootstrap delivery outside the packet log."""
        queues   = TrackingQueues()
        datagram = DatagramReceiverLocalKey(LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT))

        queue_relay_datagram(queues, datagram)

        self.assertIs(queues.relay_packet.get_nowait(), datagram)
        self.assertTrue(queues.packet_tracking_events.empty())

    def test_public_key_input_update_unpacks_without_tracking_context(self) -> None:
        """Expose the draft snapshot for sending without adding packet-log metadata."""
        snapshot = DatagramRelayPartialMLKEM1024X448PublicKey(PROFILE, ALICE, b'ABC')
        for sync in (False, True):
            with self.subTest(sync=sync):
                self.assertEqual(unpack_relay_datagram_queue_data(PublicKeyInputUpdate(snapshot, sync)),
                                 (snapshot, None, None))

    def test_command_and_relay_queue_data_round_trip_tracking_context(self) -> None:
        """Preserve payload identity, metadata, and correlation fields."""
        datagram     = DatagramReceiverCommand.__new__(DatagramReceiverCommand)
        command_item = command_queue_data(COMMAND, COMMAND_METADATA, b'command-id', timestamp_to_bytes(datetime(2026, 1, 2)))
        relay_item   = relay_datagram_queue_data(datagram, COMMAND_METADATA, b'relay-id')

        self.assertEqual(unpack_command_queue_data(command_item), command_item[:3])
        self.assertEqual(unpack_relay_datagram_queue_data(relay_item), relay_item)

    def test_command_and_relay_unpackers_fall_back_for_untracked_or_invalid_context(self) -> None:
        """Treat untracked and malformed context tuples as plain queue values."""
        cases = ((unpack_command_queue_data, COMMAND),
                 (unpack_command_queue_data, (COMMAND, 'metadata', b'id')),
                 (unpack_command_queue_data, (COMMAND, COMMAND_METADATA, 'id')),
                 (unpack_relay_datagram_queue_data, b'raw'),
                 (unpack_relay_datagram_queue_data, (b'raw', 'metadata', b'id')),
                 (unpack_relay_datagram_queue_data, (b'raw', COMMAND_METADATA, 'id')))

        for unpack, value in cases:
            with self.subTest(unpack=unpack.__name__, value=value):
                self.assertEqual(unpack(value), (value, None, None))

    def test_queue_relay_datagram_uses_supplied_or_derived_metadata(self) -> None:
        """Attach a fresh correlation to both explicit and implicit metadata routes."""
        queues   = TrackingQueues()
        datagram = DatagramReceiverCommand.__new__(DatagramReceiverCommand)
        with patch('src.backend.transmitter.sender.packet_tracking.os.urandom',
                   side_effect=[b'A' * 16, b'B' * 16]):
            queue_relay_datagram(queues, datagram, COMMAND_METADATA)
            queue_relay_datagram(queues, datagram)

        explicit = queues.relay_packet.get_nowait()
        derived  = queues.relay_packet.get_nowait()
        self.assertEqual(explicit, (datagram, COMMAND_METADATA, b'A' * 16))
        self.assertEqual(derived[0], datagram)
        self.assertEqual((derived[1].packet_type, derived[1].src_dst), (PacketType.COMMAND, 'Relay'))
        self.assertEqual(derived[2], b'B' * 16)
        self.assertEqual(queues.packet_tracking_events.qsize(), 2)

    def test_standard_message_layout_supports_tracked_and_untracked_items(self) -> None:
        """Preserve base fields and encoded time with independently optional tracking."""
        base = (MESSAGE, PROFILE, ALICE,
                BoolLogMessages(True),
                BoolLogAsPlaceHolder(False),
                BytesWindowUID(b'window'))
        tracked = standard_message_queue_data(*base, MESSAGE_METADATA, b'id', timestamp_to_bytes(datetime(2026, 1, 2)), BytesMsgDeleteAt(bytes(8)))
        self.assertEqual(unpack_standard_message_queue_data(tracked), tracked)

        timestamp = timestamp_to_bytes(datetime(2026, 1, 2))
        cases = ((base + (None, None, timestamp, bytes(8)),             None,             None),
                 (base + ('bad metadata', None, timestamp, bytes(8)),   None,             None),
                 (base + (MESSAGE_METADATA, None, timestamp, bytes(8)), MESSAGE_METADATA, None),
                 (base + (MESSAGE_METADATA, 'bad id', timestamp, bytes(8)), MESSAGE_METADATA, None))
        for item, metadata, correlation_id in cases:
            with self.subTest(length=len(item)):
                unpacked = unpack_standard_message_queue_data(item)
                self.assertEqual(unpacked[:6], base)
                self.assertIs(unpacked[6], metadata)
                self.assertEqual(unpacked[7], correlation_id)

    def test_traffic_masking_layout_finds_only_matching_contact_context(self) -> None:
        """Return tracking context for the requested recipient without cross-attribution."""
        contexts = [(ALICE, MESSAGE_METADATA, b'alice'), (BOB, COMMAND_METADATA, b'bob')]
        item     = (MESSAGE,
                    BoolLogMessages(True),
                    BoolLogAsPlaceHolder(False),
                    b'batch',
                    2,
                    3,
                    contexts,
                    timestamp_to_bytes(datetime(2026, 1, 2)),
                    BytesMsgDeleteAt(bytes(8)))
        self.assertEqual(item, (MESSAGE, True, False, b'batch', 2, 3, contexts,
                                timestamp_to_bytes(datetime(2026, 1, 2)), bytes(8)))
        self.assertEqual(traffic_masking_tracking_context(item, BOB), (COMMAND_METADATA, b'bob'))
        self.assertEqual(traffic_masking_tracking_context(item, nick_to_contact_pub_key('Charlie')), (None, None))
        # Deliberately violate the queue schema to exercise malformed-record handling.
        truncated = cast(TrafficMaskingMessageQueueData, cast(object, item[:6]))
        invalid   = cast(TrafficMaskingMessageQueueData, cast(object, item[:6] + ('invalid',)))
        self.assertEqual(traffic_masking_tracking_context(truncated, ALICE), (None, None))
        self.assertEqual(traffic_masking_tracking_context(invalid,   ALICE), (None, None))

    def test_sequence_detection_excludes_scalar_byte_and_text_values(self) -> None:
        """Recognize indexable queue records without treating wire scalars as tuples."""
        for value in (b'bytes', bytearray(b'bytes'), 'text'):
            with self.subTest(value_type=type(value).__name__):
                self.assertFalse(_is_sequence(value))
        self.assertTrue(_is_sequence((1, 2)))
        self.assertTrue(_is_sequence([1, 2]))


if __name__ == '__main__':
    unittest.main()
