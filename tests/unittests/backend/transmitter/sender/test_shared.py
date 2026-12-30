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
from unittest.mock import call, Mock, patch

from src.backend.transmitter.sender.shared import monitor_proxy, send_command, send_message
from src.common.crypto.pt_ct import (
    CommandAssemblyPacketCT,
    CommandHeaderCT,
    MessageAssemblyPacketUserCT,
    MessageHeaderUserCT,
    PassthroughFileCT,
    PassthroughFilePT,
)
from src.common.entities.assembly_packet import CommandAssemblyPacket, MessageAssemblyPacketUser
from src.common.gateway.gateway import Gateway
from src.common.packet_tracking import (
    PacketStatus,
    PacketTrackingEvent,
    PacketTrackingMetadata,
    PacketTrackingSignal,
    PacketTrafficDirection,
    PacketType,
)
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, CryptoVarLength, DatagramHeader, MonitorQueueSignal
from src.common.types_compound import LogQueueData
from src.common.types_custom import BoolCachePacket, BoolLogAsPlaceHolder, BoolLogMessages, BytesMsgDeleteAt, IntAutoreplayTimes
from src.common.utils.encoding import timestamp_to_bytes
from src.database.db_local_key import LocalKeyDB
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


COMMAND = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CryptoVarLength.PADDING))
MESSAGE = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + bytes(CryptoVarLength.PADDING))
PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')


class GatewayRecorder:
    """Record the dedicated encrypted-output boundary."""

    def __init__(self) -> None:
        """Initialize recorded writes and completion counts."""
        self.settings = SimpleNamespace(program_id='tx-test', local_testing_mode=True, data_diode_sockets=True)
        self.commands : list[tuple[DatagramReceiverCommand, BoolCachePacket]] = []
        self.messages : list[tuple[DatagramOutgoingMessage, BoolCachePacket]] = []
        self.resent   : list[int] = []

        self.completed = 0

    def write_command(self, datagram: DatagramReceiverCommand, *, cache_packet: BoolCachePacket) -> int:
        """Record a command datagram and return a stable packet number."""
        self.commands.append((datagram, cache_packet))
        return 17

    def write_message(self, datagram: DatagramOutgoingMessage, *, cache_packet: BoolCachePacket) -> int:
        """Record a message datagram and return a stable packet number."""
        self.messages.append((datagram, cache_packet))
        return 23

    def resend_cached_packet(self, packet_number: int) -> None:
        """Record an automatic replay request."""
        self.resent.append(packet_number)

    def finish_serial_send(self) -> None:
        """Record completion after all copies of a logical packet are sent."""
        self.completed += 1


class ProxyQueues(TxQueue):
    """Use synchronous queues for deterministic proxy forwarding tests."""

    # noinspection PyMissingConstructor
    def __init__(self) -> None:
        self.to_monitor_proxy   : Queue[Any] = Queue()
        self.to_process_monitor : Queue[Any] = Queue()


class TestSharedSender(unittest.TestCase):
    """Test encrypted datagrams, tracking, logging, and monitor forwarding."""

    def test_send_command_builds_real_datagram_and_tracks_replays(self) -> None:
        local_key_db = Mock()
        local_key_db.encrypt_and_sign_command.return_value = (CommandHeaderCT(b'header'),
                                                               CommandAssemblyPacketCT(b'packet'))
        gateway     = GatewayRecorder()
        tracking    = Queue[PacketTrackingEvent]()
        event_queue = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, tracking))
        metadata    = PacketTrackingMetadata(PacketType.COMMAND, PacketTrafficDirection.TO, src_dst='Receiver')

        send_command(local_key_db, cast(Gateway, cast(object, gateway)), COMMAND, IntAutoreplayTimes(2), BoolCachePacket(False),
                     event_queue, metadata, b'correlation')

        local_key_db.encrypt_and_sign_command.assert_called_once_with(COMMAND)
        datagram, cached = gateway.commands[0]
        self.assertIsInstance(datagram, DatagramReceiverCommand)
        self.assertEqual(datagram.ct_header.ct_bytes, b'header')
        self.assertEqual(datagram.ct_assembly_packet.ct_bytes, b'packet')
        self.assertTrue(cached)
        self.assertEqual(gateway.resent, [17])
        self.assertEqual(gateway.completed, 1)
        events = [tracking.get_nowait(), tracking.get_nowait(), tracking.get_nowait()]
        self.assertEqual([event.status for event in events],
                         [PacketStatus.SENDING, PacketStatus.SENDING, PacketStatus.SENT])
        self.assertTrue(all(event.metadata == metadata for event in events))
        self.assertTrue(all(event.correlation_id == b'correlation' for event in events))

    def test_send_command_encrypts_passthrough_file_and_writes_its_datagram(self) -> None:
        """Use the Passthrough encryption service and write the resulting ciphertext."""
        plaintext = PassthroughFilePT(b'\x00report.txt\x00contents')
        header_ct = CommandHeaderCT(b'h' * CompoundFieldLength.CT_HEADER)
        file_ct   = PassthroughFileCT(b'f' * (DatagramFilePassthrough.CT_OVERHEAD + len(plaintext.pt_bytes)))

        local_key_db = Mock(spec=LocalKeyDB)
        gateway      = Mock(spec=Gateway)
        local_key_db.encrypt_passthrough_file.return_value = (header_ct, file_ct)
        with patch('src.backend.transmitter.sender.shared.record_initial_send'):
            send_command(local_key_db, gateway, plaintext)

        local_key_db.encrypt_passthrough_file.assert_called_once_with(plaintext)
        local_key_db.encrypt_and_sign_command.assert_not_called()
        gateway.write_command.assert_called_once()
        datagram = gateway.write_command.call_args.args[0]
        self.assertIsInstance(datagram, DatagramFilePassthrough)
        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.PASSTHROUGH_FILE + header_ct.ct_bytes + file_ct.ct_bytes)

    def test_send_message_builds_real_datagram_tracks_and_logs(self) -> None:
        key_store = Mock()
        key_store.encrypt_and_sign_message.return_value = (MessageHeaderUserCT(b'header'),
                                                           MessageAssemblyPacketUserCT(b'packet'))
        gateway     = GatewayRecorder()
        tracking    = Queue[PacketTrackingEvent]()
        event_queue = cast('ProcessQueue[PacketTrackingEvent | PacketTrackingSignal]', cast(object, tracking))
        log_queue   = cast('ProcessQueue[LogQueueData]', cast(object, Queue()))

        send_message(key_store, cast(Gateway, cast(object, gateway)), log_queue, MESSAGE, PROFILE, CONTACT,
                     timestamp_to_bytes(datetime(2026, 1, 2)),
                     BytesMsgDeleteAt(bytes(8)),
                     BoolLogMessages(True), BoolLogAsPlaceHolder(False),
                     packet_tracking_queue=event_queue)

        key_store.encrypt_and_sign_message.assert_called_once_with(MESSAGE, CONTACT, PROFILE)
        datagram, cached = gateway.messages[0]
        self.assertIsInstance(datagram, DatagramOutgoingMessage)
        self.assertEqual(datagram.pub_key_contact, CONTACT)
        self.assertEqual(datagram.profile_pub_key, PROFILE)
        self.assertFalse(cached)
        self.assertEqual(gateway.completed, 1)
        self.assertEqual(log_queue.get_nowait(), (PROFILE, CONTACT, MESSAGE, True, False, timestamp_to_bytes(datetime(2026, 1, 2)), bytes(8)))

        events = [tracking.get_nowait(), tracking.get_nowait()]
        self.assertEqual([event.status for event in events], [PacketStatus.SENDING, PacketStatus.SENT])
        metadata = events[0].metadata
        assert metadata is not None
        self.assertEqual(metadata.packet_type, PacketType.MESSAGE)
        self.assertEqual(metadata.src_dst_full, CONTACT.onion_address)

    def test_type_guards_run_before_encryption(self) -> None:
        """Reject crossed packet and identity roles at the security boundary."""
        gateway, service = GatewayRecorder(), Mock()

        timestamp = timestamp_to_bytes(datetime(2026, 1, 2))
        cases = ((send_command, (service, gateway, MESSAGE),                                         'Received packet was not CommandAssemblyPacket'),
                 (send_message, (service, gateway, Queue(), COMMAND, PROFILE, CONTACT, timestamp, bytes(8), True, False), 'Received assembly packet was not MessageAssemblyPacket'),
                 (send_message, (service, gateway, Queue(), MESSAGE, CONTACT, CONTACT, timestamp, bytes(8), True, False), 'Received profile key was invalid.'),
                 (send_message, (service, gateway, Queue(), MESSAGE, PROFILE, PROFILE, timestamp, bytes(8), True, False), 'Received contact key was invalid.'))

        for function, arguments, message in cases:
            with self.subTest(message=message), \
                    patch('src.backend.transmitter.sender.shared.CriticalError',
                          side_effect=lambda text: RuntimeError(text)):
                with self.assertRaisesRegex(RuntimeError, message.replace('.', r'\.')):
                    function(*arguments)
        service.encrypt_and_sign_command.assert_not_called()
        service.encrypt_and_sign_message.assert_not_called()

    def test_monitor_proxy_forwards_signal_after_environment_delays(self) -> None:
        queues  = ProxyQueues()
        gateway = GatewayRecorder()
        with patch('src.backend.transmitter.sender.shared.time.sleep') as sleep:
            monitor_proxy(queues, cast(Gateway, cast(object, gateway)))
            sleep.assert_not_called()
            queues.to_monitor_proxy.put(MonitorQueueSignal.EXIT)
            monitor_proxy(queues, cast(Gateway, cast(object, gateway)))

        self.assertEqual(sleep.call_args_list, [call(0.1), call(1.5)])
        self.assertIs(queues.to_process_monitor.get_nowait(), MonitorQueueSignal.EXIT)


if __name__ == '__main__':
    unittest.main()
