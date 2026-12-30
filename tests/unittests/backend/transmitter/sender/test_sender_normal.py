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
from typing import Any, Callable, cast
from unittest.mock import call, Mock, patch

from src.backend.transmitter.sender.public_key_input import PublicKeyInputSender, PublicKeyInputUpdate
from src.backend.transmitter.sender.sender_normal import (
    apply_sender_mode,
    get_latest_sender_mode,
    normal_sender,
    process_buffered_messages,
    process_command,
    process_key_mgmt_command,
    process_new_message,
    process_packet_history_clear,
    process_relay_packets,
    process_resend_packets,
    process_sender_setting_updates,
)
from src.common.crypto.pt_ct import CommandAssemblyPacketCT, CommandHeaderCT, LocalKeySetCT, MessageAssemblyPacketUserCT, MessageHeaderUserCT
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.assembly_packet import CommandAssemblyPacket, MessageAssemblyPacketUser
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.packet_tracking import PacketTrackingMetadata, PacketTrackingSignal, PacketTrafficDirection, PacketType
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, CryptoVarLength, KeyDBMgmt, LocalKeyDBMgmt, TFCSettingKey
from src.common.types_compound import NormalSenderMsgBuffer, ReplaySettingUpdate, StandardPacketQueueData
from src.common.types_custom import (
    BoolCachePacket,
    BoolLogAsPlaceHolder,
    BoolLogMessages,
    BoolRequireResends,
    BoolTrafficMasking,
    BytesMsgDeleteAt,
    BytesWindowUID,
    IntAutoreplayTimes,
)
from src.common.utils.encoding import timestamp_to_bytes
from src.database.db_local_key import LocalKeyDB
from src.database.db_settings import Settings
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


COMMAND = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CryptoVarLength.PADDING))
MESSAGE = MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + bytes(CryptoVarLength.PADDING))
PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')
METADATA = PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.TO, src_dst='Alice')
CORRELATION_ID = b'correlation-id'
WINDOW_BYTES = BytesWindowUID(b'window')


class SenderQueues(TxQueue):
    """Use the production queue schema with deterministic in-process queues."""

    # noinspection PyMissingConstructor
    def __init__(self) -> None:
        self.key_store_mgmt                         : Queue[Any] = Queue()
        self.local_key_mgmt                         : Queue[Any] = Queue()
        self.command_packet                         : Queue[Any] = Queue()
        self.relay_packet                           : Queue[Any] = Queue()
        self.sender_mode                            : Queue[Any] = Queue()
        self.sender_setting_update                  : Queue[Any] = Queue()
        self.message_packet                         : Queue[Any] = Queue()
        self.log_packet                             : Queue[Any] = Queue()
        self.packet_tracking_events                 : Queue[Any] = Queue()
        self.packet_tracking_history_clear_requests : Queue[Any] = Queue()
        self.resend_packet_numbers                  : Queue[Any] = Queue()
        self.to_monitor_proxy                       : Queue[Any] = Queue()
        self.to_process_monitor                     : Queue[Any] = Queue()


class SettingsFixture:
    """Mutable sender settings with the production update contract."""

    def __init__(self) -> None:
        self.traffic_masking  = BoolTrafficMasking(False)
        self.require_resends  = False
        self.autoreplay_times = IntAutoreplayTimes(1)
        self.updates: list[tuple[str, object]] = []

    def set_setting_value(self, key: str, value: object) -> None:
        """Apply and record a runtime setting update."""
        self.updates.append((key, value))
        setattr(self, key, value)


def message_queue_data() -> StandardPacketQueueData:
    """Return a real standard-message queue tuple with tracking context."""
    return (MESSAGE, PROFILE, CONTACT, BoolLogMessages(True), BoolLogAsPlaceHolder(False),
            WINDOW_BYTES, METADATA, CORRELATION_ID, timestamp_to_bytes(datetime(2026, 1, 2)), BytesMsgDeleteAt(bytes(8)))


def assert_soft_error(test: unittest.TestCase, message: str,
                      function: Callable[..., object], *args: object) -> None:
    """Assert the sender's internal control-flow exception."""
    with test.assertRaises(SoftError) as raised:
        function(*args)
    test.assertEqual(raised.exception.message, message)
    test.assertFalse(raised.exception.output)


class TestSenderModesAndManagement(unittest.TestCase):
    """Test mode selection and management queue priority helpers."""

    def test_latest_mode_drains_queue_and_apply_converts_to_bool(self) -> None:
        modes = cast('ProcessQueue[BoolTrafficMasking]', cast(object, Queue()))
        self.assertIsNone(get_latest_sender_mode(modes))
        modes.put(BoolTrafficMasking(True))
        modes.put(BoolTrafficMasking(False))
        self.assertFalse(get_latest_sender_mode(modes))
        settings = SettingsFixture()
        apply_sender_mode(cast(Settings, cast(object, settings)), BoolTrafficMasking(True))
        self.assertTrue(settings.traffic_masking)

    def test_key_management_processes_both_queues(self) -> None:
        queues, key_store, local_key_db = SenderQueues(), Mock(), Mock()
        queues.key_store_mgmt.put((KeyDBMgmt.CONFIRM_SYNC,))
        queues.local_key_mgmt.put((LocalKeyDBMgmt.WAIT_FOR_SYNC,))

        assert_soft_error(self, 'Key management command processing complete.',
                          process_key_mgmt_command, queues, key_store, local_key_db)
        key_store.manage.assert_called_once_with(queues, (KeyDBMgmt.CONFIRM_SYNC,))
        local_key_db.manage.assert_called_once_with(queues, (LocalKeyDBMgmt.WAIT_FOR_SYNC,))
        process_key_mgmt_command(queues, key_store, local_key_db)

    def test_setting_updates_are_drained_in_order(self) -> None:
        settings = SettingsFixture()
        updates  = cast('ProcessQueue[ReplaySettingUpdate]', cast(object, Queue()))
        updates.put((TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))
        updates.put((TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(3)))

        process_sender_setting_updates(cast(Settings, cast(object, settings)), updates)

        self.assertEqual(settings.updates, [('require_resends', True), ('autoreplay_times', 3)])
        self.assertTrue(settings.require_resends)
        self.assertEqual(settings.autoreplay_times, 3)

    @patch('src.backend.transmitter.sender.sender_normal.time.sleep')
    def test_loop_recovers_from_work_signal_then_switches_mode(self, sleep: Mock) -> None:
        queues, settings        = SenderQueues(), SettingsFixture()
        key_store, local_key_db = Mock(), Mock()
        gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(program_id='tx'))))
        buffer: NormalSenderMsgBuffer = {}
        queues.key_store_mgmt.put((KeyDBMgmt.CONFIRM_SYNC,))
        queues.sender_mode.put(BoolTrafficMasking(True))

        returned_settings, returned_buffer = normal_sender(
            queues, cast(Settings, cast(object, settings)), gateway, key_store, local_key_db, buffer)

        key_store.manage.assert_called_once_with(queues, (KeyDBMgmt.CONFIRM_SYNC,))
        self.assertIs(returned_settings, settings)
        self.assertIs(returned_buffer, buffer)
        self.assertTrue(settings.traffic_masking)
        sleep.assert_not_called()

    @patch('src.backend.transmitter.sender.sender_normal.time.sleep')
    @patch('src.backend.transmitter.sender.sender_normal.get_latest_sender_mode',
           side_effect=[None, BoolTrafficMasking(False), BoolTrafficMasking(True)])
    def test_loop_sleeps_while_no_mode_is_requested(self, latest_mode: Mock, sleep: Mock) -> None:
        queues, settings = SenderQueues(), SettingsFixture()
        gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(program_id='tx'))))
        queues.command_packet.put(COMMAND)
        sleep.side_effect = lambda _delay: (queues.command_packet.get_nowait()
                                             if queues.command_packet.qsize() else None)

        with patch('src.backend.transmitter.sender.sender_normal.process_command'):
            normal_sender(queues, cast(Settings, cast(object, settings)), gateway,
                          Mock(), Mock(), {})

        self.assertEqual(latest_mode.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(0.01), call(0.01), call(0.01)])


class TestSenderPacketProcessing(unittest.TestCase):
    """Test commands, relay datagrams, history clearing, and resends."""

    def test_buffer_key_bypasses_numbered_send_tracking_and_autoreplay(self) -> None:
        """Send Relay's storage key once without recording or caching it."""
        queues, gateway = SenderQueues(), Mock()
        datagram = DatagramRelayBufferKey(BufferKey(b'k' * 32))
        queues.relay_packet.put(datagram)

        with (patch('src.backend.transmitter.sender.sender_normal.record_initial_send') as record,
              patch('src.backend.transmitter.sender.sender_normal.monitor_proxy') as monitor):
            assert_soft_error(self, 'Relay packet processing complete.', process_relay_packets,
                              queues, gateway, PublicKeyInputSender(), IntAutoreplayTimes(3), BoolCachePacket(True))

        gateway.write.assert_called_once_with(datagram)
        record.assert_not_called()
        monitor.assert_called_once_with(queues, gateway)
        self.assertTrue(queues.relay_packet.empty())
        self.assertTrue(queues.packet_tracking_events.empty())

    def test_local_key_bypasses_numbered_send_tracking_and_autoreplay(self) -> None:
        """Deliver Local Key once without packet-log progress or cached replay."""
        queues, gateway = SenderQueues(), Mock()
        datagram = DatagramReceiverLocalKey(LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT))
        queues.relay_packet.put(datagram)

        with (patch('src.backend.transmitter.sender.sender_normal.record_initial_send') as record,
              patch('src.backend.transmitter.sender.sender_normal.monitor_proxy')):
            assert_soft_error(self, 'Relay packet processing complete.', process_relay_packets,
                              queues, gateway, PublicKeyInputSender(), IntAutoreplayTimes(3), BoolCachePacket(True))

        gateway.write_local_key.assert_called_once_with(datagram)
        gateway.write.assert_not_called()
        record.assert_not_called()
        self.assertTrue(queues.packet_tracking_events.empty())

    def test_command_sends_only_when_local_key_exists(self) -> None:
        queues, gateway = SenderQueues(), Mock()
        queues.command_packet.put((COMMAND, METADATA, CORRELATION_ID))
        local_key_db = SimpleNamespace(has_keyset=True)
        with patch('src.backend.transmitter.sender.sender_normal.send_command') as send:
            assert_soft_error(self, 'Command processing complete.', process_command,
                              queues, local_key_db, gateway, IntAutoreplayTimes(2), BoolCachePacket(True))
        send.assert_called_once_with(local_key_db, gateway, COMMAND, 2,
                                     cache_packet                   = True,
                                     packet_tracking_queue          = queues.packet_tracking_events,
                                     packet_tracking_metadata       = METADATA,
                                     packet_tracking_correlation_id = CORRELATION_ID)

        queues.command_packet.put(COMMAND)
        with patch('src.backend.transmitter.sender.sender_normal.send_command') as send:
            assert_soft_error(self, 'Command processing complete.', process_command,
                              queues, SimpleNamespace(has_keyset=False), gateway,
                              IntAutoreplayTimes(1), BoolCachePacket(False))
        send.assert_not_called()
        process_command(queues, cast(LocalKeyDB, cast(object, local_key_db)), gateway,
                        IntAutoreplayTimes(1), BoolCachePacket(False))

    def test_relay_packet_writes_tracks_and_monitors(self) -> None:
        queues, gateway = SenderQueues(), Mock()
        gateway.write.return_value = 9
        datagram = DatagramReceiverCommand(CommandHeaderCT(b'h'), CommandAssemblyPacketCT(b'p'))
        queues.relay_packet.put((datagram, METADATA, CORRELATION_ID))

        with patch('src.backend.transmitter.sender.sender_normal.record_initial_send') as record, \
                patch('src.backend.transmitter.sender.sender_normal.monitor_proxy') as monitor:
            assert_soft_error(self, 'Relay packet processing complete.', process_relay_packets,
                              queues, gateway, PublicKeyInputSender(), IntAutoreplayTimes(2), BoolCachePacket(False))

        gateway.write.assert_called_once_with(datagram, cache_packet=True)
        record.assert_called_once_with(queues.packet_tracking_events, gateway, 9, 2,
                                       metadata=METADATA, correlation_id=CORRELATION_ID)
        monitor.assert_called_once_with(queues, gateway)
        process_relay_packets(queues, gateway, PublicKeyInputSender(), IntAutoreplayTimes(1), BoolCachePacket(False))

    def test_relay_uses_default_metadata_for_plain_queue_item(self) -> None:
        queues, gateway            = SenderQueues(), Mock()
        gateway.write.return_value = 4
        datagram                   = DatagramReceiverCommand(CommandHeaderCT(b'h'), CommandAssemblyPacketCT(b'p'))
        queues.relay_packet.put(datagram)

        with patch('src.backend.transmitter.sender.sender_normal.record_initial_send') as record, \
                patch('src.backend.transmitter.sender.sender_normal.monitor_proxy'):
            assert_soft_error(self, 'Relay packet processing complete.', process_relay_packets,
                              queues, gateway, PublicKeyInputSender(), IntAutoreplayTimes(1), BoolCachePacket(False))

        self.assertEqual(record.call_args.kwargs['metadata'].src_dst, 'Relay')
        self.assertIsNone(record.call_args.kwargs['correlation_id'])

    def test_public_key_updates_send_snapshot_then_edit_and_skip_unchanged_input(self) -> None:
        """Advance the draft baseline after sending and suppress redundant updates."""
        queues, gateway = SenderQueues(), Mock()
        sender = PublicKeyInputSender()
        initial = PublicKeyInputUpdate(DatagramRelayPartialMLKEM1024X448PublicKey(PROFILE, CONTACT, b'abc'), False)
        changed = PublicKeyInputUpdate(DatagramRelayPartialMLKEM1024X448PublicKey(PROFILE, CONTACT, b'abd'), False)
        gateway.write.return_value = 4

        with (patch('src.backend.transmitter.sender.sender_normal.record_initial_send') as record,
              patch('src.backend.transmitter.sender.sender_normal.monitor_proxy') as monitor):
            for update in (initial, changed):
                queues.relay_packet.put(update)
                assert_soft_error(self, 'Relay packet processing complete.', process_relay_packets,
                                  queues, gateway, sender, IntAutoreplayTimes(1), BoolCachePacket(False))
                self.assertIs(sender.last_sent[update.identity], update.snapshot)

            queues.relay_packet.put(changed)
            assert_soft_error(self, 'Public-key input unchanged.', process_relay_packets,
                              queues, gateway, sender, IntAutoreplayTimes(1), BoolCachePacket(False))

        self.assertIs(gateway.write.call_args_list[0].args[0], initial.snapshot)
        edit = gateway.write.call_args_list[1].args[0]
        self.assertIsInstance(edit, DatagramRelayPublicKeyEdit)
        self.assertEqual((edit.offset, edit.text), (2, b'd'))
        self.assertEqual(gateway.write.call_count, 2)
        self.assertEqual(record.call_count, 2)
        self.assertEqual(monitor.call_count, 2)

    def test_failed_public_key_send_preserves_last_completed_snapshot(self) -> None:
        """Keep the previous baseline when the gateway fails to send an edit."""
        queues, gateway = SenderQueues(), Mock()
        sender = PublicKeyInputSender()
        initial = PublicKeyInputUpdate(DatagramRelayPartialMLKEM1024X448PublicKey(PROFILE, CONTACT, b'abc'), False)
        changed = PublicKeyInputUpdate(DatagramRelayPartialMLKEM1024X448PublicKey(PROFILE, CONTACT, b'abd'), False)
        sender.complete(initial)
        queues.relay_packet.put(changed)
        gateway.write.side_effect = EOFError

        with self.assertRaises(EOFError):
            process_relay_packets(queues, gateway, sender, IntAutoreplayTimes(1), BoolCachePacket(False))

        self.assertIs(sender.last_sent[initial.identity], initial.snapshot)

    def test_clear_command_forgets_transmitted_public_key_input(self) -> None:
        """Require a fresh snapshot after clearing Relay's draft state."""
        queues, gateway = SenderQueues(), Mock()
        sender = PublicKeyInputSender()
        initial = PublicKeyInputUpdate(DatagramRelayPartialMLKEM1024X448PublicKey(PROFILE, CONTACT, b'abc'), False)
        sender.complete(initial)
        queues.relay_packet.put(DatagramRelayClearPublicKeyInput(PROFILE, CONTACT))
        with (patch('src.backend.transmitter.sender.sender_normal.record_initial_send'),
              patch('src.backend.transmitter.sender.sender_normal.monitor_proxy')):
            assert_soft_error(self, 'Relay packet processing complete.', process_relay_packets,
                              queues, gateway, sender, IntAutoreplayTimes(1), BoolCachePacket(False))

        self.assertNotIn(initial.identity, sender.last_sent)
        self.assertIs(sender.prepare(initial), initial.snapshot)

    def test_history_clear_waits_for_outbound_clear_packets(self) -> None:
        queues  = SenderQueues()
        gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(program_id='tx'))))
        queues.packet_tracking_history_clear_requests.put(True)
        queues.command_packet.put(COMMAND)
        with patch('src.backend.transmitter.sender.sender_normal.clear_packet_cache') as clear:
            process_packet_history_clear(queues, gateway)
            clear.assert_not_called()
            queues.command_packet.get_nowait()
            queues.relay_packet.put(DatagramReceiverCommand(CommandHeaderCT(b'h'),
                                                            CommandAssemblyPacketCT(b'p')))
            process_packet_history_clear(queues, gateway)
            clear.assert_not_called()
            queues.relay_packet.get_nowait()
            process_packet_history_clear(queues, gateway)
            clear.assert_called_once_with('tx')
        self.assertIs(queues.packet_tracking_events.get_nowait(), PacketTrackingSignal.CLEAR_HISTORY)
        process_packet_history_clear(queues, gateway)

    def test_resend_delegates_packet_numbers(self) -> None:
        queues, gateway = SenderQueues(), Mock()
        queues.resend_packet_numbers.put([3, 5])
        with patch('src.backend.transmitter.sender.sender_normal.resend_cached_packets_with_tracking') as resend:
            assert_soft_error(self, 'Packet resend processing complete.', process_resend_packets, queues, gateway)
        resend.assert_called_once_with(queues.packet_tracking_events, gateway, [3, 5])
        process_resend_packets(queues, gateway)


class TestSenderMessages(unittest.TestCase):
    """Test message buffering and recent-packet replay selection."""

    def test_loop_sends_waiting_messages_before_new_messages_when_keys_arrive(self) -> None:
        """Resume a conversation after key setup without losing or reordering packets."""
        queues, settings = SenderQueues(), SettingsFixture()
        settings_view    = cast(Settings, cast(object, settings))

        gateway, key_store, local_key_db = Mock(), Mock(), Mock()
        gateway.settings = SimpleNamespace(program_id='tx')
        gateway.write_message.side_effect = [1, 2, 3]
        key_store.has_keyset.return_value = False
        packets = [MessageAssemblyPacketUser(AsmPacket.M_S_HEADER + marker * CryptoVarLength.PADDING)
                   for marker in (b'1', b'2', b'3')]
        records = [(packet, *message_queue_data()[1:]) for packet in packets]
        buffer: dict[WindowUID, list[StandardPacketQueueData]] = {}

        # Both messages reach the sender before their recipient's keys exist.
        for record in records[:2]:
            queues.message_packet.put(record)
        queues.sender_mode.put(BoolTrafficMasking(True))
        with patch('src.backend.transmitter.sender.sender_normal.time.sleep'):
            _, returned_buffer = normal_sender(queues, settings_view, gateway, key_store, local_key_db, buffer)
        self.assertIs(returned_buffer, buffer)
        self.assertEqual(buffer[WindowUID(bytes(WINDOW_BYTES))], records[:2])
        gateway.write_message.assert_not_called()
        key_store.encrypt_and_sign_message.assert_not_called()
        self.assertTrue(queues.log_packet.empty())

        # Key management must run before draining history and the newer message.
        def make_keys_available(*_args: object) -> None:
            """Make pending messages sendable after key management runs."""
            key_store.has_keyset.return_value = True

        key_store.manage.side_effect = make_keys_available
        key_store.encrypt_and_sign_message.side_effect = [
            (MessageHeaderUserCT(b'header'), MessageAssemblyPacketUserCT(b'ciphertext-' + marker))
            for marker in (b'1', b'2', b'3')]
        queues.key_store_mgmt.put((KeyDBMgmt.CONFIRM_SYNC,))
        queues.message_packet.put(records[2])
        queues.sender_mode.put(BoolTrafficMasking(True))
        apply_sender_mode(settings_view, BoolTrafficMasking(False))
        with patch('src.backend.transmitter.sender.sender_normal.time.sleep'):
            normal_sender(queues, settings_view, gateway, key_store, local_key_db, buffer)

        key_store.manage.assert_called_once_with(queues, (KeyDBMgmt.CONFIRM_SYNC,))
        self.assertEqual(key_store.encrypt_and_sign_message.call_args_list,
                         [call(packet, CONTACT, PROFILE) for packet in packets])
        self.assertEqual([sent.args[0].ct_packet.ct_bytes
                          for sent in gateway.write_message.call_args_list],
                         [b'ciphertext-1', b'ciphertext-2', b'ciphertext-3'])
        self.assertEqual([queues.log_packet.get_nowait() for _ in packets],
                         [(PROFILE, CONTACT, packet, True, False, timestamp_to_bytes(datetime(2026, 1, 2)), bytes(8)) for packet in packets])
        self.assertTrue(queues.log_packet.empty())
        self.assertTrue(queues.message_packet.empty())
        self.assertEqual(buffer[WindowUID(bytes(WINDOW_BYTES))], [])

    def test_buffered_message_is_preserved_until_keys_exist_then_sent(self) -> None:
        queues, gateway, key_store = SenderQueues(), Mock(), Mock()
        uid = WindowUID(bytes(WINDOW_BYTES))

        buffer: NormalSenderMsgBuffer = {WindowUID(b'empty'): [], uid: [message_queue_data()]}

        key_store.has_keyset.side_effect = [False, True]

        with patch('src.backend.transmitter.sender.sender_normal.send_message') as send:
            process_buffered_messages(buffer, queues, key_store, gateway,
                                      IntAutoreplayTimes(1), BoolCachePacket(False))
            self.assertEqual(len(buffer[uid]), 1)
            assert_soft_error(self, 'Buffered message processing complete.', process_buffered_messages,
                              buffer, queues, key_store, gateway,
                              IntAutoreplayTimes(1), BoolCachePacket(False))
        self.assertEqual(buffer[uid], [])
        send.assert_called_once_with(key_store, gateway, queues.log_packet, MESSAGE, PROFILE, CONTACT,
                                     timestamp_to_bytes(datetime(2026, 1, 2)), bytes(8), True, False, 1,
                                     cache_packet                   = False,
                                     packet_tracking_queue          = queues.packet_tracking_events,
                                     packet_tracking_metadata       = METADATA,
                                     packet_tracking_correlation_id = CORRELATION_ID)

    def test_new_message_sends_or_buffers_by_key_availability(self) -> None:
        queues, gateway, key_store = SenderQueues(), Mock(), Mock()

        buffer: NormalSenderMsgBuffer = {}
        queues.message_packet.put(message_queue_data())
        key_store.has_keyset.return_value = False
        assert_soft_error(self, 'New message processing complete.', process_new_message,
                          buffer, queues, key_store, gateway,
                          IntAutoreplayTimes(1), BoolCachePacket(False))
        self.assertEqual(buffer[WindowUID(bytes(WINDOW_BYTES))], [message_queue_data()])

        queues.message_packet.put(message_queue_data())
        key_store.has_keyset.return_value = True
        with patch('src.backend.transmitter.sender.sender_normal.send_message') as send:
            assert_soft_error(self, 'New message processing complete.', process_new_message,
                              buffer, queues, key_store, gateway,
                              IntAutoreplayTimes(2), BoolCachePacket(True))
        send.assert_called_once_with(key_store, gateway, queues.log_packet, MESSAGE, PROFILE, CONTACT,
                                     timestamp_to_bytes(datetime(2026, 1, 2)), bytes(8), True, False, 2,
                                     cache_packet                   = True,
                                     packet_tracking_queue          = queues.packet_tracking_events,
                                     packet_tracking_metadata       = METADATA,
                                     packet_tracking_correlation_id = CORRELATION_ID)
        process_new_message(buffer, queues, key_store, gateway,
                            IntAutoreplayTimes(1), BoolCachePacket(False))


if __name__ == '__main__':
    unittest.main()
