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

from contextlib import nullcontext
from queue import Queue
from typing import Any, cast
from unittest.mock import Mock, patch

from src.backend.transmitter.queue_packet.queue_packet import TM_NOISE_BATCH_ID
from src.backend.transmitter.sender.sender_traffic_masking import (
    acknowledge_no_longer_cancelable_batch,
    HideRunTime,
    switch_to_normal_mode,
    traffic_masking_sender,
)
from src.common.entities.assembly_packet import CommandAssemblyPacket, MessageAssemblyPacket
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CryptoVarLength, CTDelayType, TFCSettingKey
from src.common.types_compound import CommandPacketQueueData, RelayPacketQueueData, TrafficMaskingMessageQueueData
from src.common.types_custom import (
    BoolLogAsPlaceHolder,
    BoolLogMessages,
    BoolRequireResends,
    BoolTrafficMasking,
    BytesMsgDeleteAt,
    BytesMsgTimestamp,
    FloatTMRandomDelay,
    FloatTMStaticDelay,
    IntAutoreplayTimes,
)
from src.database.db_settings import Settings
from tests.factories import create_contact


class StopSender(BaseException):
    """Stop a deliberately unbounded sender after its asserted boundary."""


def create_queues() -> TxQueue:
    """Construct the real transmitter queue wrapper with synchronous queues."""
    with patch('src.common.queues.Queue', Queue):
        return TxQueue()


def create_settings(*, masking: bool = True) -> Settings:
    """Create real settings carrying every field consumed by the sender loop."""
    settings                  = Settings.__new__(Settings)
    settings.traffic_masking  = BoolTrafficMasking(masking)
    settings.require_resends  = BoolRequireResends(False)
    settings.autoreplay_times = IntAutoreplayTimes(1)
    settings.tm_static_delay  = FloatTMStaticDelay(0.0)
    settings.tm_random_delay  = FloatTMRandomDelay(0.0)
    return settings


def message_record(*,
                   batch_id : bytes = TM_NOISE_BATCH_ID,
                   index    : int = 0,
                   count    : int = 1
                   ) -> TrafficMaskingMessageQueueData:
    """Build one real masked-message queue record."""
    packet = MessageAssemblyPacket(AsmPacket.P_N_HEADER + bytes(CryptoVarLength.PADDING))
    return (packet, BoolLogMessages(True), BoolLogAsPlaceHolder(False), batch_id, index, count, [],
            BytesMsgTimestamp(b'TIME'), BytesMsgDeleteAt(bytes(8)))


class TestTrafficMaskingHelpers(unittest.TestCase):
    """Test safe mode switching, cancellation acknowledgements, and runtime hiding."""

    def test_switch_waits_for_pending_data_then_applies_latest_mode(self) -> None:
        """Return standard settings only after all three protected queues drain."""
        settings = create_settings()
        queues   = create_queues()
        pending  = (queues.tm_message_packet, queues.tm_file_packet, queues.tm_command_packet)
        queues.tm_message_packet.put(message_record())
        queues.sender_mode.put(BoolTrafficMasking(False))
        self.assertIsNone(switch_to_normal_mode(settings, queues.sender_mode, pending))
        self.assertTrue(settings.traffic_masking)

        pending[0].get_nowait()
        self.assertIs(switch_to_normal_mode(settings, queues.sender_mode, pending), settings)
        self.assertFalse(settings.traffic_masking)

    def test_switch_ignores_absent_or_still_masked_mode(self) -> None:
        """Continue masked sending when no disabling mode update is available."""
        settings = create_settings()
        queues   = create_queues()
        pending  = (queues.tm_message_packet, queues.tm_file_packet, queues.tm_command_packet)
        self.assertIsNone(switch_to_normal_mode(settings, queues.sender_mode, pending))
        queues.sender_mode.put(BoolTrafficMasking(True))
        self.assertIsNone(switch_to_normal_mode(settings, queues.sender_mode, pending))
        self.assertTrue(settings.traffic_masking)

    def test_acknowledges_exact_cancellation_cutoff_only(self) -> None:
        """Acknowledge short and long batches at max(packet_count minus three, zero)."""
        queues = create_queues()
        cases = ((b'A' * 8,          0, 1, True),
                 (b'B' * 8,          1, 4, True),
                 (b'C' * 8,          0, 4, False),
                 (TM_NOISE_BATCH_ID, 0, 1, False))
        for batch_id, index, count, expected in cases:
            with self.subTest(batch_id=batch_id):
                acknowledge_no_longer_cancelable_batch(message_record(batch_id=batch_id, index=index, count=count), queues)
                if expected:
                    self.assertEqual(queues.tm_no_longer_cancelable.get_nowait(), batch_id)
                else:
                    self.assertTrue(queues.tm_no_longer_cancelable.empty())

    def test_ack_ignores_nonbytes_and_invalid_numeric_metadata(self) -> None:
        """Reject unsupported queue shapes without producing a false acknowledgement."""
        queues = create_queues()
        records = ((object(), True, False),
                   (object(), True, False, 'batch', 0, 1),
                   (object(), True, False, b'A' * 8, object(), 3),
                   (object(), True, False, b'A' * 8, 0, object()))
        for record in records:
            acknowledge_no_longer_cancelable_batch(cast(TrafficMaskingMessageQueueData, cast(object, record)), queues)
        self.assertTrue(queues.tm_no_longer_cancelable.empty())

    def test_hide_runtime_uses_static_and_sampled_delays_and_joins_thread(self) -> None:
        """Start and join the sleeper using explicit or sampled masking duration."""
        settings                 = create_settings()
        settings.tm_static_delay = FloatTMStaticDelay(2.0)
        settings.tm_random_delay = FloatTMRandomDelay(4.0)
        thread = Mock()
        with patch('src.backend.transmitter.sender.sender_traffic_masking.random.SystemRandom') as random_source, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.time.sleep') as sleep, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.threading.Thread',
                      return_value=thread) as thread_type:
            random_source.return_value.uniform.return_value = 1.5
            with HideRunTime(settings, CTDelayType.TRAFFIC_MASKING):
                pass
            random_source.return_value.uniform.assert_called_once_with(0, 4.0)
            thread_type.assert_called_once_with(target=sleep, args=(3.5,))
            thread.start.assert_called_once_with()
            thread.join.assert_called_once_with()

        with patch('src.backend.transmitter.sender.sender_traffic_masking.time.sleep') as sleep, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.threading.Thread',
                   return_value=thread) as thread_type:
            with HideRunTime(duration=0.25):
                pass
            thread_type.assert_called_once_with(target=sleep, args=(0.25,))

        self.assertEqual(HideRunTime(delay_type=CTDelayType.TRAFFIC_MASKING).length, 0.0)


class TestTrafficMaskingSender(unittest.TestCase):
    """Test deterministic orchestration of the masked sender loop."""

    def test_startup_applies_disable_mode_before_waiting_for_recipients(self) -> None:
        """Return immediately when the latest startup mode disables masking."""
        queues   = create_queues()
        settings = create_settings()
        queues.sender_mode.put(BoolTrafficMasking(False))
        settings.set_setting_value = Mock()
        update = (TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True))
        queues.sender_setting_update.put(update)
        with patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'):
            returned = traffic_masking_sender(queues, settings, Mock(), Mock(), Mock())
        self.assertIs(returned, settings)
        self.assertFalse(settings.traffic_masking)
        settings.set_setting_value.assert_called_once_with(*update)

    def test_sends_one_message_and_command_per_contact_and_drains_relay(self) -> None:
        """Cycle recipients, acknowledge once, and process Relay output between messages."""
        queues     = create_queues()
        settings   = create_settings()
        alice, bob = create_contact(), create_contact('Bob')

        queues.sender_mode.put(BoolTrafficMasking(True))
        queues.tm_message_packet.put(message_record(batch_id=b'BATCH123'))
        command = CommandAssemblyPacket(AsmPacket.C_N_HEADER + bytes(CryptoVarLength.PADDING))

        queues.tm_noise_command.put((command, None, None, BytesMsgTimestamp(b'TIME')))
        queues.tm_noise_command.put((command, None, None, BytesMsgTimestamp(b'TIME')))
        queues.relay_packet.put(cast(RelayPacketQueueData, object()))

        gateway = Mock()
        gateway.write.return_value = 12

        def release_recipients(_: float) -> None:
            """Release contacts after exercising the empty startup poll."""
            queues.tm_recipient_list.put([alice, bob])

        with patch('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime', return_value=nullcontext()), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.time.sleep',
                      side_effect=release_recipients), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_message') as send_message, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_command') as send_command, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.monitor_proxy',
                      side_effect=[None, StopSender]), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.record_initial_send') as record_send:
            with self.assertRaises(StopSender):
                traffic_masking_sender(queues, settings, gateway, Mock(), Mock())

        self.assertEqual([call.args[5] for call in send_message.call_args_list],
                         [alice.onion_pub_key, bob.onion_pub_key])

        self.assertEqual(send_command.call_count, 2)
        gateway.write.assert_called_once()
        record_send.assert_called_once()
        self.assertEqual(queues.tm_no_longer_cancelable.get_nowait(), b'BATCH123')

    def test_resend_requests_preempt_new_masked_payloads(self) -> None:
        """Process cached resend requests before consuming message or noise queues."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([create_contact()])
        queues.resend_packet_numbers.put([4, 5])
        calls = 0

        def stop_after_resend(*_: Any) -> None:
            """Allow the resend branch to continue once, then stop the next loop."""
            nonlocal calls
            calls += 1
            if calls == 2:
                raise StopSender

        with patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.resend_cached_packets_with_tracking',
                      return_value=None) as resend, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.switch_to_normal_mode',
                      side_effect=stop_after_resend):
            with self.assertRaises(StopSender):
                traffic_masking_sender(queues, settings, Mock(), Mock(), Mock())
        self.assertEqual(resend.call_args.args[2], [4, 5])

    def test_main_loop_returns_before_payload_when_mode_can_stop(self) -> None:
        """Return after recipient acquisition when no protected queue remains."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([create_contact()])
        with patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.switch_to_normal_mode',
                      return_value=settings):
            self.assertIs(traffic_masking_sender(queues, settings, Mock(), Mock(), Mock()), settings)

    def test_main_loop_applies_pending_setting_update(self) -> None:
        """Apply sender settings arriving after recipient acquisition before mode evaluation."""
        queues   = create_queues()
        settings = create_settings()
        settings.set_setting_value = Mock()
        queues.tm_recipient_list.put([create_contact()])
        calls = 0

        def queue_update(*_: Any) -> None:
            """Publish an update at the end of startup processing."""
            nonlocal calls
            calls += 1
            if calls == 1:
                queues.sender_setting_update.put((TFCSettingKey.AUTOREPLAY_TIMES,
                                                  IntAutoreplayTimes(2)))

        with patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command',
                   side_effect=queue_update), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.switch_to_normal_mode',
                      return_value=settings):
            self.assertIs(traffic_masking_sender(queues, settings, Mock(), Mock(), Mock()), settings)
        settings.set_setting_value.assert_called_once_with(TFCSettingKey.AUTOREPLAY_TIMES,
                                                           IntAutoreplayTimes(2))

    def test_invalid_masked_queue_packet_is_discarded_and_loop_recovers(self) -> None:
        """Suppress a malformed queue record without sending it to any boundary."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([create_contact()])
        queues.tm_message_packet.put(cast(TrafficMaskingMessageQueueData, cast(object, (object(), True, False))))
        calls = 0

        def stop_next_main_loop(*_: Any) -> None:
            """Stop after the malformed-record recovery starts another iteration."""
            nonlocal calls
            calls += 1
            if calls == 3:
                raise StopSender

        with patch('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime', return_value=nullcontext()), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command',
                      side_effect=stop_next_main_loop), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_message') as send_message:
            with self.assertRaises(StopSender):
                traffic_masking_sender(queues, settings, Mock(), Mock(), Mock())
        send_message.assert_not_called()

    def test_empty_recipient_snapshot_restarts_main_loop(self) -> None:
        """Consume a payload without output when the synchronized recipient list is empty."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([])
        queues.tm_noise_packet.put(message_record())
        calls = 0

        def stop_next_main_loop(*_: Any) -> None:
            """Stop after the empty recipient cycle returns to the loop head."""
            nonlocal calls
            calls += 1
            if calls == 3:
                raise StopSender

        with patch('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime', return_value=nullcontext()), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command',
                      side_effect=stop_next_main_loop), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_message') as send_message:
            with self.assertRaises(StopSender):
                traffic_masking_sender(queues, settings, Mock(), Mock(), Mock())
        send_message.assert_not_called()

    def test_mode_return_after_message_skips_command(self) -> None:
        """Finish an already loaded message before returning to normal mode."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([create_contact()])
        queues.tm_noise_packet.put(message_record())
        with patch('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime', return_value=nullcontext()), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_message'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_command') as send_command, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.switch_to_normal_mode',
                      side_effect=[None, settings]):
            self.assertIs(traffic_masking_sender(queues, settings, Mock(), Mock(), Mock()), settings)
        send_command.assert_not_called()

    def test_mode_return_after_command_uses_real_command_queue(self) -> None:
        """Prefer a queued command and return after its protected send completes."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([create_contact()])
        queues.tm_file_packet.put(message_record(batch_id=b'FILE1234'))
        command = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CryptoVarLength.PADDING))
        queues.tm_command_packet.put(cast(CommandPacketQueueData, cast(object, command)))
        with patch('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime', return_value=nullcontext()), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_message'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_command') as send_command, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.monitor_proxy'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.switch_to_normal_mode',
                      side_effect=[None, None, settings]):
            self.assertIs(traffic_masking_sender(queues, settings, Mock(), Mock(), Mock()), settings)
        self.assertIs(send_command.call_args.args[2], command)

    def test_drained_selected_queue_falls_back_to_noise(self) -> None:
        """Use noise when cancellation drains the selected message queue before retrieval."""
        queues   = create_queues()
        settings = create_settings()
        queues.tm_recipient_list.put([create_contact()])
        queues.tm_message_packet.put(message_record(batch_id=b'RACE1234'))
        queues.tm_noise_packet.put(message_record())
        original_qsize = queues.tm_message_packet.qsize

        def drain_during_size_check() -> int:
            """Report queued work once while removing it before get_nowait."""
            size = original_qsize()
            if size:
                queues.tm_message_packet.get_nowait()
            return size

        with patch.object(queues.tm_message_packet, 'qsize', side_effect=drain_during_size_check), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime', return_value=nullcontext()), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command'), \
                patch('src.backend.transmitter.sender.sender_traffic_masking.send_message') as send_message, \
                patch('src.backend.transmitter.sender.sender_traffic_masking.switch_to_normal_mode',
                      side_effect=[None, settings]):
            self.assertIs(traffic_masking_sender(queues, settings, Mock(), Mock(), Mock()), settings)
        self.assertEqual(send_message.call_args.args[3].header, AsmPacket.P_N_HEADER)


if __name__ == '__main__':
    unittest.main()
