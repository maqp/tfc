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
from queue import Queue
from typing import Any, cast
from unittest.mock import call, Mock, patch

from src.backend.transmitter.process_log_writer import (
    check_setting_queues,
    is_log_writer_update,
    manage_log_writer,
    process_log_packet,
    process_log_writer,
    update_log_writer_master_key,
    update_logging_state,
)
from src.common.crypto.keys.keys_symmetric import MasterKeyRekeying
from src.common.entities.assembly_packet import AssemblyPacket, MessageAssemblyPacketUser
from src.common.entities.payload import MessagePayload
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, FieldLength, LogWriterMgmt, MessageFlags, MessageHeader, Origin, TrafficMaskingData
from src.common.types_compound import LogWriterQueueData
from src.common.types_custom import BoolLogAsPlaceHolder, BoolLogFileMasking, BoolLogMessages, BoolLogThisAssemblyPacket, BoolTrafficMasking, BoolUnitTesting, BytesMessage, BytesMessageID, BytesMsgDeleteAt, BytesMsgTimestamp
from src.common.utils.encoding import timestamp_to_bytes
from src.database.db_logs import MessageLog
from src.database.db_settings import Settings
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


def packet(header: AsmPacket = AsmPacket.M_S_HEADER) -> AssemblyPacket:
    """Create one valid fixed-width user-origin assembly packet."""
    raw = header.value + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - len(header.value))
    return MessageAssemblyPacketUser.from_bytes(raw)


class SynchronousQueues:
    """Provide synchronous queues used by the log-writer functions."""

    def __init__(self) -> None:
        self.log_writer_mgmt = Queue()
        self.log_writer_ack  = Queue()
        self.log_packet      = Queue()
        self.traffic_masking = Queue()
        self.logfile_masking = Queue()
        self.log_setting     = Queue()
        self.unit_test       = Queue()


def make_queues() -> TxQueue:
    """Expose deterministic standard queues through the production interface."""
    return cast(TxQueue, cast(object, SynchronousQueues()))


def writer_settings() -> Settings:
    """Create only the real Settings attributes consumed by this process."""
    settings                  = Settings.__new__(Settings)
    settings.log_file_masking = BoolLogFileMasking(False)
    settings.traffic_masking  = BoolTrafficMasking(False)
    return settings


def log_record(assembly_packet : AssemblyPacket,
               *,
               log_messages    : bool = True,
               placeholder     : bool = False,
               profile         : Any  = None,
               contact         : Any  = None) -> tuple[Any, ...]:
    """Build one profile-scoped log-queue record."""
    owner  = profile or nick_to_profile_pub_key('Work')
    remote = contact or nick_to_contact_pub_key('Alice')
    return (owner, remote, assembly_packet, BoolLogMessages(log_messages),
            BoolLogAsPlaceHolder(placeholder), timestamp_to_bytes(datetime(2026, 1, 2)), bytes(8))


class TestLogWriterManagement(unittest.TestCase):
    """Test synchronization commands and master-key replacement."""

    def test_update_command_replaces_active_master_key(self) -> None:
        """Apply the exact typed replacement key without changing log settings."""
        queues = make_queues()
        key    = MasterKeyRekeying(b'K' * 32)
        log    = Mock()
        log.master_key = Mock()
        queues.log_writer_mgmt.put((LogWriterMgmt.UPDATE_MASTER_KEY, key))

        result = manage_log_writer(queues,
                                   log,
                                   BoolTrafficMasking(True),
                                   BoolLogFileMasking(False),
                                   BoolLogThisAssemblyPacket(True))

        self.assertEqual(result, (BoolTrafficMasking(True),
                                  BoolLogFileMasking(False),
                                  BoolLogMessages(True)))

        log.master_key.replace_active_key.assert_called_once_with(key.raw_bytes)

    def test_wait_flushes_old_packets_then_acknowledges_before_rekey(self) -> None:
        """Drain queued entries under the old key before releasing the rekey caller."""
        queues  = make_queues()
        old_key = MasterKeyRekeying(b'O' * 32)
        new_key = MasterKeyRekeying(b'N' * 32)
        log     = Mock()

        log.master_key = Mock()
        queues.log_packet.put(log_record(packet()))
        queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))
        queues.log_writer_mgmt.put((LogWriterMgmt.UPDATE_MASTER_KEY, new_key))

        def process_one(*_args: Any) -> tuple[Any, ...]:
            """Consume one record like the patched packet processor."""
            queues.log_packet.get()
            return (BoolTrafficMasking(False),
                    BoolLogFileMasking(True),
                    BoolLogMessages(True))

        with patch('src.backend.transmitter.process_log_writer.process_log_packet',
                   side_effect=process_one) as process:
            result = manage_log_writer(queues,
                                       log,
                                       BoolTrafficMasking(True),
                                       BoolLogFileMasking(False),
                                       BoolLogThisAssemblyPacket(False))

        process.assert_called_once()
        self.assertEqual(queues.log_writer_ack.get_nowait(), LogWriterMgmt.RELEASE_WAIT)
        log.master_key.replace_active_key.assert_called_once_with(new_key.raw_bytes)
        self.assertEqual(result, (BoolTrafficMasking(False),
                                  BoolLogFileMasking(True), BoolLogMessages(True)))
        self.assertNotEqual(old_key.raw_bytes, new_key.raw_bytes)

    def test_wait_polls_for_replacement_key(self) -> None:
        """Wait deterministically until the rekey caller supplies the new key."""
        queues = make_queues()
        key    = MasterKeyRekeying(b'K' * 32)
        log    = Mock()
        log.master_key = Mock()
        queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))

        def release(_delay: float) -> None:
            """Supply the replacement key at the polling boundary."""
            queues.log_writer_mgmt.put((LogWriterMgmt.UPDATE_MASTER_KEY, key))

        with patch('src.backend.transmitter.process_log_writer.time.sleep', side_effect=release) as sleep:
            manage_log_writer(queues,
                              log,
                              BoolTrafficMasking(False),
                              BoolLogFileMasking(False),
                              BoolLogThisAssemblyPacket(False))

        sleep.assert_called_once_with(0.001)

    @patch.object(MessageLog, 'write_log_entry')
    def test_migration_flushes_queued_packets_and_resumes_with_same_key(self, write: Mock) -> None:
        """Flush pending records before the halt and accept new records after resuming."""
        queues  = make_queues()
        log     = Mock()
        old_key = b'O' * 32
        record  = log_record(packet())
        log.master_key = Mock(raw_bytes=old_key)
        queues.log_packet.put(record)
        queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))

        def resume_after_flush(_delay: float) -> None:
            """Require the old packet to be written before releasing the halted worker."""
            self.assertEqual(queues.log_writer_ack.get_nowait(), LogWriterMgmt.RELEASE_WAIT)
            self.assertTrue(queues.log_packet.empty())
            write.assert_called_once_with(record[2], record[0], record[1], log, Origin.USER, timestamp_bytes=record[5], delete_at=record[6])
            queues.log_writer_mgmt.put((LogWriterMgmt.RELEASE_WAIT,))

        with patch('src.backend.transmitter.process_log_writer.time.sleep', side_effect=resume_after_flush) as sleep:
            state = manage_log_writer(queues, log, BoolTrafficMasking(True),
                                      BoolLogFileMasking(False), BoolLogThisAssemblyPacket(False))

        sleep.assert_called_once_with(0.001)
        self.assertEqual(state, (BoolTrafficMasking(True), BoolLogFileMasking(False), BoolLogThisAssemblyPacket(True)))
        self.assertEqual(log.master_key.raw_bytes, old_key)
        log.master_key.replace_active_key.assert_not_called()
        self.assertTrue(queues.log_writer_mgmt.empty())
        self.assertTrue(queues.log_writer_ack.empty())

        next_record = log_record(packet(AsmPacket.M_E_HEADER))
        queues.log_packet.put(next_record)
        process_log_packet(queues, log, *state)

        self.assertEqual(write.call_count, 2)
        self.assertEqual(write.call_args, call(next_record[2], next_record[0], next_record[1], log, Origin.USER,
                                              timestamp_bytes=next_record[5], delete_at=next_record[6]))
        log.master_key.replace_active_key.assert_not_called()

    def test_migration_without_pending_packets_preserves_logging_state(self) -> None:
        """Resume an empty writer with the same masking and packet logging policy."""
        queues = make_queues()
        log    = Mock()
        log.master_key = Mock()
        queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))
        queues.log_writer_mgmt.put((LogWriterMgmt.RELEASE_WAIT,))

        state = manage_log_writer(queues, log, BoolTrafficMasking(False),
                                  BoolLogFileMasking(True), BoolLogThisAssemblyPacket(True))

        self.assertEqual(state, (BoolTrafficMasking(False), BoolLogFileMasking(True), BoolLogThisAssemblyPacket(True)))
        self.assertEqual(queues.log_writer_ack.get_nowait(), LogWriterMgmt.RELEASE_WAIT)
        log.master_key.replace_active_key.assert_not_called()
        self.assertTrue(queues.log_writer_mgmt.empty())

    def test_invalid_management_commands_exit(self) -> None:
        """Reject malformed initial and post-sync commands as critical errors."""
        invalid_commands: tuple[tuple[tuple[object, ...], ...], ...] = (
            ((b'bad',),),
            ((LogWriterMgmt.WAIT_FOR_SYNC,), (b'bad',)))
        for commands in invalid_commands:
            with self.subTest(commands=commands):
                queues = make_queues()
                for command in commands:
                    queues.log_writer_mgmt.put(cast(LogWriterQueueData, command))
                with patch('src.common.exceptions.graceful_exit', side_effect=SystemExit(1)), \
                        self.assertRaises(SystemExit):
                    manage_log_writer(queues, Mock(), BoolTrafficMasking(False),
                                      BoolLogFileMasking(False), BoolLogThisAssemblyPacket(False))

    def test_update_shape_requires_header_and_replacement_key(self) -> None:
        """Recognize only the two-field master-key update command."""
        key = MasterKeyRekeying(b'K' * 32)
        self.assertTrue(is_log_writer_update((LogWriterMgmt.UPDATE_MASTER_KEY, key)))
        for value in ((LogWriterMgmt.UPDATE_MASTER_KEY,), (LogWriterMgmt.WAIT_FOR_SYNC, key), (b'x', key, key)):
            with self.subTest(value=value):
                self.assertFalse(is_log_writer_update(cast(LogWriterQueueData, cast(object, value))))

    def test_master_key_helper_passes_only_raw_key_material(self) -> None:
        """Replace the active database key with the typed key bytes."""
        log = Mock()
        log.master_key = Mock()

        key = MasterKeyRekeying(b'K' * 32)
        update_log_writer_master_key(log, key)
        log.master_key.replace_active_key.assert_called_once_with(b'K' * 32)


class TestLogPacketProcessing(unittest.TestCase):
    """Test setting updates, logging state, and placeholder policy."""

    @patch.object(MessageLog, 'write_log_entry')
    def test_deletion_is_applied_even_when_logging_is_disabled(self, write: Mock) -> None:
        """Delete private and group history without storing the deletion request."""
        message_id = BytesMessageID(b'i' * FieldLength.MESSAGE_ID)
        for header, content in ((MessageHeader.PRIVATE_MESSAGE, b''),
                                (MessageHeader.GROUP_MESSAGE, b'g' * FieldLength.GROUP_ID)):
            with self.subTest(header=header):
                message = BytesMessage(bytes([MessageFlags.DELETE_MESSAGE]) + message_id + header + bytes(8) + content)
                assembly = next(iter(MessagePayload.from_bytes(message)))
                self.assertTrue(assembly.is_short_payload)
                record = log_record(assembly, log_messages=False)
                queues = make_queues()
                queues.log_packet.put(record)
                log = Mock(spec=MessageLog)

                state = process_log_packet(queues, log, BoolTrafficMasking(False),
                                           BoolLogFileMasking(False), BoolLogThisAssemblyPacket(False))

                log.remove_message_logs.assert_called_once_with(record[0], record[1], Origin.USER,
                                                                message_id, header, content)
                self.assertEqual(state, (False, False, False))
        write.assert_not_called()

    @patch.object(MessageLog, 'write_log_entry')
    def test_valid_short_message_uses_normal_logging_policy(self, write: Mock) -> None:
        """Write an ordinary decoded message without requesting history deletion."""
        message = BytesMessage(bytes(9) + MessageHeader.PRIVATE_MESSAGE + bytes(8) + b'Keep this message')
        assembly = next(iter(MessagePayload.from_bytes(message)))
        record = log_record(assembly)
        queues = make_queues()
        queues.log_packet.put(record)
        log = Mock(spec=MessageLog)

        state = process_log_packet(queues, log, BoolTrafficMasking(False),
                                   BoolLogFileMasking(False), BoolLogThisAssemblyPacket(False))

        log.remove_message_logs.assert_not_called()
        write.assert_called_once_with(assembly, record[0], record[1], log, Origin.USER,
                                      timestamp_bytes=record[5], delete_at=record[6])
        self.assertEqual(state, (False, False, True))

    def test_setting_queues_apply_latest_available_values(self) -> None:
        """Consume one queued value from each independent setting stream."""
        queues = make_queues()
        self.assertEqual(check_setting_queues(
            queues,
            BoolTrafficMasking(False),
            BoolLogFileMasking(False)),
            (BoolTrafficMasking(False), BoolLogFileMasking(False)))

        queues.traffic_masking.put(BoolTrafficMasking(True))
        queues.logfile_masking.put(BoolLogFileMasking(True))

        self.assertEqual(check_setting_queues(
            queues,
            BoolTrafficMasking(False),
            BoolLogFileMasking(False)),
            (BoolTrafficMasking(True), BoolLogFileMasking(True)))

    def test_noise_header_consumes_setting_while_data_uses_record_policy(self) -> None:
        """Carry noise policy across packets and reset ordinary packets locally."""
        queues = make_queues()
        queues.log_setting.put(BoolLogMessages(True))

        self.assertTrue(update_logging_state(packet(AsmPacket.P_N_HEADER),
                                             BoolLogThisAssemblyPacket(False),
                                             BoolLogMessages(False),
                                             queues))

        self.assertTrue(update_logging_state(packet(AsmPacket.P_N_HEADER),
                                             BoolLogThisAssemblyPacket(True),
                                             BoolLogMessages(False),
                                             queues))

        self.assertFalse(update_logging_state(packet(),
                                              BoolLogThisAssemblyPacket(True),
                                              BoolLogMessages(False),
                                              queues))

    @patch.object(MessageLog, 'write_log_entry')
    def test_command_and_disabled_records_are_not_written(self, write: Mock) -> None:
        """Ignore commands and records whose effective logging policy is disabled."""
        queues = make_queues()
        queues.log_packet.put((None,
                               None,
                               packet(),
                               BoolLogMessages(True),
                               BoolLogAsPlaceHolder(False),
                               BytesMsgTimestamp(b'TIME'),
                               BytesMsgDeleteAt(bytes(8))))

        state = process_log_packet(queues,
                                   Mock(),
                                   BoolTrafficMasking(False),
                                   BoolLogFileMasking(False),
                                   BoolLogThisAssemblyPacket(False))

        self.assertEqual(state, (BoolTrafficMasking(False),
                                 BoolLogFileMasking(False),
                                 BoolLogMessages(False)))

        queues.log_packet.put(log_record(packet(), log_messages=False))
        process_log_packet(queues, Mock(), *state)
        write.assert_not_called()

    @patch.object(MessageLog, 'write_log_entry')
    def test_ordinary_packet_is_written_with_profile_contact_and_origin(self, write: Mock) -> None:
        """Write the original packet under its profile-scoped user identity."""
        queues   = make_queues()
        assembly = packet()
        record   = log_record(assembly)
        queues.log_packet.put(record)

        log = Mock()
        result = process_log_packet(queues,
                                    log,
                                    BoolTrafficMasking(False),
                                    BoolLogFileMasking(False),
                                    BoolLogThisAssemblyPacket(False))
        write.assert_called_once_with(assembly, record[0], record[1], log, Origin.USER, timestamp_bytes=record[5], delete_at=record[6])
        self.assertEqual(result[2], BoolLogMessages(True))

    @patch.object(MessageLog, 'write_log_entry')
    def test_placeholder_requires_both_masking_settings(self, write: Mock) -> None:
        """Suppress metadata placeholders unless traffic and logfile masking are active."""
        for traffic_masking, logfile_masking in ((False, False), (True, False)):
            with self.subTest(traffic_masking=traffic_masking, logfile_masking=logfile_masking):
                queues = make_queues()
                queues.log_packet.put(log_record(packet(), placeholder=True))
                process_log_packet(queues,
                                   Mock(),
                                   BoolTrafficMasking(traffic_masking),
                                   BoolLogFileMasking(logfile_masking),
                                   BoolLogThisAssemblyPacket(False))
        write.assert_not_called()

    @patch.object(MessageLog, 'write_log_entry')
    @patch('src.backend.transmitter.process_log_writer.AssemblyPacket.from_bytes')
    def test_masked_placeholder_replaces_sensitive_packet(self, assembly_type: Mock, write: Mock) -> None:
        """Store padding in place of whisper or file packet contents."""
        queues      = make_queues()
        original    = packet()
        placeholder = Mock()

        assembly_type.return_value = placeholder
        record = log_record(original, placeholder=True)
        queues.log_packet.put(record)

        log = Mock()
        process_log_packet(queues,
                           log,
                           BoolTrafficMasking(True),
                           BoolLogFileMasking(True),
                           BoolLogThisAssemblyPacket(False))

        assembly_type.assert_called_once_with(TrafficMaskingData.PLACEHOLDER_DATA.value)

        write.assert_called_once_with(placeholder,
                                      record[0],
                                      record[1],
                                      log,
                                      Origin.USER,
                                      timestamp_bytes=record[5], delete_at=record[6])

    @patch.object(MessageLog, 'write_log_entry')
    def test_queued_setting_updates_apply_before_packet_policy(self, write: Mock) -> None:
        """Use newly queued masking settings for the next placeholder decision."""
        queues = make_queues()
        queues.traffic_masking.put(BoolTrafficMasking(False))
        queues.logfile_masking.put(BoolLogFileMasking(False))
        queues.log_packet.put(log_record(packet(), placeholder=True))
        result = process_log_packet(queues,
                                    Mock(),
                                    BoolTrafficMasking(True),
                                    BoolLogFileMasking(True),
                                    BoolLogThisAssemblyPacket(False))

        self.assertEqual(result[:2], (BoolTrafficMasking(False), BoolLogFileMasking(False)))
        write.assert_not_called()


class TestLogWriterLoop(unittest.TestCase):
    """Test deterministic loop priority, waiting, and unit-test shutdown."""

    def test_loop_processes_one_packet_and_honors_unit_test_signal(self) -> None:
        """Write queued work before leaving a bounded unit-test run."""
        queues = make_queues()
        queues.log_packet.put(log_record(packet()))
        queues.unit_test.put(BoolUnitTesting(True))
        settings = writer_settings()

        with patch('src.backend.transmitter.process_log_writer.process_log_packet',
                   return_value=(BoolTrafficMasking(False),
                                 BoolLogFileMasking(False),
                                 BoolLogMessages(True))) as process:
            process_log_writer(queues, settings, Mock(), BoolUnitTesting(True))

        process.assert_called_once()

    def test_loop_waits_for_work_once_then_processes_it(self) -> None:
        """Poll an empty queue and resume when a packet becomes available."""
        queues = make_queues()
        queues.unit_test.put(BoolUnitTesting(True))
        settings = writer_settings()

        waits = 0

        def enqueue(_delay: float) -> None:
            """Make work available after two idle polls."""
            nonlocal waits
            waits += 1
            if waits == 2:
                queues.log_packet.put(log_record(packet()))

        with patch('src.backend.transmitter.process_log_writer.time.sleep', side_effect=enqueue) as sleep, \
                patch('src.backend.transmitter.process_log_writer.process_log_packet',
                      return_value=(BoolTrafficMasking(False),
                                    BoolLogFileMasking(False),
                                    BoolLogMessages(False))) as process:
            process_log_writer(queues, settings, Mock(), BoolUnitTesting(True))

        self.assertEqual(sleep.call_args_list, [call(0.01), call(0.01)])
        process.assert_called_once()

    def test_management_arriving_while_waiting_is_handled_before_packets(self) -> None:
        """Restart the loop when a synchronization command interrupts idle polling."""
        queues = make_queues()
        queues.unit_test.put(BoolUnitTesting(True))
        settings = writer_settings()

        def enqueue_management(_delay: float) -> None:
            """Make a synchronization request available during polling."""
            queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))

        def management(*_args: Any) -> tuple[Any, ...]:
            """Consume management state and make packet work available."""
            queues.log_writer_mgmt.get()
            queues.log_packet.put(log_record(packet()))
            return BoolTrafficMasking(False), BoolLogFileMasking(False), BoolLogMessages(False)

        with patch('src.backend.transmitter.process_log_writer.time.sleep', side_effect=enqueue_management), \
                patch('src.backend.transmitter.process_log_writer.manage_log_writer', side_effect=management) as manage, \
                patch('src.backend.transmitter.process_log_writer.process_log_packet', return_value=(BoolTrafficMasking(False),
                                                                                                     BoolLogFileMasking(False),
                                                                                                     BoolLogMessages(False))) as process:
            process_log_writer(queues, settings, Mock(), BoolUnitTesting(True))

        manage.assert_called_once()
        process.assert_called_once()

    def test_production_loop_continues_after_processed_packet(self) -> None:
        """Continue processing when no bounded-test exit signal is enabled."""
        queues = make_queues()
        queues.log_packet.put(log_record(packet()))
        queues.log_packet.put(log_record(packet()))
        settings = writer_settings()
        process = Mock(side_effect=[(BoolTrafficMasking(False), BoolLogFileMasking(False), BoolLogMessages(False)),
                                    RuntimeError('stop')])

        with patch('src.backend.transmitter.process_log_writer.process_log_packet', process), \
                self.assertRaisesRegex(RuntimeError, 'stop'):
            process_log_writer(queues, settings, Mock(), BoolUnitTesting(False))

        self.assertEqual(process.call_count, 2)

    def test_management_has_priority_and_loop_recovers_from_eof(self) -> None:
        """Handle management first and continue after an interrupted queue read."""
        queues = make_queues()
        queues.log_writer_mgmt.put((LogWriterMgmt.UPDATE_MASTER_KEY,
                                    MasterKeyRekeying(b'K' * 32)))
        queues.unit_test.put(BoolUnitTesting(True))
        settings = writer_settings()

        attempts = 0

        def management(*_args: Any) -> tuple[Any, ...]:
            """Fail once, then consume management and make packet work available."""
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise EOFError
            queues.log_writer_mgmt.get()
            queues.log_packet.put(log_record(packet()))
            return BoolTrafficMasking(False), BoolLogFileMasking(False), BoolLogMessages(False)

        with patch('src.backend.transmitter.process_log_writer.manage_log_writer', side_effect=management) as manage, \
                patch('src.backend.transmitter.process_log_writer.process_log_packet', return_value=(BoolTrafficMasking(False), BoolLogFileMasking(False), BoolLogMessages(False))) as process:
            process_log_writer(queues, settings, Mock(), BoolUnitTesting(True))

        self.assertEqual(manage.call_count, 2)
        process.assert_called_once()


if __name__ == '__main__':
    unittest.main()
