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

from queue import Queue
from typing import Any, cast
from unittest.mock import patch

import src.backend.transmitter.queue_packet.cancel_packet as cancel_packet_module

from src.backend.transmitter.queue_packet.cancel_packet import cancel_file, cancel_message, cancel_packet, cancel_traffic_masking_batch
from src.backend.transmitter.queue_packet.queue_packet import MessageRequest, queue_message, TM_NOISE_BATCH_ID
from src.backend.transmitter.sender.packet_tracking import unpack_standard_message_queue_data
from src.common.entities.assembly_packet import FileAssemblyPacketUser, MessageAssemblyPacket
from src.common.entities.contact import Contact
from src.common.exceptions import SoftError
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CryptoVarLength, PayloadType
from src.common.types_compound import TrafficMaskingMessageQueueData
from src.common.types_custom import BoolLogMessages, BoolTrafficMasking, BytesMsgTimestamp, StrPlaintextMessage
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


def create_queues() -> TxQueue:
    """Construct real transmitter queues backed by synchronous queue objects."""
    with patch('src.common.queues.Queue', Queue):
        return TxQueue()


def create_settings(*, traffic_masking: bool = False) -> Settings:
    """Create a real settings instance with deterministic masking state."""
    settings = Settings.__new__(Settings)
    settings.traffic_masking = BoolTrafficMasking(traffic_masking)
    return settings


def create_window(name: str = 'Alice', *, log_messages: bool = True) -> TxWindow:
    """Select a known contact through the window model."""
    window = TxWindow(cast(ContactList, object()), cast(GroupList, object()))
    window.contact = create_contact(name, log_messages=BoolLogMessages(log_messages))
    return window


def masking_record(batch_id     : object,
                   *,
                   packet_index : int = 0,
                   packet_count : int = 1,
                   label        : int = 0,
                   ) -> tuple[Any, ...]:
    """Build one current traffic-masking queue record with a distinctive packet."""
    packet = MessageAssemblyPacket(AsmPacket.M_S_HEADER + bytes([label]) * CryptoVarLength.PADDING)
    return packet, BoolLogMessages(True), False, batch_id, packet_index, packet_count, [], BytesMsgTimestamp(b'TIME'), bytes(8)


class TestCancelStandardPacket(unittest.TestCase):
    """Test cancellation of standard-mode recipient queues."""

    def test_cancel_message_replaces_target_packets_and_preserves_other_windows(self) -> None:
        """Replace all selected-window entries with one cancellation per recipient."""
        queues   = create_queues()
        alice    = create_window(log_messages=False)
        bob      = create_window('Bob')
        settings = create_settings()
        request  = MessageRequest(StrPlaintextMessage('queued'))
        queue_message(settings, queues, alice, request)
        queue_message(settings, queues, bob, request)
        queue_message(settings, queues, alice, request)

        with self.assertRaises(SoftError) as raised:
            cancel_message(settings, queues, alice)

        self.assertEqual(raised.exception.message, 'Cancelled queued messages to contact Alice.')
        self.assertTrue(raised.exception.clear_before)
        cancel_data   = unpack_standard_message_queue_data(queues.message_packet.get_nowait())
        other_data    = unpack_standard_message_queue_data(queues.message_packet.get_nowait())
        alice_contact = cast(Contact, alice.contact)
        bob_contact   = cast(Contact, bob.contact)
        self.assertEqual(cancel_data[0].header, AsmPacket.M_C_HEADER)
        self.assertEqual(cancel_data[2], alice_contact.onion_pub_key)
        self.assertFalse(cancel_data[3])
        self.assertTrue(cancel_data[4])
        self.assertEqual(bytes(cancel_data[5]), alice.uid_bytes)
        self.assertEqual(other_data[2], bob_contact.onion_pub_key)
        self.assertTrue(queues.message_packet.empty())

    def test_cancel_standard_message_reports_when_target_is_absent(self) -> None:
        """Retain unrelated queue entries and report that no selected message exists."""
        queues = create_queues()
        alice  = create_window()
        bob    = create_window('Bob')
        queue_message(create_settings(), queues, bob, MessageRequest(StrPlaintextMessage('keep')))
        original = queues.message_packet.get_nowait()
        queues.message_packet.put(original)

        with self.assertRaises(SoftError) as raised:
            cancel_packet(alice, create_settings(), queues, PayloadType.MESSAGE)

        self.assertEqual(raised.exception.message, 'No messages queued for contact Alice.')
        self.assertIs(queues.message_packet.get_nowait(), original)
        self.assertTrue(queues.message_packet.empty())

    def test_standard_file_cancellation_is_rejected_before_queue_access(self) -> None:
        """Reject files because normal-mode files never occupy assembly queues."""
        queues = create_queues()

        with self.assertRaises(SoftError) as raised:
            cancel_file(create_settings(), queues, create_window())

        self.assertEqual(raised.exception.message, 'Files are only queued during traffic masking.')
        self.assertTrue(raised.exception.clear_before)
        self.assertTrue(queues.message_packet.empty())


class TestCancelTrafficMaskingPacket(unittest.TestCase):
    """Test active-window and batch-specific traffic-masking cancellation."""

    def test_active_message_cancellation_keeps_latest_logging_policy(self) -> None:
        """Drain an active message and replace it with one cancel record."""
        queues = create_queues()
        queues.tm_message_packet.put(masking_record(b'A' * 8))
        latest = list(masking_record(b'A' * 8, packet_index=1, packet_count=2))
        latest[1] = BoolLogMessages(False)
        queues.tm_message_packet.put(tuple(latest))

        with self.assertRaises(SoftError) as raised:
            cancel_message(create_settings(traffic_masking=True), queues, create_window())

        self.assertEqual(raised.exception.message, 'Cancelled messages for active window.')
        packet, log_messages, log_as_ph, batch_id, index, count, contexts, timestamp, _delete_at = queues.tm_message_packet.get_nowait()
        self.assertEqual(packet.header, AsmPacket.M_C_HEADER)
        self.assertFalse(log_messages)
        self.assertTrue(log_as_ph)
        self.assertEqual((batch_id, index, count), (TM_NOISE_BATCH_ID, 0, 1))
        self.assertEqual(contexts, [])
        self.assertIsInstance(timestamp, bytes)
        self.assertEqual(len(timestamp), 4)

    def test_active_file_cancellation_and_empty_queue_report_exact_results(self) -> None:
        """Use the file queue and distinguish cancellation from an empty queue."""
        queues = create_queues()
        queues.tm_file_packet.put(masking_record(b'F' * 8))
        settings = create_settings(traffic_masking=True)

        with self.assertRaises(SoftError) as cancelled:
            cancel_file(settings, queues, create_window())
        self.assertEqual(cancelled.exception.message, 'Cancelled files for active window.')
        self.assertIsInstance(queues.tm_file_packet.get_nowait()[0], FileAssemblyPacketUser)

        with self.assertRaises(SoftError) as empty:
            cancel_file(settings, queues, create_window())
        self.assertEqual(empty.exception.message, 'No files to cancel.')

    def test_missing_batch_restores_current_and_short_records_in_order(self) -> None:
        """Leave every entry untouched when no valid record has the requested batch ID."""
        queues     = create_queues()
        short      = (object(), True, False)
        invalid_id = masking_record('not-bytes')
        other      = masking_record(b'B' * 8)
        for record in (short, invalid_id, other):
            queues.tm_message_packet.put(cast(TrafficMaskingMessageQueueData, cast(object, record)))

        cancelled, message = cancel_traffic_masking_batch(PayloadType.MESSAGE, queues, b'A' * 8)

        self.assertFalse(cancelled)
        self.assertEqual(message, 'Too late to cancel message.')
        self.assertEqual([queues.tm_message_packet.get_nowait() for _ in range(3)],
                         [short, invalid_id, other])
        self.assertEqual(
            cancel_packet_module._tm_packet_count(cast(TrafficMaskingMessageQueueData, cast(object, short))),  # noqa: SLF001
            0)

    def test_single_packet_batch_is_replaced_in_its_original_position(self) -> None:
        """Replace a cancelable one-packet batch while preserving surrounding order."""
        queues = create_queues()
        before = masking_record(b'B' * 8, label=1)
        target = masking_record(b'A' * 8, label=2)
        after  = masking_record(b'C' * 8, label=3)
        for record in (before, target, after):
            queues.tm_file_packet.put(record)

        cancelled, message = cancel_traffic_masking_batch(PayloadType.FILE, queues, b'A' * 8)

        self.assertTrue(cancelled)
        self.assertEqual(message, 'Cancelled queued file.')
        restored = [queues.tm_file_packet.get_nowait() for _ in range(3)]
        self.assertIs(restored[0], before)
        self.assertEqual(restored[1][0].header, AsmPacket.F_C_HEADER)
        self.assertEqual(restored[1][1:], (target[1], True, TM_NOISE_BATCH_ID, 0, 1, [], restored[1][7], bytes(8)))
        self.assertIsInstance(restored[1][7], bytes)
        self.assertEqual(len(restored[1][7]), 4)
        self.assertIs(restored[2], after)

    def test_multipart_batch_requires_more_than_two_remaining_packets(self) -> None:
        """Preserve late batches and replace early batches with exactly one cancel packet."""
        batch_id = b'A' * 8
        for remaining, expected in ((2, False), (3, True)):
            with self.subTest(remaining=remaining):
                queues = create_queues()
                records = [masking_record(batch_id, packet_index=index, packet_count=4, label=index)
                           for index in range(remaining)]
                for record in records:
                    queues.tm_message_packet.put(record)

                cancelled, _ = cancel_traffic_masking_batch(PayloadType.MESSAGE, queues, batch_id)

                self.assertIs(cancelled, expected)
                if expected:
                    self.assertEqual(queues.tm_message_packet.qsize(), 1)
                    self.assertEqual(queues.tm_message_packet.get_nowait()[0].header, AsmPacket.M_C_HEADER)
                else:
                    self.assertEqual([queues.tm_message_packet.get_nowait() for _ in records], records)

    def test_invalid_packet_count_is_too_late_to_cancel(self) -> None:
        """Treat a current-shaped record with no positive packet count as noncancelable."""
        queues = create_queues()
        record = masking_record(b'A' * 8, packet_count=0)
        queues.tm_message_packet.put(record)

        cancelled, message = cancel_traffic_masking_batch(PayloadType.MESSAGE, queues, b'A' * 8)

        self.assertFalse(cancelled)
        self.assertEqual(message, 'Too late to cancel message.')
        self.assertIs(queues.tm_message_packet.get_nowait(), record)


if __name__ == '__main__':
    unittest.main()
