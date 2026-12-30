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

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.backend.transmitter.files.file_traffic_masking import TrafficMaskedFile
from src.backend.transmitter.queue_packet.outbound_delivery import MessageSendDisplay, OutboundDeliveryBackend, TrafficMaskedFilePreparation
from src.backend.transmitter.sender.packet_tracking import unpack_command_queue_data, unpack_relay_datagram_queue_data, unpack_standard_message_queue_data
from src.common.crypto.pt_ct import PassthroughFilePT
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.payload import FilePayload, MessagePayload
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.packet_tracking import PacketStatus, PacketTrackingEvent
from src.common.queues import TxQueue
from src.common.statics import DatagramHeader, MessageHeader, RxCommand, TFCDatabaseFileName
from src.common.types_custom import BoolContactIsBlocked, BoolLogMessages, BoolShowNotifications, BoolTrafficMasking, BytesMessageID, FloatTMRandomDelay, FloatTMStaticDelay, IntSelfDestructMsgTimer, IntMaxNumberOfGroupMembers, IntMaxDecompressSizeMB
from src.common.utils.encoding import int_to_bytes, timestamp_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.datagrams.tx_rx.passthrough_file import unpack_passthrough_file
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


def create_queues() -> TxQueue:
    """Construct the real queue wrapper with synchronous queue implementations."""
    with patch('src.common.queues.Queue', Queue):
        return TxQueue()


def create_settings(*, traffic_masking: bool = False) -> Settings:
    """Create a real settings instance containing outbound-delivery fields."""
    settings                 = Settings.__new__(Settings)
    settings.traffic_masking = BoolTrafficMasking(traffic_masking)
    settings.tm_static_delay = FloatTMStaticDelay(0.0)
    settings.tm_random_delay = FloatTMRandomDelay(0.0)
    return settings


class DeliveryBackend(OutboundDeliveryBackend):
    """Compose outbound delivery with deterministic real contacts and window state."""

    def __init__(self, *, traffic_masking: bool = False) -> None:
        self.settings = create_settings(traffic_masking=traffic_masking)
        self.queues   = create_queues()
        self.contacts = {name: create_contact(name) for name in ('Alice', 'Bob')}

        self.tx_window         = TxWindow(cast(ContactList, object()), cast(GroupList, object()))
        self.tx_window.contact = self.contacts['Alice']
        self.window            = self.tx_window
        self.selections: list[tuple[str, O[bool]]] = []
        if traffic_masking:
            self.tx_window.bind_traffic_masking()

    def _require_traffic_masking_recipient(self, recipient: str | GroupID) -> None:
        """Enforce the real window lock against the requested contact."""
        if self.settings.traffic_masking and recipient != self.tx_window.traffic_masking_name:
            raise RuntimeError('Traffic masking recipient does not match the locked conversation.')

    def _window_matches_recipient(self, recipient: str | GroupID) -> bool:
        """Match a nickname against the currently selected real contact."""
        return self.tx_window.contact is not None and self.tx_window.contact.nick.value == recipient

    def _select_recipient(self, recipient: str | GroupID, *, queue_receiver: O[bool] = None) -> None:
        """Select a known contact and retain the composition call for verification."""
        assert isinstance(recipient, str)
        self.selections.append((recipient, queue_receiver))
        self.tx_window.contact = self.contacts[recipient]
        self.tx_window.group   = None


class TestOutboundClassifyFile(unittest.TestCase):
    """Test matching import authorization on Receiver and Relay."""

    def test_classify_sends_the_same_fresh_token_to_receiver_and_relay(self) -> None:
        """Authorize Receiver and open the Relay prompt with its exact token."""
        backend = DeliveryBackend()
        tokens  = (b'A' * 32, b'B' * 32)
        with patch('src.backend.transmitter.queue_packet.outbound_delivery.os.getrandom',
                   side_effect=tokens) as random, \
             patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_command') as command:
            for token in tokens:
                backend.classify_file()
                command.assert_called_with(backend.settings, backend.queues,
                                           SerializedCommand(RxCommand.CLASSIFY_FILE, token))
                datagram, _metadata, _correlation_id = unpack_relay_datagram_queue_data(
                    backend.queues.relay_packet.get_nowait())
                self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.CLASSIFY_FILE_TOKEN) + token)
                self.assertTrue(backend.queues.relay_packet.empty())
        self.assertEqual(random.call_args_list, [unittest.mock.call(32), unittest.mock.call(32)])
        self.assertEqual(command.call_count, 2)

    def test_traffic_masking_rejects_classify_without_authorizing_either_side(self) -> None:
        """Reject the import request before generating or queueing a token."""
        backend = DeliveryBackend(traffic_masking=True)
        with patch('src.backend.transmitter.queue_packet.outbound_delivery.os.getrandom') as random, \
             patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_command') as command:
            with self.assertRaisesRegex(SoftError, '^Classify is disabled during Traffic Masking\\.$'):
                backend.classify_file()
        random.assert_not_called()
        command.assert_not_called()
        self.assertTrue(backend.queues.relay_packet.empty())
        self.assertTrue(backend.queues.command_packet.empty())


class TestOutboundMessageDelivery(unittest.TestCase):
    """Test high-level plaintext delivery and display results."""

    def test_blank_message_has_no_selection_or_queue_side_effect(self) -> None:
        """Ignore whitespace-only text before recipient validation or selection."""
        backend = DeliveryBackend()
        result  = backend.send_message('Bob', ' \n\t ')

        self.assertEqual(result, MessageSendDisplay())
        self.assertEqual(backend.tx_window.contact, backend.contacts['Alice'])
        self.assertEqual(backend.selections, [])
        self.assertTrue(backend.queues.message_packet.empty())

    def test_standard_message_selects_recipient_and_preserves_whisper_request(self) -> None:
        """Select the requested contact and queue exact whispered message content."""
        backend = DeliveryBackend()
        result  = backend.send_message('Bob', 'private hello', whisper=True)

        self.assertEqual(result, MessageSendDisplay(message_id=result.message_id))
        self.assertEqual(backend.selections, [('Bob', None)])
        record = unpack_standard_message_queue_data(backend.queues.message_packet.get_nowait())
        self.assertEqual(record[2], backend.contacts['Bob'].onion_pub_key)
        self.assertTrue(record[4])
        self.assertEqual(MessagePayload([record[0]]).assemble_message_packet(),
                         b'\x02' + result.message_id
                         + bytes(MessageHeader.PRIVATE_MESSAGE) + bytes(8) + b'private hello')

    def test_masked_message_returns_hex_batch_id_and_enforces_lock(self) -> None:
        """Expose the cancellation ID and reject a recipient outside the masking lock."""
        backend  = DeliveryBackend(traffic_masking=True)
        batch_id = b'BATCH123'

        with patch('src.backend.transmitter.queue_packet.queue_packet.os.urandom', return_value=batch_id):
            result = backend.send_message('Alice', 'masked', whisper=True)

        self.assertEqual(result.cancel_batch_id, batch_id.hex())
        self.assertEqual(backend.queues.tm_message_packet.get_nowait()[3], batch_id)
        with self.assertRaisesRegex(RuntimeError, 'locked conversation'):
            backend.send_message('Bob', 'blocked')
        self.assertTrue(backend.queues.tm_message_packet.empty())

    def test_timed_private_message_preserves_creation_deadline_in_every_packet(self) -> None:
        """Keep the selected contact's creation-time deadline across both delivery modes."""
        timestamp = datetime(2026, 1, 2, 3, 4, 5, 987654, timezone.utc)
        plaintext = ''.join(sha256(str(index).encode()).hexdigest() for index in range(32))
        deadline  = int_to_bytes(int(timestamp.timestamp()) + 60)
        for traffic_masking in (False, True):
            with self.subTest(traffic_masking=traffic_masking):
                backend                                             = DeliveryBackend(traffic_masking=traffic_masking)
                recipient                                           = 'Alice' if traffic_masking else 'Bob'
                backend.contacts['Alice'].self_destruct_msg_timer   = IntSelfDestructMsgTimer(600)
                backend.contacts[recipient].self_destruct_msg_timer = IntSelfDestructMsgTimer(60)

                with patch('src.backend.transmitter.queue_packet.outbound_delivery.datetime') as clock:
                    clock.now.return_value = timestamp
                    result = backend.send_message(recipient, plaintext)
                clock.now.assert_called_once_with()

                backend.contacts[recipient].self_destruct_msg_timer = IntSelfDestructMsgTimer(0)
                queue                                               = backend.queues.tm_message_packet if traffic_masking else backend.queues.message_packet
                records                                             = [queue.get_nowait() for _ in range(queue.qsize())]
                self.assertGreater(len(records), 1)
                for record in records:
                    self.assertEqual(record[-2], timestamp_to_bytes(timestamp))
                    self.assertEqual(record[-1], deadline)

                payload = MessagePayload([packet for packet, *_fields in records]).assemble_message_packet()
                self.assertEqual(payload, b'\x00' + result.message_id
                                 + bytes(MessageHeader.PRIVATE_MESSAGE) + deadline + plaintext.encode())
                self.assertEqual(backend.tx_window.contact, backend.contacts[recipient])

                with patch('src.backend.transmitter.queue_packet.outbound_delivery.datetime') as clock:
                    clock.now.return_value = timestamp
                    result = backend.send_message(recipient, 'timer disabled')
                retained = queue.get_nowait()
                self.assertEqual(retained[-1], bytes(8))

                packet, *_fields = retained
                self.assertEqual(MessagePayload([packet]).assemble_message_packet(),
                                 b'\x00' + result.message_id
                                 + bytes(MessageHeader.PRIVATE_MESSAGE) + bytes(8) + b'timer disabled')
                self.assertTrue(queue.empty())

    def test_group_message_has_no_deadline_even_when_members_have_timers(self) -> None:
        """Multicast an untimed group message independently of members' private timers."""
        backend                       = DeliveryBackend()
        alice                         = backend.contacts['Alice']
        bob                           = backend.contacts['Bob']
        alice.self_destruct_msg_timer = IntSelfDestructMsgTimer(60)
        bob.self_destruct_msg_timer   = IntSelfDestructMsgTimer(600)

        backend.settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(2)
        selected_group = Group(GroupName('Work'), GroupID(b'GRP1'),
                               BoolLogMessages(True), BoolShowNotifications(True),
                               [alice, bob], backend.settings, Mock(), alice.profile_pub_key)
        backend.tx_window.contact = None
        backend.tx_window.group   = selected_group
        with patch.object(DeliveryBackend, '_window_matches_recipient', return_value=True):
            result = backend.send_message('Work', 'group hello')
            self.assertEqual(result, MessageSendDisplay(message_id=result.message_id))

        records = [backend.queues.message_packet.get_nowait() for _ in range(2)]
        self.assertEqual({record[2] for record in records}, {alice.onion_pub_key, bob.onion_pub_key})
        payloads = [MessagePayload([record[0]]).assemble_message_packet() for record in records]
        self.assertEqual(payloads[0], payloads[1])
        self.assertEqual(payloads[0][:22], b'\x00' + result.message_id
                         + bytes(MessageHeader.GROUP_MESSAGE) + bytes(8) + b'GRP1')
        self.assertEqual(payloads[0][38:], b'group hello')
        for record in records:
            self.assertEqual(record[-1], bytes(8))
        self.assertTrue(backend.queues.message_packet.empty())


class TestOutboundMessageEdits(unittest.TestCase):
    """Test edit eligibility and preservation of original message metadata."""

    def setUp(self) -> None:
        """Create a sent text row and freeze edit creation time."""
        self.ts       = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        self.original = MessageHistoryDisplay(self.ts - timedelta(minutes=1), 'You', 'original', False,
                                               is_from_user=True, message_id=BytesMessageID(b'EDIT0001'))

        clock_patch = patch('src.backend.transmitter.queue_packet.outbound_delivery.datetime')
        clock       = clock_patch.start()
        self.addCleanup(clock_patch.stop)
        clock.now.return_value = self.ts

    def test_ineligible_rows_are_rejected_before_recipient_selection_or_queueing(self) -> None:
        """Reject received, non-text, canceled, and unidentified rows independently."""
        invalid_rows = (
            replace(self.original, is_from_user=False),
            replace(self.original, system=True),
            replace(self.original, event=True),
            replace(self.original, file_name='report.txt'),
            replace(self.original, canceled=True),
            replace(self.original, message_id=BytesMessageID(b'')),
            replace(self.original, message_id=BytesMessageID(b'I' * 9)),
        )
        for original in invalid_rows:
            with self.subTest(original=original):
                backend = DeliveryBackend()
                with self.assertRaisesRegex(ValueError, '^Only sent text messages can be edited\\.$'):
                    backend.edit_message('Bob', original, 'edited')

                self.assertEqual(backend.selections, [])
                self.assertEqual(backend.tx_window.contact, backend.contacts['Alice'])
                self.assertTrue(backend.queues.message_packet.empty())

    def test_expired_messages_are_rejected_at_and_after_deadline(self) -> None:
        """Reject edits once the original deadline is reached, before selection."""
        for delete_at in (int(self.ts.timestamp()) - 1, int(self.ts.timestamp())):
            with self.subTest(delete_at=delete_at):
                backend  = DeliveryBackend()
                original = replace(self.original, delete_at=delete_at)
                with self.assertRaisesRegex(ValueError, '^This message has expired\\.$'):
                    backend.edit_message('Bob', original, 'edited')

                self.assertEqual(backend.selections, [])
                self.assertTrue(backend.queues.message_packet.empty())

    def test_blank_edit_is_rejected_before_recipient_selection(self) -> None:
        """Reject empty and whitespace-only edits without queuing a message."""
        for plaintext in ('', ' \n\t '):
            with self.subTest(plaintext=plaintext):
                backend = DeliveryBackend()
                with self.assertRaisesRegex(ValueError, '^The edited message cannot be empty\\.$'):
                    backend.edit_message('Bob', self.original, plaintext)

                self.assertEqual(backend.selections, [])
                self.assertTrue(backend.queues.message_packet.empty())

    def test_edit_preserves_id_whisper_and_deadline_in_both_delivery_modes(self) -> None:
        """Serialize edit flags and original metadata independently of current timers."""
        plaintext = '  edited text  '
        for traffic_masking in (False, True):
            for whisper in (False, True):
                for delete_at in (0, int(self.ts.timestamp()) + 1):
                    with self.subTest(traffic_masking=traffic_masking, whisper=whisper, delete_at=delete_at):
                        backend   = DeliveryBackend(traffic_masking=traffic_masking)
                        recipient = 'Alice' if traffic_masking else 'Bob'
                        original  = replace(self.original, whisper=whisper, delete_at=delete_at)

                        backend.contacts[recipient].self_destruct_msg_timer = IntSelfDestructMsgTimer(600)

                        edited_at = backend.edit_message(recipient, original, plaintext)

                        self.assertEqual(edited_at, self.ts)
                        self.assertEqual(backend.selections, [] if traffic_masking else [('Bob', None)])
                        queue  = backend.queues.tm_message_packet if traffic_masking else backend.queues.message_packet
                        record = queue.get_nowait()
                        flags  = b'\x03' if whisper else b'\x01'

                        packet, *_fields = record
                        self.assertEqual(MessagePayload([packet]).assemble_message_packet(),
                                         flags + original.message_id + bytes(MessageHeader.PRIVATE_MESSAGE)
                                         + int_to_bytes(delete_at) + plaintext.encode())
                        self.assertEqual(record[-2], timestamp_to_bytes(self.ts))
                        self.assertEqual(record[-1], int_to_bytes(delete_at))
                        self.assertEqual(record[2] if traffic_masking else record[4], whisper)
                        if not traffic_masking:
                            self.assertEqual(record[2], backend.contacts[recipient].onion_pub_key)
                        self.assertTrue(queue.empty())
                        self.assertEqual(original.content, 'original')

    def test_edit_obeys_traffic_masking_recipient_lock(self) -> None:
        """Reject an edit addressed outside the locked conversation before queueing."""
        backend = DeliveryBackend(traffic_masking=True)
        with self.assertRaisesRegex(RuntimeError, 'locked conversation'):
            backend.edit_message('Bob', self.original, 'edited')

        self.assertEqual(backend.selections, [])
        self.assertEqual(backend.tx_window.contact, backend.contacts['Alice'])
        self.assertTrue(backend.queues.tm_message_packet.empty())


class TestOutboundMessageDeletion(unittest.TestCase):
    """Test deletion eligibility and the queued message identity."""

    def setUp(self) -> None:
        """Create a sent text row and freeze deletion validation time."""
        self.ts       = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        self.original = MessageHistoryDisplay(self.ts - timedelta(minutes=1), 'You', 'original', False,
                                               is_from_user=True, message_id=BytesMessageID(b'DELETE01'))

        clock_patch = patch('src.backend.transmitter.queue_packet.outbound_delivery.datetime')
        clock       = clock_patch.start()
        self.addCleanup(clock_patch.stop)
        clock.now.return_value = self.ts

    def test_ineligible_rows_are_rejected_before_selection(self) -> None:
        """Reject received, non-text, canceled, and unidentified rows independently."""
        invalid_rows = (
            replace(self.original, is_from_user=False),
            replace(self.original, system=True),
            replace(self.original, event=True),
            replace(self.original, file_name='report.txt'),
            replace(self.original, canceled=True),
            replace(self.original, message_id=BytesMessageID(b'')),
            replace(self.original, message_id=BytesMessageID(b'I' * 9)),
        )
        for original in invalid_rows:
            with self.subTest(original=original):
                backend = DeliveryBackend()
                with self.assertRaisesRegex(ValueError, r'^Only sent text messages can be deleted\.$'):
                    backend.delete_message('Bob', original)

                self.assertEqual(backend.selections, [])
                self.assertTrue(backend.queues.message_packet.empty())

    def test_expired_messages_are_rejected_at_and_after_deadline(self) -> None:
        """Reject deletion at the expiry boundary without selecting a recipient."""
        for delete_at in (int(self.ts.timestamp()) - 1, int(self.ts.timestamp())):
            with self.subTest(delete_at=delete_at):
                backend  = DeliveryBackend()
                original = replace(self.original, delete_at=delete_at)
                with self.assertRaisesRegex(ValueError, r'^This message has expired\.$'):
                    backend.delete_message('Bob', original)

                self.assertEqual(backend.selections, [])
                self.assertTrue(backend.queues.message_packet.empty())

    def test_deletion_queues_original_id_in_both_delivery_modes(self) -> None:
        """Queue an empty deletion payload for retained and unexpired messages."""
        for masking in (False, True):
            for delete_at in (0, int(self.ts.timestamp()) + 1):
                with self.subTest(masking=masking, delete_at=delete_at):
                    backend   = DeliveryBackend(traffic_masking=masking)
                    recipient = 'Alice' if masking else 'Bob'
                    original  = replace(self.original, delete_at=delete_at, whisper=True)

                    backend.delete_message(recipient, original)

                    queue  = backend.queues.tm_message_packet if masking else backend.queues.message_packet
                    record = queue.get_nowait()

                    packet, *_fields = record
                    self.assertEqual(MessagePayload([packet]).assemble_message_packet(),
                                     b'\x04' + original.message_id
                                     + bytes(MessageHeader.PRIVATE_MESSAGE) + bytes(8))
                    self.assertEqual(record[-1], bytes(8))
                    self.assertFalse(record[2] if masking else record[4])
                    if not masking:
                        self.assertEqual(record[2], backend.contacts[recipient].onion_pub_key)
                    self.assertEqual(backend.selections, [] if masking else [('Bob', None)])
                    self.assertTrue(queue.empty())
                    self.assertEqual(original.content, 'original')

    def test_deletion_obeys_masking_recipient_lock(self) -> None:
        """Reject deletion outside the locked conversation without queueing."""
        backend = DeliveryBackend(traffic_masking=True)
        with self.assertRaisesRegex(RuntimeError, 'locked conversation'):
            backend.delete_message('Bob', self.original)

        self.assertEqual(backend.selections, [])
        self.assertTrue(backend.queues.tm_message_packet.empty())


class TestOutboundFileDelivery(unittest.TestCase):
    """Test normal and masked file preparation and delivery."""

    def setUp(self) -> None:
        """Create fresh real files for every delivery test."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def create_file(self, name: str = 'report.txt', data: bytes = b'file contents') -> Path:
        """Write a file under the isolated test directory."""
        path = Path(self.directory.name) / name
        path.write_bytes(data)
        return path

    def test_passthrough_queues_one_file_for_receiver(self) -> None:
        """Queue the intact file exactly once in normal mode."""
        data = b''.join(sha256(bytes([index])).digest() for index in range(32))
        path = self.create_file(data=data)
        backend = DeliveryBackend()
        backend.settings.max_decompress_size_mb = IntMaxDecompressSizeMB(1)

        backend.passthrough_file(path)

        packed, _, _ = unpack_command_queue_data(backend.queues.command_packet.get_nowait())
        assert isinstance(packed, PassthroughFilePT)
        self.assertEqual(unpack_passthrough_file(packed, 1).pt_bytes, b'report.txt\x00' + data)
        self.assertTrue(backend.queues.command_packet.empty())
        self.assertTrue(backend.queues.tm_command_packet.empty())
        self.assertTrue(backend.queues.relay_packet.empty())
        self.assertTrue(backend.queues.message_packet.empty())
        self.assertTrue(backend.queues.tm_file_packet.empty())
        self.assertEqual(backend.selections, [])

    def test_passthrough_rejects_traffic_masking_before_reading_or_queueing(self) -> None:
        """Reject Passthrough without reading the file or scheduling delivery."""
        backend = DeliveryBackend(traffic_masking=True)
        path    = self.create_file()
        with patch('src.backend.transmitter.queue_packet.outbound_delivery.read_attachment') as read:
            with self.assertRaisesRegex(SoftError, r'^Passthrough is disabled during Traffic Masking\.$'):
                backend.passthrough_file(path)

        read.assert_not_called()
        self.assertTrue(backend.queues.command_packet.empty())
        self.assertTrue(backend.queues.tm_command_packet.empty())
        self.assertTrue(backend.queues.packet_tracking_events.empty())

    def test_passthrough_rejects_protected_and_oversized_files_before_queueing(self) -> None:
        """Apply attachment protection and count the file framing against the Receiver limit."""
        backend = DeliveryBackend()
        backend.settings.max_decompress_size_mb = IntMaxDecompressSizeMB(1)
        with self.assertRaisesRegex(RuntimeError, "Can't send TFC database"):
            backend.passthrough_file(self.create_file(next(iter(TFCDatabaseFileName))))
        with self.assertRaisesRegex(SoftError, 'exceeds the maximum decompressed file size'):
            backend.passthrough_file(self.create_file(data=bytes(1_000_000)))

        self.assertTrue(backend.queues.command_packet.empty())
        self.assertTrue(backend.queues.relay_packet.empty())

    def test_declassification_queues_exact_file_without_recipient_selection(self) -> None:
        """Queue approved plaintext for Relay export without selecting a contact."""
        backend = DeliveryBackend()
        path    = self.create_file(data=b'plaintext\x00contents')

        backend.declassify_file(path)

        datagram, metadata, correlation_id = unpack_relay_datagram_queue_data(backend.queues.relay_packet.get_nowait())
        self.assertEqual(datagram.to_txp_rep_bytes(),
                         bytes(DatagramHeader.DECLASSIFY_FILE) + b'report.txt\x00plaintext\x00contents')
        self.assertIsNotNone(metadata)
        event = cast(PacketTrackingEvent, backend.queues.packet_tracking_events.get_nowait())
        self.assertIs(event.status, PacketStatus.QUEUED)
        self.assertEqual(event.correlation_id, correlation_id)
        self.assertEqual(backend.selections, [])
        self.assertTrue(backend.queues.relay_packet.empty())
        self.assertTrue(backend.queues.message_packet.empty())
        self.assertTrue(backend.queues.tm_file_packet.empty())

    def test_declassification_rejects_traffic_masking_before_reading_or_queueing(self) -> None:
        """Reject plaintext export without touching the file or queues while masking."""
        backend = DeliveryBackend(traffic_masking=True)
        path    = self.create_file()
        with patch('src.backend.transmitter.queue_packet.outbound_delivery.read_attachment') as read:
            with self.assertRaisesRegex(SoftError, r'^Declassify is disabled during Traffic Masking\.$'):
                backend.declassify_file(path)

        read.assert_not_called()
        self.assertTrue(backend.queues.relay_packet.empty())
        self.assertTrue(backend.queues.packet_tracking_events.empty())

    def test_declassification_rejects_database_files_without_queueing(self) -> None:
        """Apply attachment validation before queueing a plaintext export."""
        backend = DeliveryBackend()
        path    = self.create_file(next(iter(TFCDatabaseFileName)))
        with self.assertRaisesRegex(RuntimeError, r"^Error: Can't send TFC database\.$"):
            backend.declassify_file(path)

        self.assertEqual(backend.selections, [])
        self.assertTrue(backend.queues.relay_packet.empty())

    def test_preparation_requires_masking_and_rejects_database_names(self) -> None:
        """Reject preparation in standard mode and protected database selection in masked mode."""
        path = self.create_file()
        with self.assertRaisesRegex(RuntimeError, r'^Traffic masking is not enabled\.$'):
            DeliveryBackend().prepare_traffic_masked_file('Alice', str(path))

        backend  = DeliveryBackend(traffic_masking=True)
        for name in TFCDatabaseFileName:
            with self.subTest(database=name):
                database = self.create_file(name)
                with self.assertRaisesRegex(RuntimeError, r"^Error: Can't send TFC database\.$"):
                    backend.prepare_traffic_masked_file('Alice', str(database))
                self.assertTrue(backend.queues.tm_file_packet.empty())

    def test_preparation_returns_real_file_and_estimates(self) -> None:
        """Prepare one real encrypted file with its recipient, path, count, and ETA."""
        backend = DeliveryBackend(traffic_masking=True)
        path    = self.create_file(data=b'report contents' * 30)

        preparation = backend.prepare_traffic_masked_file('Alice', str(path))

        self.assertEqual(preparation.recipient, 'Alice')
        self.assertEqual(preparation.path, path)
        self.assertIsInstance(preparation.traffic_masked_file, TrafficMaskedFile)
        self.assertEqual(preparation.packet_count,
                         preparation.traffic_masked_file.count_number_of_packets())
        self.assertEqual(preparation.estimated_delivery_time,
                         preparation.traffic_masked_file.time_hr)

    def test_normal_file_delegates_once_and_returns_actual_size(self) -> None:
        """Send through normal multicast delivery and format real file metadata."""
        backend = DeliveryBackend()
        path    = self.create_file('brief.bin', b'12345')

        with patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_normal_file') as queue_file:
            result = backend.send_file('Bob', str(path))

        queue_file.assert_called_once_with(path, backend.settings, backend.queues, backend.window)
        self.assertEqual(backend.selections, [('Bob', None)])
        self.assertEqual(result.file_name, 'brief.bin')
        self.assertEqual(result.file_size, '5.0B')
        self.assertEqual(result.cancel_batch_id, '')

    def test_send_rejects_database_before_normal_delivery(self) -> None:
        """Prevent a protected TFC database from reaching multicast delivery."""
        backend = DeliveryBackend()
        with patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_normal_file') as queue_file:
            for name in TFCDatabaseFileName:
                with self.subTest(database=name):
                    path = self.create_file(name)
                    with self.assertRaisesRegex(RuntimeError, r"^Error: Can't send TFC database\.$"):
                        backend.send_file('Alice', str(path))

        queue_file.assert_not_called()

    def test_masked_send_builds_and_queues_real_file_payload(self) -> None:
        """Create a masked file on demand and return its queue cancellation identity."""
        backend  = DeliveryBackend(traffic_masking=True)
        path     = self.create_file('masked.txt', b'masked file')
        batch_id = b'FILE1234'

        with patch('src.backend.transmitter.queue_packet.queue_packet.os.urandom', return_value=batch_id):
            result = backend.send_file('Alice', str(path))

        record = backend.queues.tm_file_packet.get_nowait()
        self.assertIsInstance(FilePayload([record[0]]), FilePayload)
        self.assertEqual(record[3], batch_id)
        self.assertEqual(result.file_name, 'masked.txt')
        self.assertEqual(result.file_size, '11.0B')
        self.assertEqual(result.cancel_batch_id, batch_id.hex())

    def test_matching_preparation_is_reused_without_reencrypting(self) -> None:
        """Queue an approved preparation without constructing another encrypted file."""
        backend     = DeliveryBackend(traffic_masking=True)
        path        = self.create_file()
        preparation = backend.prepare_traffic_masked_file('Alice', str(path))

        with patch('src.backend.transmitter.queue_packet.outbound_delivery.TrafficMaskedFile') as constructor:
            result = backend.send_file('Alice', str(path), preparation=preparation)

        constructor.assert_not_called()
        self.assertEqual(result.file_name, preparation.traffic_masked_file.file_name)
        self.assertFalse(backend.queues.tm_file_packet.empty())

    def test_mismatched_preparation_is_rejected_without_queueing(self) -> None:
        """Reject reuse when either its recipient or path differs from this send request."""
        backend = DeliveryBackend(traffic_masking=True)
        path    = self.create_file('one.txt')
        other   = self.create_file('two.txt')
        preparation = backend.prepare_traffic_masked_file('Alice', str(path))
        mismatches = (
            ('Alice', other, preparation),
            ('Alice', path, TrafficMaskedFilePreparation('Bob', path, preparation.packet_count,
                                                         preparation.estimated_delivery_time,
                                                         preparation.traffic_masked_file)),
        )

        for recipient, selected_path, candidate in mismatches:
            with self.subTest(path=selected_path, preparation_recipient=candidate.recipient):
                with self.assertRaisesRegex(RuntimeError, '^Prepared file does not match'):
                    backend.send_file(recipient, str(selected_path), preparation=candidate)

        self.assertTrue(backend.queues.tm_file_packet.empty())


class TestBlockedOutboundDelivery(unittest.TestCase):
    """Test the blocking boundary shared by message, edit, and file delivery."""

    def test_blocked_contact_prevents_all_delivery_and_preparation_in_both_modes(self) -> None:
        """Select the requested contact and reject it before constructing any packets."""
        original = MessageHistoryDisplay(datetime(2026, 1, 2), 'You', 'original', False,
                                          is_from_user=True, message_id=BytesMessageID(b'EDIT0001'))
        for masking in (False, True):
            with self.subTest(masking=masking):
                backend   = DeliveryBackend(traffic_masking=masking)
                recipient = 'Alice' if masking else 'Bob'
                backend.contacts[recipient].is_blocked = BoolContactIsBlocked(True)
                with patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_message') as message, \
                     patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_normal_file') as normal_file, \
                     patch('src.backend.transmitter.queue_packet.outbound_delivery.TrafficMaskedFile') as masked_file, \
                     patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_payload') as payload:
                    with self.assertRaisesRegex(RuntimeError, '^Contact is currently blocked, no messages can be sent\\.$'):
                        backend.send_message(recipient, 'hello')
                    with self.assertRaisesRegex(RuntimeError, '^Contact is currently blocked, no messages can be sent\\.$'):
                        backend.edit_message(recipient, original, 'edited')
                    with self.assertRaisesRegex(RuntimeError, '^Contact is currently blocked, no messages can be sent\\.$'):
                        backend.delete_message(recipient, original)
                    with self.assertRaisesRegex(RuntimeError, '^Contact is currently blocked, no messages can be sent\\.$'):
                        backend.send_file(recipient, 'blocked.txt')
                    if masking:
                        with self.assertRaisesRegex(RuntimeError, '^Contact is currently blocked, no messages can be sent\\.$'):
                            backend.prepare_traffic_masked_file(recipient, 'blocked.txt')

                message.assert_not_called()
                normal_file.assert_not_called()
                masked_file.assert_not_called()
                payload.assert_not_called()
                self.assertIs(backend.tx_window.contact, backend.contacts[recipient])
                self.assertEqual(backend.selections, [] if masking else [('Bob', None)])
                self.assertTrue(backend.queues.message_packet.empty())
                self.assertTrue(backend.queues.tm_message_packet.empty())
                self.assertTrue(backend.queues.tm_file_packet.empty())
                self.assertTrue(backend.queues.relay_packet.empty())

    def test_one_blocked_group_member_prevents_delivery_to_every_member(self) -> None:
        """Reject a group with a blocked member even when its first member is unblocked."""
        for masking in (False, True):
            with self.subTest(masking=masking):
                backend = DeliveryBackend()
                alice   = backend.contacts['Alice']
                bob     = backend.contacts['Bob']
                bob.is_blocked = BoolContactIsBlocked(True)
                backend.settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(2)
                selected = Group(GroupName('Work'), GroupID(b'GRP1'),
                                 BoolLogMessages(True), BoolShowNotifications(True),
                                 [alice, bob], backend.settings, Mock(), alice.profile_pub_key)
                backend.tx_window.contact = None
                backend.tx_window.group   = selected
                backend.settings.traffic_masking = BoolTrafficMasking(masking)
                if masking:
                    backend.tx_window.bind_traffic_masking()

                with patch.object(DeliveryBackend, '_window_matches_recipient', return_value=True), \
                     patch('src.backend.transmitter.queue_packet.outbound_delivery.queue_message') as message:
                    with self.assertRaisesRegex(RuntimeError, '^Contact is currently blocked, no messages can be sent\\.$'):
                        backend.send_message('Work', 'group hello')

                message.assert_not_called()
                self.assertIs(backend.tx_window.group, selected)
                self.assertEqual(backend.selections, [])
                self.assertFalse(alice.is_blocked)
                self.assertTrue(bob.is_blocked)
                self.assertTrue(backend.queues.message_packet.empty())
                self.assertTrue(backend.queues.tm_message_packet.empty())


class TestOutboundCompositionHooks(unittest.TestCase):
    """Test that the uncomposed facade makes every required hook explicit."""

    def test_base_hooks_require_backend_composition(self) -> None:
        """Raise for recipient validation, matching, and selection without a composer."""
        backend = OutboundDeliveryBackend()

        with self.assertRaises(NotImplementedError):
            backend._require_traffic_masking_recipient('Alice')  # noqa: SLF001
        with self.assertRaises(NotImplementedError):
            backend._window_matches_recipient('Alice')  # noqa: SLF001
        with self.assertRaises(NotImplementedError):
            backend._select_recipient('Alice')  # noqa: SLF001


if __name__ == '__main__':
    unittest.main()
