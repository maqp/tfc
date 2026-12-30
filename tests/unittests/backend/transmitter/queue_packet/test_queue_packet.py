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
from typing import cast
from unittest.mock import patch

from src.backend.transmitter.queue_packet.queue_packet import (
    GeneratedMessageWindow,
    MessageRequest,
    queue_command,
    queue_message,
    queue_payload,
)
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.payload import FilePayload, MessagePayload, Payload
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.packet_tracking import PacketStatus, PacketTrackingEvent, PacketType
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, FieldLength, MessageHeader, RxCommand
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolIsWhisperedMessage,
    BoolLogAsPlaceHolder,
    BoolLogMessages,
    BoolShowNotifications,
    BoolTrafficMasking,
    BytesFile,
    BytesMessage,
    IntMaxNumberOfGroupMembers,
    StrPlaintextMessage,
)
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


def create_queues() -> TxQueue:
    """Construct the real queue wrapper with deterministic synchronous queues."""
    with patch('src.common.queues.Queue', Queue):
        return TxQueue()


def create_settings(*, traffic_masking: bool = False) -> Settings:
    """Create the real settings type with the one field consumed here."""
    settings = Settings.__new__(Settings)
    settings.traffic_masking = BoolTrafficMasking(traffic_masking)
    return settings


def contact_window(*names: str) -> TxWindow:
    """Select a real contact on a real transmitter window."""
    contacts = [create_contact(name) for name in names]
    window   = TxWindow(cast(ContactList, object()), cast(GroupList, object()))
    window.contact = contacts[0]
    if len(contacts) > 1:
        return GeneratedMessageWindow(WindowUID.for_contact(contacts[0]), contacts)  # type: ignore[return-value]
    return window


class TestMessageModels(unittest.TestCase):
    """Test plaintext serialization and generated delivery windows."""

    def test_message_request_counts_combining_marks_and_emoji_code_points(self) -> None:
        """Apply the shared limit to text independently of UTF-8 width or visible glyphs."""
        text = '👩🏽‍💻' + 'e\u0301' + '🙂' * (FieldLength.MESSAGE_MAX_LEN - 6)
        request = MessageRequest(StrPlaintextMessage(text), is_edit=True)
        self.assertEqual(request.plaintext_bytes.decode(), text)

        with self.assertRaisesRegex(SoftError, 'at most 32,767 characters'):
            MessageRequest(StrPlaintextMessage(text + '\u0301'), is_edit=True)

    def test_message_request_serializes_whisper_and_utf8_plaintext(self) -> None:
        """Encode the no-log bit separately from Unicode message content."""
        request = MessageRequest(StrPlaintextMessage('Terve, Bob'), BoolIsWhisperedMessage(True))

        self.assertEqual(request.flags_bytes, b'\x02')
        self.assertEqual(request.plaintext_bytes, 'Terve, Bob'.encode())

    def test_edit_flag_preserves_whisper_and_unicode_plaintext(self) -> None:
        """Mark an edit independently of its no-log request and text encoding."""
        for whisper, expected_flags in ((False, b'\x01'), (True, b'\x03')):
            with self.subTest(whisper=whisper):
                request = MessageRequest(StrPlaintextMessage('Korjattu: hyvää päivää'),
                                         BoolIsWhisperedMessage(whisper), is_edit=True)

                self.assertEqual(request.flags_bytes, expected_flags)
                self.assertEqual(request.plaintext_bytes, 'Korjattu: hyvää päivää'.encode())

    def test_generated_window_exposes_real_contacts_and_identity(self) -> None:
        """Retain recipient order, profile-scoped identity, and logging policy."""
        alice  = create_contact(log_messages=BoolLogMessages(False))
        bob    = create_contact('Bob')
        uid    = WindowUID.for_contact(alice)
        window = GeneratedMessageWindow(uid, [alice, bob])

        self.assertFalse(window.is_group_window)
        self.assertEqual(window.uid_bytes, uid.raw_bytes)
        self.assertEqual(bytes(window.uid_tbytes), uid.raw_bytes)
        self.assertFalse(window.log_messages_tbytes)
        self.assertEqual(list(window), [alice, bob])
        self.assertEqual(len(window), 2)

    def test_delete_flag_preserves_whisper(self) -> None:
        """Serialize deletion independently of the no-log preference."""
        for whisper, expected_flags in ((False, b'\x04'), (True, b'\x06')):
            with self.subTest(whisper=whisper):
                request = MessageRequest(StrPlaintextMessage(''),
                                         BoolIsWhisperedMessage(whisper), is_delete=True)

                self.assertEqual(request.flags_bytes, expected_flags)
                self.assertEqual(request.plaintext_bytes, b'')


class TestQueueMessage(unittest.TestCase):
    """Test message headers and recipient routing with real payload objects."""

    def test_private_message_queues_exact_plaintext_for_selected_contact(self) -> None:
        """Build a private payload containing whisper, type, and plaintext fields."""
        queues  = create_queues()
        window  = contact_window('Alice')
        request = MessageRequest(StrPlaintextMessage('hello'), BoolIsWhisperedMessage(True))

        queue_message(create_settings(), queues, window, request)

        queue_data = queues.message_packet.get_nowait()
        packet, profile_key, contact_key, log_messages, log_as_ph, uid, metadata, correlation_id, _timestamp, _delete_at = queue_data
        contact = cast(Contact, window.contact)
        self.assertEqual(MessagePayload([packet]).assemble_message_packet(),
                         b'\x02' + request.message_id
                         + bytes(MessageHeader.PRIVATE_MESSAGE) + bytes(8) + b'hello')
        self.assertEqual((profile_key, contact_key),
                         (contact.profile_pub_key, contact.onion_pub_key))
        self.assertTrue(log_messages)
        self.assertFalse(log_as_ph)
        self.assertEqual(bytes(uid), window.uid_bytes)
        self.assertIs(metadata.packet_type, PacketType.MESSAGE)
        self.assertEqual(len(correlation_id), 16)
        event = cast(PacketTrackingEvent, queues.packet_tracking_events.get_nowait())
        self.assertIs(event.status, PacketStatus.QUEUED)
        self.assertEqual(event.correlation_id, correlation_id)
        self.assertTrue(queues.message_packet.empty())

    def test_group_message_uses_group_id_shared_message_id_and_all_members(self) -> None:
        """Prefix one group identity and message ID before fanout to every member."""
        queues = create_queues()
        alice  = create_contact()
        bob    = create_contact('Bob', profile_pub_key=alice.profile_pub_key)
        group_settings = create_settings()
        group_settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(10)
        group = Group(GroupName('Work'), GroupID(b'GRP1'), BoolLogMessages(True),
                      BoolShowNotifications(True), [alice, bob],
                      group_settings, lambda: None, alice.profile_pub_key)
        window = TxWindow(cast(ContactList, object()), cast(GroupList, object()))
        window.group = group
        group_message_id = b'I' * 16
        request = MessageRequest(StrPlaintextMessage('team'))

        with patch('src.backend.transmitter.queue_packet.queue_packet.os.urandom',
                   return_value=group_message_id) as random_bytes:
            queue_message(create_settings(), queues, window,
                          request)

        self.assertEqual(random_bytes.call_count, 3)
        self.assertTrue(all(call.args == (16,) for call in random_bytes.call_args_list))
        records  = [queues.message_packet.get_nowait(), queues.message_packet.get_nowait()]
        expected = (b'\x00' + request.message_id
                    + bytes(MessageHeader.GROUP_MESSAGE) + bytes(8) + b'GRP1' + group_message_id + b'team')
        self.assertEqual([MessagePayload([record[0]]).assemble_message_packet() for record in records],
                         [expected, expected])
        self.assertEqual([record[2] for record in records], [alice.onion_pub_key, bob.onion_pub_key])

    def test_explicit_header_bypasses_private_and_group_header_selection(self) -> None:
        """Use an explicitly supplied protocol header without drawing randomness."""
        queues = create_queues()
        window = contact_window('Alice')

        request = MessageRequest(StrPlaintextMessage('key material'))
        with patch('src.backend.transmitter.queue_packet.queue_packet.os.urandom') as random_bytes:
            queue_message(create_settings(), queues, window,
                          request,
                          msg_header=MessageHeader.FILE_KEY)

        packet = queues.message_packet.get_nowait()[0]
        self.assertEqual(MessagePayload([packet]).assemble_message_packet(),
                         b'\x00' + request.message_id
                         + bytes(MessageHeader.FILE_KEY) + bytes(8) + b'key material')
        random_bytes.assert_called_once_with(16)


class TestQueuePayload(unittest.TestCase):
    """Test command, standard, masked, and rejected payload routing."""

    def test_command_uses_mode_specific_queue_and_tracking_context(self) -> None:
        """Queue a real serialized command in standard and masking modes."""
        for masking, queue_name in ((False, 'command_packet'), (True, 'tm_command_packet')):
            with self.subTest(masking=masking):
                queues  = create_queues()
                command = SerializedCommand(RxCommand.CLEAR_SCREEN)

                queue_command(create_settings(traffic_masking=masking), queues, command)

                packet, metadata, correlation_id, timestamp = getattr(queues, queue_name).get_nowait()
                self.assertEqual(packet.header, AsmPacket.C_S_HEADER)
                self.assertIs(metadata.packet_type, PacketType.COMMAND)
                self.assertEqual(len(correlation_id), 16)
                self.assertIsInstance(timestamp, bytes)
                self.assertEqual(len(timestamp), 4)
                event = cast(PacketTrackingEvent, queues.packet_tracking_events.get_nowait())
                self.assertEqual(event.correlation_id, correlation_id)

    def test_message_or_file_requires_window_before_any_queue_effect(self) -> None:
        """Reject recipient-bearing payloads when no selected window exists."""
        queues   = create_queues()
        payloads = (MessagePayload.from_bytes(BytesMessage(b'message')),
                    FilePayload.from_bytes(BytesFile(b'file')))

        for payload in payloads:
            with self.subTest(payload=payload.PAYLOAD_TYPE):
                with self.assertRaises(SoftError) as raised:
                    queue_payload(payload, create_settings(), queues)
                self.assertEqual(raised.exception.message,
                                 'Error: Window is required for message and file payloads.')
                self.assertTrue(raised.exception.clear_before)

        self.assertTrue(queues.message_packet.empty())
        self.assertTrue(queues.tm_message_packet.empty())
        self.assertTrue(queues.tm_file_packet.empty())

    def test_masking_lock_must_match_selected_profile_scoped_window(self) -> None:
        """Prevent masked plaintext from being redirected to another conversation."""
        queues  = create_queues()
        window  = contact_window('Alice')
        payload = MessagePayload.from_bytes(BytesMessage(b'secret'))

        for lock in (None, b'wrong-window'):
            with self.subTest(lock=lock):
                window.traffic_masking_uid = lock
                with self.assertRaises(SoftError) as raised:
                    queue_payload(payload, create_settings(traffic_masking=True), queues, window)
                self.assertEqual(raised.exception.message,
                                 'Error: Traffic masking is locked to another conversation.')

        self.assertTrue(queues.tm_message_packet.empty())
        self.assertTrue(queues.packet_tracking_events.empty())

    def test_masked_message_and_file_include_batch_progress_and_each_recipient(self) -> None:
        """Preserve batch identity, packet indexes, logging, and per-recipient tracking."""
        alice  = create_contact()
        bob    = create_contact('Bob', profile_pub_key=alice.profile_pub_key)
        window = GeneratedMessageWindow(WindowUID.for_contact(alice), [alice, bob])
        window.traffic_masking_uid = window.uid_bytes
        settings = create_settings(traffic_masking=True)

        payloads = ((MessagePayload.from_bytes(BytesMessage(b'message')), 'tm_message_packet', b'M' * 8),
                    (FilePayload.from_bytes(BytesFile(b'file')), 'tm_file_packet', b'F' * 8))
        for payload, queue_name, batch_id in payloads:
            with self.subTest(queue_name=queue_name):
                queues = create_queues()
                with patch('src.backend.transmitter.queue_packet.queue_packet.os.urandom', return_value=batch_id):
                    returned_id = queue_payload(payload, settings, queues, window,
                                                BoolLogAsPlaceHolder(True))

                self.assertEqual(returned_id, batch_id)
                packet, log_messages, log_as_ph, stored_id, index, count, contexts, _timestamp, _delete_at = \
                    getattr(queues, queue_name).get_nowait()
                self.assertIs(packet, next(iter(payload)))
                self.assertTrue(log_messages)
                self.assertTrue(log_as_ph)
                self.assertEqual((stored_id, index, count), (batch_id, 0, 1))
                self.assertEqual([context[0] for context in contexts],
                                 [alice.onion_pub_key, bob.onion_pub_key])
                self.assertEqual(queues.packet_tracking_events.qsize(), 2)

    def test_standard_file_routes_each_real_packet_to_each_contact(self) -> None:
        """Fan out a file payload with the selected profile and window identity."""
        queues  = create_queues()
        window  = contact_window('Alice', 'Bob')
        payload = FilePayload.from_bytes(BytesFile(b'file-data'))
        result  = queue_payload(payload, create_settings(), queues, window)

        self.assertIsNone(result)
        records = [queues.message_packet.get_nowait(), queues.message_packet.get_nowait()]
        self.assertEqual([record[2] for record in records],
                         [contact.onion_pub_key for contact in window])
        self.assertEqual([record[5] for record in records], [window.uid_tbytes, window.uid_tbytes])
        self.assertEqual(queues.packet_tracking_events.qsize(), 2)

    def test_unsupported_payload_is_rejected_without_output(self) -> None:
        """Reject a base payload that has no outbound routing contract."""
        queues  = create_queues()
        payload = Payload()

        with self.assertRaises(SoftError) as raised:
            queue_payload(payload, create_settings(), queues, contact_window('Alice'))

        self.assertEqual(raised.exception.message, 'Error: Unsupported payload type.')
        self.assertTrue(raised.exception.clear_before)
        self.assertTrue(queues.message_packet.empty())

    def test_any_blocked_recipient_rejects_message_and_file_packets_in_both_modes(self) -> None:
        """Reject the entire delivery before creating tracking records or batch IDs."""
        payloads = (MessagePayload.from_bytes(BytesMessage(b'message')),
                    FilePayload.from_bytes(BytesFile(b'file')))
        for masking in (False, True):
            for count, blocked_index in ((1, 0), (2, 0), (2, 1)):
                for payload in payloads:
                    with self.subTest(masking=masking, count=count, blocked_index=blocked_index,
                                      payload=payload.PAYLOAD_TYPE):
                        contacts = [create_contact(name) for name in ('Alice', 'Bob')][:count]
                        contacts[blocked_index].is_blocked = BoolContactIsBlocked(True)
                        window = GeneratedMessageWindow(WindowUID.for_contact(contacts[0]), contacts)
                        window.traffic_masking_uid = window.uid_bytes
                        queues = create_queues()

                        with patch('src.backend.transmitter.queue_packet.queue_packet.os.urandom') as random_bytes:
                            with self.assertRaises(SoftError) as raised:
                                queue_payload(payload, create_settings(traffic_masking=masking), queues, window)

                        self.assertEqual(raised.exception.message,
                                         'Contact is currently blocked, no messages can be sent.')
                        self.assertFalse(raised.exception.output)
                        random_bytes.assert_not_called()
                        self.assertTrue(queues.message_packet.empty())
                        self.assertTrue(queues.tm_message_packet.empty())
                        self.assertTrue(queues.tm_file_packet.empty())
                        self.assertTrue(queues.relay_packet.empty())
                        self.assertTrue(queues.packet_tracking_events.empty())


if __name__ == '__main__':
    unittest.main()
