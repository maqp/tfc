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
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import call, MagicMock, Mock, patch

from src.backend.receiver.messages.handle_message_datagram import (
    handle_message_datagram,
    log_ignored_file_packet,
    log_masking_packets,
    process_cancelled_payload,
    process_complete_message_payload,
    process_message,
)
from src.backend.receiver.payload_buffer import PayloadBuffer, PayloadKey
from src.common.entities.assembly_packet import (
    AssemblyPacket,
    FileAssemblyPacketContact,
    FileAssemblyPacketUser,
    MessageAssemblyPacketContact,
    MessageAssemblyPacketUser,
)
from src.common.entities.payload import FilePayload, MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import FileReceptionMode, AsmPacket, CompoundFieldLength, FieldLength, MessageFlags, MessageHeader, Origin, TrafficMaskingData
from src.common.types_custom import BoolContactIsBlocked, BoolDatagramDompleted, BoolLogMessages, BoolRespectSelfDestructMsg, BytesMessageID, BytesMsgDeleteAt
from src.common.utils.encoding import int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_logs import MessageLog
from src.database.db_settings import Settings
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact
from tests.utils import cd_unit_test, cleanup


def packet_bytes(header: AsmPacket) -> bytes:
    """Build a structurally valid assembly packet with the selected header."""
    return bytes(header) + b'P' * (CompoundFieldLength.ASSEMBLY_PACKET_PT - 1)


class TestMessageDatagramHandling(unittest.TestCase):
    """Test packet routing, assembly, cancellation, and cleanup."""

    def setUp(self) -> None:
        """Create explicit collaborators around a real contact identity."""
        self.unit_test_dir = cd_unit_test()

        self.ts       = datetime(2026, 9, 21, 13)
        self.contact  = create_contact()
        self.datagram = SimpleNamespace(ts              = self.ts,
                                        pub_key_contact = self.contact.onion_pub_key,
                                        profile_pub_key = self.contact.profile_pub_key)
        self.windows  = cast(WindowList, cast(object, SimpleNamespace(sys_msg_win=Mock(), ratchet_catchup=None)))
        self.keys     = cast(KeyStore, object())
        self.groups   = cast(GroupList, object())
        self.settings = cast(Settings, cast(object, SimpleNamespace(log_file_masking=True)))

        self.file_keys: dict[Any, Any] = {}

        self.log = cast(MessageLog, object())
        self.contacts = Mock(spec=ContactList, get_contact_by_pub_key=Mock(return_value=self.contact))
        self.buffer   = Mock(spec=PayloadBuffer,
                             get_message_payload_from_user     = Mock(),
                             get_message_payload_from_contact  = Mock(),
                             get_file_payload_from_user        = Mock(),
                             get_file_payload_from_contact     = Mock(),
                             should_ignore_contact_file_packet = Mock(return_value=False),
                             validate_assembly_packet          = Mock(),
                             reject_contact_file_start         = Mock())

    def tearDown(self) -> None:
        """Remove the temporary directory and any log data created by the test."""
        cleanup(self.unit_test_dir)

    def run_handler(self, assembly_packet: Any, payload: Any) -> None:
        """Invoke the handler with decryption isolated at its tested boundary."""
        getter = {MessageAssemblyPacketUser    : self.buffer.get_message_payload_from_user,
                  MessageAssemblyPacketContact : self.buffer.get_message_payload_from_contact,
                  FileAssemblyPacketUser       : self.buffer.get_file_payload_from_user,
                  FileAssemblyPacketContact    : self.buffer.get_file_payload_from_contact}[type(assembly_packet)]
        getter.return_value = payload

        with patch('src.backend.receiver.messages.handle_message_datagram.decrypt_message_datagram', return_value=assembly_packet):
            datagram = cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, self.datagram))
            handle_message_datagram(datagram,
                                    self.windows,
                                    self.buffer,
                                    self.contacts,
                                    self.keys,
                                    self.groups,
                                    self.settings,
                                    self.file_keys,
                                    self.log)

    def test_unscoped_message_is_rejected_before_lookup_decryption_or_assembly(self) -> None:
        """Discard a missing owner without resolving a contact or touching payloads."""
        self.datagram.profile_pub_key = None
        datagram = cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, self.datagram))

        with patch('src.backend.receiver.messages.handle_message_datagram.decrypt_message_datagram') as decrypt:
            with self.assertRaisesRegex(SoftError, 'Discarded message without a local profile') as raised:
                handle_message_datagram(datagram, self.windows, self.buffer, self.contacts, self.keys,
                                        self.groups, self.settings, self.file_keys, self.log)

        self.assertFalse(raised.exception.output)
        self.contacts.get_contact_by_pub_key.assert_not_called()
        decrypt.assert_not_called()
        self.assertEqual(self.buffer.mock_calls, [])
        self.assertEqual(self.file_keys, {})

    def test_blocked_incoming_message_is_rejected_before_decryption_or_assembly(self) -> None:
        """Discard blocked contact traffic before touching keys or payload buffers."""
        self.contact.is_blocked    = BoolContactIsBlocked(True)
        self.datagram.is_from_user = False

        with patch('src.backend.receiver.messages.handle_message_datagram.decrypt_message_datagram') as decrypt:
            with self.assertRaisesRegex(SoftError, 'Discarded message from blocked contact') as raised:
                datagram = cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, self.datagram))
                handle_message_datagram(datagram, self.windows, self.buffer, self.contacts, self.keys,
                                        self.groups, self.settings, self.file_keys, self.log)

        self.assertFalse(raised.exception.output)
        decrypt.assert_not_called()
        self.buffer.get_message_payload_from_contact.assert_not_called()
        self.buffer.validate_assembly_packet.assert_not_called()
        self.assertEqual(self.file_keys, {})

    def test_each_packet_direction_selects_its_profile_scoped_payload(self) -> None:
        """Route all message/file origins through the matching payload collection."""
        cases = (
            (MessageAssemblyPacketUser(    packet_bytes(AsmPacket.M_A_HEADER)), self.buffer.get_message_payload_from_user),
            (MessageAssemblyPacketContact( packet_bytes(AsmPacket.M_A_HEADER)), self.buffer.get_message_payload_from_contact),
            (FileAssemblyPacketUser(       packet_bytes(AsmPacket.F_A_HEADER)), self.buffer.get_file_payload_from_user),
            (FileAssemblyPacketContact(    packet_bytes(AsmPacket.F_A_HEADER)), self.buffer.get_file_payload_from_contact),
        )
        expected_key = PayloadKey(self.contact.profile_pub_key, self.contact.onion_pub_key)

        getters: tuple[Mock, ...] = (self.buffer.get_message_payload_from_user,
                                    self.buffer.get_message_payload_from_contact,
                                    self.buffer.get_file_payload_from_user,
                                    self.buffer.get_file_payload_from_contact)

        for assembly_packet, expected_getter in cases:
            with self.subTest(packet_type=type(assembly_packet).__name__):
                for getter in getters:
                    getter.reset_mock()

                payload = SimpleNamespace(add_assembly_packet = Mock(),
                                          log_masking_ctr     = 0,
                                          is_complete         = False,
                                          __len__             = lambda _: 0)

                self.settings.last_user_activity = 10.0
                with patch('src.backend.receiver.messages.handle_message_datagram.time.monotonic', return_value=100.0):
                    self.run_handler(assembly_packet, payload)
                expected_activity = 100.0 if assembly_packet.origin == Origin.USER else 10.0
                self.assertEqual(self.settings.last_user_activity, expected_activity)

                self.contacts.get_contact_by_pub_key.assert_called_with(self.contact.onion_pub_key,
                                                                        self.contact.profile_pub_key)
                expected_getter.assert_called_once_with(expected_key)
                payload.add_assembly_packet.assert_called_once_with(assembly_packet)

    def test_user_noise_does_not_restart_the_fallback_timer(self) -> None:
        """Exclude authenticated Transmitter cover packets from user activity."""
        self.settings.last_user_activity = 10.0

        message_log = Mock(spec=MessageLog)
        self.log    = message_log

        noise = MessageAssemblyPacketUser(packet_bytes(AsmPacket.P_N_HEADER))
        with self.assertRaisesRegex(SoftError, 'noise packet'):
            self.run_handler(noise, MessagePayload())
        self.assertEqual(self.settings.last_user_activity, 10.0)
        message_log.insert_log_entry.assert_called_once()

    def test_forged_user_message_does_not_restart_the_fallback_timer(self) -> None:
        """Require successful decryption even when the outer packet claims user origin."""
        self.settings.last_user_activity = 10.0
        self.datagram.is_from_user = True
        with (patch('src.backend.receiver.messages.handle_message_datagram.decrypt_message_datagram',
                    side_effect=SoftError('Invalid MAC.', output=False)),
              self.assertRaisesRegex(SoftError, 'Invalid MAC')):
            datagram = cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, self.datagram))
            handle_message_datagram(datagram, self.windows, self.buffer, self.contacts, self.keys,
                                    self.groups, self.settings, self.file_keys, self.log)
        self.assertEqual(self.settings.last_user_activity, 10.0)
        self.buffer.get_message_payload_from_user.assert_not_called()
        self.buffer.validate_assembly_packet.assert_not_called()

    def test_unknown_packet_type_is_rejected_before_payload_mutation(self) -> None:
        """Reject a decrypted object that is not a supported assembly-packet type."""
        unknown = SimpleNamespace(origin=Origin.CONTACT)
        with (patch('src.backend.receiver.messages.handle_message_datagram.decrypt_message_datagram', return_value=unknown), self.assertRaises(SoftError) as raised):
            datagram = cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, self.datagram))
            handle_message_datagram(datagram,
                                    self.windows,
                                    self.buffer,
                                    self.contacts,
                                    self.keys,
                                    self.groups,
                                    self.settings,
                                    self.file_keys,
                                    self.log)

        self.assertEqual(raised.exception.message, 'Could not determine assembly packet payload type.')
        self.assertFalse(raised.exception.output)
        self.buffer.get_message_payload_from_user.assert_not_called()
        self.buffer.get_file_payload_from_contact.assert_not_called()

    def test_ignored_contact_file_packet_is_only_masked(self) -> None:
        """Return before assembly when the buffer marks an incoming file packet ignored."""
        assembly_packet = FileAssemblyPacketContact(packet_bytes(AsmPacket.F_A_HEADER))
        payload         = SimpleNamespace(add_assembly_packet=Mock())

        self.buffer.should_ignore_contact_file_packet.return_value = True

        with patch('src.backend.receiver.messages.handle_message_datagram.log_ignored_file_packet') as log_ignored:
            self.run_handler(assembly_packet, payload)

        expected_key = PayloadKey(self.contact.profile_pub_key, self.contact.onion_pub_key)

        self.buffer.should_ignore_contact_file_packet.assert_called_once_with(expected_key, assembly_packet)
        log_ignored.assert_called_once_with(self.contact, Origin.CONTACT, self.contact.log_messages, self.settings, self.log)
        payload.add_assembly_packet.assert_not_called()

    def test_disabled_file_reception_rejects_new_transfer_before_assembly(self) -> None:
        """Reject and remember a new contact file start when reception is disabled."""
        self.contact.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY
        assembly_packet             = FileAssemblyPacketContact(packet_bytes(AsmPacket.F_S_HEADER))
        payload                     = SimpleNamespace(has_packets         = False,
                                                      add_assembly_packet = Mock())

        with patch('src.backend.receiver.messages.handle_message_datagram.log_ignored_file_packet') as log_ignored, self.assertRaises(SoftError) as raised:
            self.run_handler(assembly_packet, payload)

        expected_key = PayloadKey(self.contact.profile_pub_key, self.contact.onion_pub_key)
        self.assertEqual(raised.exception.message, 'Alert! Discarded file from Alice as file reception for them is disabled.')
        self.assertTrue(raised.exception.bold)
        self.buffer.reject_contact_file_start.assert_called_once_with(expected_key, assembly_packet)
        log_ignored.assert_called_once()
        payload.add_assembly_packet.assert_not_called()

    def test_disabled_file_reception_does_not_reset_existing_transfer(self) -> None:
        """Discard another start without replacing an in-progress file payload."""
        self.contact.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY
        assembly_packet             = FileAssemblyPacketContact(packet_bytes(AsmPacket.F_L_HEADER))
        payload                     = SimpleNamespace(has_packets         = True,
                                                      add_assembly_packet = Mock())

        with patch('src.backend.receiver.messages.handle_message_datagram.log_ignored_file_packet'), self.assertRaises(SoftError):
            self.run_handler(assembly_packet, payload)

        self.buffer.reject_contact_file_start.assert_not_called()
        payload.add_assembly_packet.assert_not_called()

    def test_cancelled_payload_is_reported_after_masking(self) -> None:
        """Convert a cancel assembly error into a user-visible cancellation notice."""
        assembly_packet = MessageAssemblyPacketContact(packet_bytes(AsmPacket.M_C_HEADER))
        error           = SoftError('message payload transmission was cancelled.', output=False)
        payload         = SimpleNamespace(add_assembly_packet = Mock(side_effect=error),
                                          log_masking_ctr     = 1,
                                          payload_type_hr     = 'message',
                                          __len__             = lambda _: 0)

        with (patch('src.backend.receiver.messages.handle_message_datagram.log_masking_packets')       as log_masking,
              patch('src.backend.receiver.messages.handle_message_datagram.process_cancelled_payload') as cancelled):
            self.run_handler(assembly_packet, payload)

        log_masking.assert_called_once_with(self.contact,
                                            Origin.CONTACT,
                                            self.contact.log_messages,
                                            self.settings,
                                            payload,
                                            self.log)

        cancelled.assert_called_once_with(self.ts,
                                          self.contact,
                                          Origin.CONTACT,
                                          payload,
                                          self.windows)

    def test_assembly_error_is_raised_after_logging_masking_packets(self) -> None:
        """Preserve assembly failures after accounting for their masking packets."""
        assembly_packet = MessageAssemblyPacketContact(packet_bytes(AsmPacket.M_A_HEADER))
        error           = SoftError('dropped packet')
        payload         = SimpleNamespace(add_assembly_packet = Mock(side_effect=error),
                                          log_masking_ctr     = 2,
                                          __len__             = lambda _: 0)

        with patch('src.backend.receiver.messages.handle_message_datagram.log_masking_packets') as log_masking, self.assertRaises(SoftError) as raised:
            self.run_handler(assembly_packet, payload)

        self.assertIs(raised.exception, error)
        log_masking.assert_called_once()

    def test_complete_payload_is_processed_with_last_packet_timestamp(self) -> None:
        """Process a completed payload using the datagram timestamp and all dependencies."""
        assembly_packet = MessageAssemblyPacketUser(packet_bytes(AsmPacket.M_S_HEADER))
        payload         = SimpleNamespace(add_assembly_packet = Mock(),
                                          log_masking_ctr     = 0,
                                          is_complete         = True,
                                          __len__             = lambda _: 1)

        with patch('src.backend.receiver.messages.handle_message_datagram.process_complete_message_payload') as complete:
            self.run_handler(assembly_packet, payload)

        complete.assert_called_once_with(self.ts,
                                         self.contact,
                                         Origin.USER,
                                         self.contact.log_messages,
                                         payload,
                                         self.windows,
                                         self.groups,
                                         self.settings,
                                         self.log,
                                         self.file_keys)


class TestCompletePayload(unittest.TestCase):
    """Test complete message/file processing and mandatory cleanup."""

    def setUp(self) -> None:
        """Create common arguments for completion behavior."""
        self.ts       = datetime(2026, 9, 21, 13, 30)
        self.contact  = create_contact()
        self.windows  = cast(WindowList, object())
        self.groups   = cast(GroupList, object())
        self.settings = SimpleNamespace(log_file_masking=True)
        self.log      = cast(MessageLog, object())
        self.file_keys: dict[Any, Any] = {}

    def args(self, payload: Any) -> tuple[Any, ...]:
        """Return the exact completion call arguments."""
        return (self.ts,
                self.contact,
                Origin.CONTACT,
                True,
                payload,
                self.windows,
                self.groups,
                self.settings,
                self.log,
                self.file_keys)

    def test_completed_file_is_stored_masked_and_cleared(self) -> None:
        """Store a complete file, mask its packets, and always clear plaintext state."""
        payload = MagicMock(spec=FilePayload)

        with patch('src.backend.receiver.messages.handle_message_datagram.log_masking_packets') as log_masking, self.assertRaises(SoftError) as raised:
            process_complete_message_payload(*self.args(payload))

        self.assertEqual(raised.exception.message, 'File storage complete.')
        self.assertFalse(raised.exception.output)
        payload.assemble_and_store_file.assert_called_once_with(self.ts, self.contact, self.windows)

        log_masking.assert_called_once_with(self.contact,
                                            Origin.CONTACT,
                                            True,
                                            self.settings,
                                            payload,
                                            self.log,
                                            completed=BoolDatagramDompleted(True))

        payload.clear_assembly_packets.assert_called_once_with()

    def test_message_error_is_raised_after_clearing_payload_and_logging_masking_packets(self) -> None:
        """Clear assembled plaintext and preserve a message-processing failure."""
        payload = MagicMock(spec=MessagePayload)
        error   = SoftError('invalid message')

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_message', side_effect=error),
              patch('src.backend.receiver.messages.handle_message_datagram.log_masking_packets') as log_masking, self.assertRaises(SoftError) as raised):
            process_complete_message_payload(*self.args(payload))

        self.assertIs(raised.exception, error)
        log_masking.assert_called_once()
        payload.clear_assembly_packets.assert_called_once_with()

    def test_successful_message_is_cleared_without_completion_masking(self) -> None:
        """Clear a successfully processed message without adding error placeholders."""
        payload = MagicMock(spec=MessagePayload)

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_message')     as message,
              patch('src.backend.receiver.messages.handle_message_datagram.log_masking_packets') as log_masking):
            process_complete_message_payload(*self.args(payload))

        message.assert_called_once_with(self.ts,
                                        self.contact,
                                        Origin.CONTACT,
                                        True,
                                        payload,
                                        self.windows,
                                        self.groups,
                                        self.log,
                                        self.file_keys)

        log_masking.assert_not_called()
        payload.clear_assembly_packets.assert_called_once_with()

    def test_unrecognized_payload_is_only_cleared(self) -> None:
        """Clear an unsupported completed payload without dispatching either processor."""
        payload = MagicMock()

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_message')     as message,
              patch('src.backend.receiver.messages.handle_message_datagram.log_masking_packets') as log_masking):
            process_complete_message_payload(*self.args(payload))

        payload.assemble_and_store_file.assert_not_called()
        message.assert_not_called()
        log_masking.assert_not_called()
        payload.clear_assembly_packets.assert_called_once_with()


class TestProcessMessage(unittest.TestCase):
    """Test complete message parsing, display, and persistence."""

    def setUp(self) -> None:
        """Create an iterable payload and real contact identity."""
        self.ts       = datetime(2026, 9, 21, 14)
        self.contact  = create_contact()
        self.packet_a = object()
        self.packet_b = object()
        self.payload  = MagicMock(spec=MessagePayload)

        self.payload.__iter__.return_value = iter((self.packet_a, self.packet_b))

        self.window     = SimpleNamespace(add_new_message=Mock())
        self.sys_window = SimpleNamespace(add_new_system_message=Mock())

        self.windows = Mock(spec=WindowList,
                            get_or_create_window = Mock(return_value=self.window),
                            sys_msg_win          = self.sys_window)
        self.groups = cast(GroupList, object())
        self.log    = cast(MessageLog, object())

        self.file_keys: dict[Any, Any] = {}

    def set_message(self,
                    header  : bytes,
                    body    : bytes,
                    whisper : bool = False
                    ) -> None:
        """Set the independently assembled message bytes returned by the payload."""
        flags = b'\x02' if whisper else b'\x00'
        self.payload.assemble_message_packet.return_value = flags + bytes(8) + header + bytes(8) + body

    def test_missing_flags_byte_is_rejected(self) -> None:
        """Require the byte containing the whisper flag before message dispatch."""
        self.payload.assemble_message_packet.return_value = b''

        with self.assertRaises(SoftError) as raised:
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        self.assertEqual(raised.exception.message, 'Error: Message from contact had invalid flags.')
        self.windows.get_or_create_window.assert_not_called()

    def test_unsupported_flag_bits_are_rejected_without_display_or_logging(self) -> None:
        """Reject every reserved flag bit before dispatch or persistent effects."""
        for flags in (1 << bit for bit in range(3, 8)):
            with self.subTest(flags=flags):
                self.payload.assemble_message_packet.return_value = (
                    bytes([flags]) + bytes(8) + bytes(MessageHeader.PRIVATE_MESSAGE) + bytes(8) + b'hello')
                with (patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
                      self.assertRaisesRegex(SoftError, 'Message from contact had invalid flags')):
                    process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                    self.payload, self.windows, self.groups, self.log, self.file_keys)

                self.windows.get_or_create_window.assert_not_called()
                self.window.add_new_message.assert_not_called()
                write.assert_not_called()

    def test_truncated_message_id_is_rejected_without_effects(self) -> None:
        """Require the entire message identity before parsing the remaining fields."""
        for size in range(FieldLength.MESSAGE_ID):
            with self.subTest(size=size):
                self.payload.assemble_message_packet.return_value = b'\x00' + b'I' * size
                with (patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
                      self.assertRaisesRegex(SoftError, 'Message from contact had an invalid message ID')):
                    process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                    self.payload, self.windows, self.groups, self.log, self.file_keys)

                self.windows.get_or_create_window.assert_not_called()
                self.window.add_new_message.assert_not_called()
                write.assert_not_called()

    def test_private_edit_forwards_identity_and_deadline_and_logs_its_packets(self) -> None:
        """Apply a private edit without appending a message and retain its wire metadata."""
        message_id = BytesMessageID(b'EDIT0001')
        delete_at  = BytesMsgDeleteAt(int_to_bytes(int(self.ts.timestamp()) + 60))

        self.payload.assemble_message_packet.return_value = (
            bytes([MessageFlags.EDIT_MESSAGE]) + message_id + bytes(MessageHeader.PRIVATE_MESSAGE)
            + delete_at + b'edited')

        with (patch('src.backend.receiver.messages.handle_message_datagram.apply_received_edit') as edit,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write):
            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                            self.payload, self.windows, self.groups, self.log, self.file_keys)

        self.windows.get_or_create_window.assert_called_once_with(WindowUID.for_contact(self.contact))
        edit.assert_called_once_with(self.window, self.log, self.contact, Origin.CONTACT, message_id,
                                     'edited', False, int(self.ts.timestamp()) + 60, timestamp=self.ts)
        self.window.add_new_message.assert_not_called()
        self.assertEqual(write.call_args_list,
                         [call(packet, self.contact.profile_pub_key, self.contact.onion_pub_key,
                               self.log, Origin.CONTACT, timestamp=self.ts, delete_at=delete_at)
                          for packet in (self.packet_a, self.packet_b)])

    def test_deletion_rejects_combined_flags_and_nonzero_deadlines(self) -> None:
        """Reject malformed deletions before accessing windows, logs, or workers."""
        for flags, deadline in ((MessageFlags.DELETE_MESSAGE | MessageFlags.EDIT_MESSAGE, 0),
                                (MessageFlags.DELETE_MESSAGE | MessageFlags.WHISPER, 0),
                                (MessageFlags.DELETE_MESSAGE, 1)):
            with self.subTest(flags=flags, deadline=deadline):
                self.payload.assemble_message_packet.return_value = (
                    bytes([flags]) + bytes(8) + bytes(MessageHeader.PRIVATE_MESSAGE) + int_to_bytes(deadline))
                with (patch('src.backend.receiver.messages.handle_message_datagram.apply_received_delete') as delete,
                      patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
                      self.assertRaisesRegex(SoftError, 'Message deletion had invalid flags or deadline')):
                    process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                    self.payload, self.windows, self.groups, self.log, self.file_keys)
                delete.assert_not_called()
                write.assert_not_called()
                self.windows.get_or_create_window.assert_not_called()

    def test_group_deletion_forwards_log_and_returns_without_logging(self) -> None:
        """Delegate group deletion with its identity and persistent log dependency."""
        message_id = BytesMessageID(b'DELETE01')
        self.payload.assemble_message_packet.return_value = (
            bytes([MessageFlags.DELETE_MESSAGE]) + message_id + bytes(MessageHeader.GROUP_MESSAGE)
            + bytes(8) + b'group fields')
        with (patch('src.backend.receiver.messages.handle_message_datagram.process_group_message') as group,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write):
            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                            self.payload, self.windows, self.groups, self.log, self.file_keys)
        group.assert_called_once_with(self.ts, b'group fields', self.contact, Origin.CONTACT, False,
                                      self.groups, self.windows, message_id=message_id, delete_log=self.log)
        self.windows.get_or_create_window.assert_not_called()
        write.assert_not_called()

    def test_private_deletion_requires_empty_content_and_is_not_logged(self) -> None:
        """Delete a private original once and reject unexpected deletion text."""
        message_id = BytesMessageID(b'DELETE01')
        for content in (b'', b'unexpected'):
            with self.subTest(content=content):
                self.payload.assemble_message_packet.return_value = (
                    bytes([MessageFlags.DELETE_MESSAGE]) + message_id + bytes(MessageHeader.PRIVATE_MESSAGE)
                    + bytes(8) + content)
                with (patch('src.backend.receiver.messages.handle_message_datagram.apply_received_delete') as delete,
                      patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write):
                    if content:
                        with self.assertRaisesRegex(SoftError, 'Message deletion had unexpected content'):
                            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                            self.payload, self.windows, self.groups, self.log, self.file_keys)
                        delete.assert_not_called()
                    else:
                        process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                        self.payload, self.windows, self.groups, self.log, self.file_keys)
                        delete.assert_called_once_with(self.window, self.log, self.contact,
                                                       Origin.CONTACT, message_id)
                write.assert_not_called()
                self.window.add_new_message.assert_not_called()

    def test_whispered_group_edit_passes_log_for_recovery_without_persisting(self) -> None:
        """Pass group edits to recovery while honoring the no-log request."""
        message_id = BytesMessageID(b'EDIT0001')
        flags      = MessageFlags.EDIT_MESSAGE | MessageFlags.WHISPER

        self.payload.assemble_message_packet.return_value = (
            bytes([flags]) + message_id + bytes(MessageHeader.GROUP_MESSAGE) + bytes(8) + b'group fields')

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_group_message', return_value=True) as group,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
              self.assertRaises(SoftError) as raised):
            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                            self.payload, self.windows, self.groups, self.log, self.file_keys)

        self.assertEqual(raised.exception.message, 'Whisper message complete.')
        self.assertFalse(raised.exception.output)
        group.assert_called_once_with(self.ts, b'group fields', self.contact, Origin.CONTACT, True,
                                      self.groups, self.windows, delete_at=0, message_id=message_id,
                                      edit_log=self.log)
        self.windows.get_or_create_window.assert_not_called()
        write.assert_not_called()

    def test_file_key_edit_is_rejected_before_key_storage_or_logging(self) -> None:
        """Prevent an edit flag from turning a file key into editable text."""
        self.payload.assemble_message_packet.return_value = (
            bytes([MessageFlags.EDIT_MESSAGE]) + bytes(8) + bytes(MessageHeader.FILE_KEY)
            + bytes(8) + b'encoded key')

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_file_key_message') as file_key,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
              self.assertRaisesRegex(SoftError, 'File decryption keys cannot be edited')):
            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                            self.payload, self.windows, self.groups, self.log, self.file_keys)

        file_key.assert_not_called()
        self.assertEqual(self.file_keys, {})
        self.windows.get_or_create_window.assert_not_called()
        self.sys_window.add_new_system_message.assert_not_called()
        write.assert_not_called()

    def test_private_message_is_displayed_and_each_packet_is_logged(self) -> None:
        """Display decoded private text and persist every assembly packet with identity."""
        self.set_message(bytes(MessageHeader.PRIVATE_MESSAGE), b'hello')

        with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        self.windows.get_or_create_window.assert_called_once_with(WindowUID.for_contact(self.contact))

        self.window.add_new_message.assert_called_once_with(self.ts,
                                                            self.contact,
                                                            Origin.CONTACT,
                                                            'hello',
                                                            whisper=False,
                                                            delete_at=0, message_id=bytes(8))

        self.assertEqual(write.call_args_list, [
            call(self.packet_a, self.contact.profile_pub_key, self.contact.onion_pub_key, self.log, Origin.CONTACT, timestamp=self.ts, delete_at=bytes(8)),
            call(self.packet_b, self.contact.profile_pub_key, self.contact.onion_pub_key, self.log, Origin.CONTACT, timestamp=self.ts, delete_at=bytes(8)),
        ])

    def test_overlong_private_message_is_rejected_before_display_or_logging(self) -> None:
        """Reject private text with one character more than the message limit."""
        limit = FieldLength.MESSAGE_MAX_LEN
        self.set_message(bytes(MessageHeader.PRIVATE_MESSAGE), ('é' * (limit + 1)).encode())

        with (patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
              self.assertRaisesRegex(SoftError, f'Received message exceeds {limit:,} characters')):
            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                            self.payload, self.windows, self.groups, self.log, self.file_keys)

        self.windows.get_or_create_window.assert_not_called()
        write.assert_not_called()

    def test_truncated_deletion_deadline_is_rejected_without_effects(self) -> None:
        """Reject every incomplete deadline before displaying or storing a message."""
        for size in range(FieldLength.ENCODED_INTEGER):
            with self.subTest(size=size):
                self.payload.assemble_message_packet.return_value = (
                    bytes(9) + bytes(MessageHeader.PRIVATE_MESSAGE) + b'\x01' * size)
                with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
                    with self.assertRaisesRegex(SoftError, 'Message from contact had an invalid deletion deadline'):
                        process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                        self.payload, self.windows, self.groups, self.log, self.file_keys)

                self.windows.get_or_create_window.assert_not_called()
                self.window.add_new_message.assert_not_called()
                self.sys_window.add_new_system_message.assert_not_called()
                write.assert_not_called()
                self.assertEqual(self.file_keys, {})

    def test_nonzero_deadline_is_logged_for_each_packet_in_both_directions(self) -> None:
        """Retain the sender's exact deadline and exclude it from displayed text."""
        delete_at = BytesMsgDeleteAt(int_to_bytes(int(self.ts.timestamp()) + 60))
        self.payload.assemble_message_packet.return_value = (
            bytes(9) + bytes(MessageHeader.PRIVATE_MESSAGE) + delete_at + b'hello')

        for origin in (Origin.USER, Origin.CONTACT):
            with self.subTest(origin=origin):
                self.payload.__iter__.return_value = iter((self.packet_a, self.packet_b))
                self.window.add_new_message.reset_mock()
                with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
                    process_message(self.ts, self.contact, origin, self.contact.log_messages,
                                    self.payload, self.windows, self.groups, self.log, self.file_keys)

                self.window.add_new_message.assert_called_once_with(self.ts, self.contact, origin, 'hello', whisper=False,
                                                                    delete_at=int(self.ts.timestamp()) + 60,
                                                                    message_id=bytes(8))
                self.assertEqual(write.call_args_list,
                                 [call(packet, self.contact.profile_pub_key, self.contact.onion_pub_key,
                                       self.log, origin, timestamp=self.ts, delete_at=delete_at)
                                  for packet in (self.packet_a, self.packet_b)])

    def test_disabled_contact_expiry_preserves_content_and_logs_without_deadline(self) -> None:
        """Ignore incoming expiry for private/group originals and edits before persistence."""
        self.contact.respect_self_destruct_msg = BoolRespectSelfDestructMsg(False)
        deadline = int_to_bytes(int(self.ts.timestamp()) + 60)

        for header in (MessageHeader.PRIVATE_MESSAGE, MessageHeader.GROUP_MESSAGE):
            for flags in (0, MessageFlags.EDIT_MESSAGE):
                with self.subTest(header=header, flags=flags):
                    self.payload.assemble_message_packet.return_value = (
                        bytes([flags]) + bytes(FieldLength.MESSAGE_ID) + bytes(header) + deadline + b'hello')
                    self.payload.__iter__.return_value = iter((self.packet_a, self.packet_b))
                    self.window.add_new_message.reset_mock()
                    with (patch('src.backend.receiver.messages.handle_message_datagram.apply_received_edit') as edit,
                          patch('src.backend.receiver.messages.handle_message_datagram.process_group_message',
                                return_value=True) as group,
                          patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write):
                        process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                                        self.payload, self.windows, self.groups, self.log, self.file_keys)

                    if header == MessageHeader.GROUP_MESSAGE:
                        group.assert_called_once_with(
                            self.ts, b'hello', self.contact, Origin.CONTACT, False, self.groups, self.windows,
                            delete_at=0, message_id=bytes(FieldLength.MESSAGE_ID),
                            **({'edit_log': self.log} if flags else {}))
                        edit.assert_not_called()
                        self.window.add_new_message.assert_not_called()
                    elif flags:
                        edit.assert_called_once_with(
                            self.window, self.log, self.contact, Origin.CONTACT, bytes(FieldLength.MESSAGE_ID),
                            'hello', False, 0, timestamp=self.ts)
                        self.window.add_new_message.assert_not_called()
                    else:
                        self.window.add_new_message.assert_called_once_with(
                            self.ts, self.contact, Origin.CONTACT, 'hello', whisper=False,
                            delete_at=0, message_id=bytes(FieldLength.MESSAGE_ID))
                        edit.assert_not_called()

                    self.assertEqual(write.call_args_list,
                                     [call(packet, self.contact.profile_pub_key, self.contact.onion_pub_key,
                                           self.log, Origin.CONTACT, timestamp=self.ts,
                                           delete_at=bytes(FieldLength.ENCODED_INTEGER))
                                      for packet in (self.packet_a, self.packet_b)])

    def test_private_message_with_invalid_utf8_is_not_displayed_or_logged(self) -> None:
        """Reject invalid private text recoverably before visible or persistent effects."""
        self.set_message(bytes(MessageHeader.PRIVATE_MESSAGE), b'\xff')

        with (patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
              self.assertRaisesRegex(SoftError, 'Error: Received an invalid private message.')):
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        self.windows.get_or_create_window.assert_not_called()
        self.window.add_new_message.assert_not_called()
        write.assert_not_called()

    def test_group_logging_setting_controls_packet_persistence(self) -> None:
        """Honor the selected group's logging policy instead of the contact policy."""
        self.set_message(bytes(MessageHeader.GROUP_MESSAGE), b'group fields')

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_group_message', return_value=False) as group,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write):
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        group.assert_called_once()
        called = group.call_args.args
        self.assertEqual(called[:4], (self.ts, b'group fields', self.contact, Origin.CONTACT))
        self.assertFalse(called[4])
        self.assertIs(called[5], self.groups)
        self.assertIs(called[6], self.windows)
        write.assert_not_called()

    def test_file_key_delivery_reports_to_system_window_without_logging(self) -> None:
        """Store a file key then report its sender in the Receiver system window."""
        self.set_message(bytes(MessageHeader.FILE_KEY), b'encoded key')

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_file_key_message', return_value=self.contact.nick) as file_key,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write, self.assertRaises(SoftError) as raised):
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        self.assertEqual(raised.exception.message, 'Received file decryption key from Alice')
        file_key.assert_called_once_with(b'encoded key', self.contact, Origin.CONTACT, self.file_keys)
        self.sys_window.add_new_system_message.assert_called_once()
        write.assert_not_called()

    def test_file_key_failure_is_reported_in_system_window_without_logging(self) -> None:
        """Preserve a failed key import's message and cause at the GUI boundary."""
        self.set_message(bytes(MessageHeader.FILE_KEY), b'invalid key')
        error = SoftError('Error: Received an invalid file key message.', output=False)

        with (patch('src.backend.receiver.messages.handle_message_datagram.process_file_key_message',
                    side_effect=error) as file_key,
              patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write,
              self.assertRaises(SoftError) as raised):
            process_message(self.ts, self.contact, Origin.CONTACT, self.contact.log_messages,
                            self.payload, self.windows, self.groups, self.log, self.file_keys)

        self.assertEqual(raised.exception.message, error.message)
        self.assertIs(raised.exception.__cause__, error)
        file_key.assert_called_once_with(b'invalid key', self.contact, Origin.CONTACT, self.file_keys)
        self.sys_window.add_new_system_message.assert_called_once()
        args, kwargs = self.sys_window.add_new_system_message.call_args
        self.assertEqual(args[1], error.message)
        self.assertEqual(kwargs, {})
        self.windows.get_or_create_window.assert_not_called()
        self.assertEqual(self.file_keys, {})
        write.assert_not_called()

    def test_unknown_message_header_is_rejected_without_display_or_log(self) -> None:
        """Reject an unsupported inner message kind before side effects."""
        self.set_message(b'Z', b'payload')

        with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write, self.assertRaises(SoftError) as raised:
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        self.assertEqual(raised.exception.message, 'Error: Message from contact had an invalid header.')
        self.windows.get_or_create_window.assert_not_called()
        write.assert_not_called()

    def test_whisper_is_displayed_but_never_logged(self) -> None:
        """Display whispered text and stop before persistent logging."""
        self.set_message(bytes(MessageHeader.PRIVATE_MESSAGE), b'secret', whisper=True)

        with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write, self.assertRaises(SoftError) as raised:
            process_message(self.ts,
                            self.contact,
                            Origin.CONTACT,
                            self.contact.log_messages,
                            self.payload,
                            self.windows,
                            self.groups,
                            self.log,
                            self.file_keys)

        self.assertEqual(raised.exception.message, 'Whisper message complete.')
        self.assertFalse(raised.exception.output)
        self.window.add_new_message.assert_called_once_with(self.ts,
                                                            self.contact,
                                                            Origin.CONTACT,
                                                            'secret',
                                                            whisper = True,
                                                            delete_at = 0, message_id=bytes(8))
        write.assert_not_called()


class TestPayloadNoticesAndMasking(unittest.TestCase):
    """Test cancellation notices and traffic-masking log entries."""

    def setUp(self) -> None:
        """Create stable identities used in exact log assertions."""
        self.ts      = datetime(2026, 9, 21, 14, 30)
        self.contact = create_contact()
        self.system  = SimpleNamespace(add_new_system_message=Mock())
        self.windows = cast(WindowList, cast(object, SimpleNamespace(sys_msg_win=self.system)))
        self.log     = cast(MessageLog, object())

    def test_cancellation_notice_describes_direction_in_system_window(self) -> None:
        """Describe outgoing and incoming cancellation without using conversation windows."""
        payload = cast(MessagePayload, cast(object, SimpleNamespace(payload_type_hr='message')))
        for origin, expected in ( (Origin.USER,    'Cancelled message transmission to Alice.'),
                                  (Origin.CONTACT, 'Contact cancelled message transmission.')):
            with self.subTest(origin=origin):
                self.system.add_new_system_message.reset_mock()
                process_cancelled_payload(self.ts, self.contact, origin, payload, self.windows)
                self.system.add_new_system_message.assert_called_once_with(self.ts, expected)

    def test_masking_counter_writes_exact_placeholders_and_resets(self) -> None:
        """Replace each failed traffic-masked packet with one non-timestamped placeholder."""
        payload = MagicMock(spec=MessagePayload)
        payload.log_masking_ctr = 2
        settings = cast(Settings, cast(object, SimpleNamespace(log_file_masking=True)))

        with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
            log_masking_packets(self.contact,
                                Origin.CONTACT,
                                self.contact.log_messages,
                                settings,
                                payload,
                                self.log)

        self.assertEqual(write.call_count, 2)
        for args, kwargs in write.call_args_list:
            self.assertEqual(args[0], AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA))
            self.assertEqual(args[1:], (self.contact.profile_pub_key, self.contact.onion_pub_key, self.log, Origin.CONTACT))
            self.assertEqual(kwargs, {})
        self.assertEqual(payload.log_masking_ctr, 0)

    def test_completed_payload_masks_actual_packet_count(self) -> None:
        """Use assembled packet count for a complete payload instead of the error counter."""
        payload                      = MagicMock(spec=MessagePayload)
        payload.__len__.return_value = 3
        payload.log_masking_ctr      = 1

        with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
            log_masking_packets(self.contact,
                                Origin.USER,
                                self.contact.log_messages,
                                cast(Settings, cast(object, SimpleNamespace(log_file_masking=True))),
                                payload,
                                self.log,
                                completed=BoolDatagramDompleted(True))

        self.assertEqual(write.call_count,        3)
        self.assertEqual(payload.log_masking_ctr, 0)

    def test_disabled_masking_writes_nothing_but_resets_counter(self) -> None:
        """Clear stale masking state even when logging policy suppresses placeholders."""
        for logging, masking in ((False, True),
                                 (True, False)):

            with self.subTest(logging=logging, masking=masking):

                payload = MagicMock(spec=MessagePayload)
                payload.log_masking_ctr = 2

                with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
                    log_masking_packets(self.contact,
                                        Origin.CONTACT,
                                        BoolLogMessages(logging),
                                        cast(Settings, cast(object, SimpleNamespace(log_file_masking=masking))),
                                        payload,
                                        self.log)

                write.assert_not_called()
                self.assertEqual(payload.log_masking_ctr, 0)

    def test_ignored_file_packet_writes_one_placeholder_when_enabled(self) -> None:
        """Hide one ignored incoming file packet when both logging controls allow it."""
        with patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write:
            log_ignored_file_packet(self.contact,
                                    Origin.CONTACT,
                                    self.contact.log_messages,
                                    cast(Settings, cast(object, SimpleNamespace(log_file_masking=True))),
                                    self.log)

        args, kwargs = write.call_args
        self.assertEqual(args[0], AssemblyPacket.from_bytes(TrafficMaskingData.PLACEHOLDER_DATA))
        self.assertEqual(args[1:], (self.contact.profile_pub_key, self.contact.onion_pub_key, self.log, Origin.CONTACT))
        self.assertEqual(kwargs, {})

    def test_ignored_file_packet_is_not_logged_when_either_control_is_disabled(self) -> None:
        """Suppress ignored-file placeholders unless both logging controls are enabled."""
        for logging, masking in ((False, True),
                                 (True, False)):
            with (self.subTest(logging=logging, masking=masking),
                  patch('src.backend.receiver.messages.handle_message_datagram.MessageLog.write_log_entry') as write):

                log_ignored_file_packet(self.contact,
                                        Origin.CONTACT,
                                        BoolLogMessages(logging),
                                        cast(Settings, cast(object, SimpleNamespace(log_file_masking=masking))),
                                        self.log)
                write.assert_not_called()


if __name__ == '__main__':
    unittest.main()
