"""Exercise real authenticated Receiver message flows and persisted ratchets.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from contextlib import ExitStack
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.receiver.messages.handle_message_datagram import handle_message_datagram
from src.backend.receiver.payload_buffer import PayloadBuffer, PayloadKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyUser
from src.common.crypto.pt_ct import MessageAssemblyPacketContactCT, MessageAssemblyPacketUserPT, MessageHeaderContactCT
from src.common.entities.payload import MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import CompoundFieldLength, FieldLength, FileReceptionMode, MessageHeader, Origin, ProgramID
from src.common.types_compound import FileKeyDict
from src.common.types_custom import BytesMessage
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from tests.factories import create_contact


class Profiles:
    """Expose the one profile whose keys are persisted in this test."""

    def __init__(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Retain the contact's profile identity."""
        self.profile_pub_key = profile_pub_key

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return the profile IDs used to partition key storage."""
        return (self.profile_pub_key,)


class TestAuthenticatedMessageFlow(unittest.TestCase):
    """Keep encryption, assembly, key storage, and logging real; observe the UI boundary."""

    def setUp(self) -> None:
        """Create one contact with distinct directional keys and isolated encrypted databases."""
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(TemporaryDirectory())
        stack.enter_context(patch('src.database.database.get_working_dir', return_value=directory))
        stack.enter_context(patch('src.database.db_logs.get_working_dir', return_value=directory))
        stack.enter_context(patch('src.database.db_logs.ensure_dir'))
        stack.enter_context(patch('src.database.db_keys.ensure_dir'))
        self.contact = create_contact()
        self.settings = cast(Settings, cast(object, SimpleNamespace(program_id=ProgramID.RX, db_prefix='rx',
                                                                    max_number_of_contacts=1, log_file_masking=False)))
        self.profiles = Profiles(self.contact.profile_pub_key)
        self.master = MasterKey.__new__(MasterKey)
        self.master.replace_active_key(b'k' * 32)
        self.keys = KeyStore(self.master, self.settings, self.profiles)
        self.keys.add_keyset(self.contact.onion_pub_key, HeaderKeyUser(b'a' * 32), MessageKeyUser(b'b' * 32),
                             HeaderKeyContact(b'c' * 32), MessageKeyContact(b'd' * 32), self.contact.profile_pub_key)
        self.contacts = Mock(spec=ContactList)
        self.contacts.get_contact_by_pub_key.return_value = self.contact
        self.chat = Mock()
        self.windows = Mock()
        self.windows.get_or_create_window.return_value = self.chat
        self.payloads = PayloadBuffer()
        self.file_keys: FileKeyDict = {}
        self.log = MessageLog(self.master, self.settings)
        self.timestamp = datetime(2026, 2, 3, 12, 30)

    def packets(self,
                text           : str,
                incoming       : bool,
                whisper        : bool          = False,
                skipped        : int           = 0,
                *,
                message_header : MessageHeader = MessageHeader.PRIVATE_MESSAGE,
                ) -> tuple[MessagePayload, list[DatagramIncomingMessage | DatagramOutgoingMessage]]:
        """Encrypt a message payload using the independent sender's corresponding ratchet."""
        keyset = self.keys.get_keysets_for_profile(self.contact.profile_pub_key)[0]
        receiving_key = keyset.rx_rk if incoming else keyset.tx_rk
        assert receiving_key is not None
        sender = RatchetKeyUser(receiving_key.raw_bytes, receiving_key.ratchet_state)
        header = HeaderKeyUser(b'c' * 32 if incoming else b'a' * 32)
        for _ in range(skipped):
            sender = sender.next_key()
        payload = MessagePayload.from_bytes(BytesMessage(bytes([int(whisper) << 1]) + bytes(8)
                                                         + message_header + bytes(8) + text.encode()))
        datagrams: list[DatagramIncomingMessage | DatagramOutgoingMessage] = []
        for packet in payload:
            encrypted_header = header.encrypt_and_sign(sender.ratchet_plaintext)
            encrypted_packet = sender.encrypt_and_sign(MessageAssemblyPacketUserPT(packet.raw_bytes))
            sender = sender.next_key()
            datagram: DatagramIncomingMessage | DatagramOutgoingMessage
            if incoming:
                datagram = DatagramIncomingMessage(self.contact.onion_pub_key,
                                                    MessageHeaderContactCT(encrypted_header.ct_bytes),
                                                    MessageAssemblyPacketContactCT(encrypted_packet.ct_bytes),
                                                    timestamp=self.timestamp, profile_pub_key=self.contact.profile_pub_key)
            else:
                datagram = DatagramOutgoingMessage(self.contact.profile_pub_key, self.contact.onion_pub_key,
                                                    encrypted_header, encrypted_packet, timestamp=self.timestamp)
            datagrams.append(datagram)
        return payload, datagrams

    def receive(self, datagram: DatagramIncomingMessage | DatagramOutgoingMessage) -> None:
        """Run the complete Receiver handler with real packet and payload services."""
        handle_message_datagram(datagram, self.windows, self.payloads, self.contacts, self.keys,
                                Mock(), self.settings, self.file_keys, self.log)

    def test_oversized_file_key_is_rejected_before_base85_decoding(self) -> None:
        """Reject an oversized authenticated file key with file reception disabled."""
        self.contact.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY
        _, datagrams = self.packets('A' * 81, incoming=True, message_header=MessageHeader.FILE_KEY)
        self.assertEqual(len(datagrams), 1)

        with (patch('src.backend.receiver.messages.file_key_message.base64.b85decode') as decode,
              self.assertRaisesRegex(SoftError, 'Received an invalid file key message')):
            self.receive(datagrams[0])

        decode.assert_not_called()
        self.windows.sys_msg_win.add_new_system_message.assert_called_once()
        self.chat.add_new_message.assert_not_called()
        self.assertEqual(self.file_keys, {})
        self.assertEqual(list(self.log), [])

    def test_authenticated_message_length_counts_unicode_code_points(self) -> None:
        """Accept the full UTF-8 width at the shared limit and reject one extra code point."""
        text = '🙂' * FieldLength.MESSAGE_MAX_LEN
        _, datagrams = self.packets(text, incoming=True)
        for datagram in datagrams:
            self.receive(datagram)
        self.chat.add_new_message.assert_called_once_with(
            self.timestamp, self.contact, Origin.CONTACT, text, whisper=False, delete_at=0, message_id=bytes(8))
        logged = list(self.log)
        self.assertTrue(logged)

        _, datagrams = self.packets(text + '🙂', incoming=True)
        for datagram in datagrams[:-1]:
            self.receive(datagram)
        with self.assertRaisesRegex(SoftError, 'exceeds 32,767 characters'):
            self.receive(datagrams[-1])

        self.chat.add_new_message.assert_called_once()
        self.assertEqual(list(self.log), logged)

    def test_authenticated_message_cannot_decompress_past_the_wire_budget(self) -> None:
        """Apply the exact byte ceiling before decoding an assembled live message."""
        _, datagrams = self.packets('x' * CompoundFieldLength.ASSEMBLED_MESSAGE_MAX, incoming=True)
        for datagram in datagrams[:-1]:
            self.receive(datagram)
        with self.assertRaisesRegex(SoftError, 'Decompression aborted'):
            self.receive(datagrams[-1])

        self.windows.get_or_create_window.assert_not_called()
        self.assertEqual(list(self.log), [])

    def test_short_and_long_messages_display_and_log_in_both_directions_after_skipped_packets(self) -> None:
        """Catch up ratchets, display complete UTF-8 messages once, and retain every assembly packet."""
        long_text = 'Hello 🌍 ' + ''.join(sha256(str(index).encode()).hexdigest() for index in range(64))
        expected_entries: list[bytes] = []
        for incoming in (True, False):
            expected_state = 0
            for text in ('Hello 🌍', long_text):
                with self.subTest(incoming=incoming, long=text == long_text):
                    self.chat.reset_mock()
                    payload, datagrams = self.packets(text, incoming, skipped=3)
                    self.assertEqual(len(payload) > 1, text == long_text)
                    for datagram in datagrams[:-1]:
                        self.receive(datagram)
                        self.chat.add_new_message.assert_not_called()
                    self.receive(datagrams[-1])
                    origin = Origin.CONTACT if incoming else Origin.USER
                    self.chat.add_new_message.assert_called_once_with(
                        self.timestamp, self.contact, origin, text, whisper=False,
                        delete_at=0, message_id=bytes(8))
                    self.windows.get_or_create_window.assert_called_with(WindowUID.for_contact(self.contact))
                    expected_entries.extend(packet.raw_bytes for packet in payload)
                    self.assertEqual([entry[-CompoundFieldLength.ASSEMBLY_PACKET_PT:] for entry in self.log],
                                     expected_entries)
                    restored = KeyStore(self.master, self.settings, self.profiles)
                    keyset = restored.get_keysets_for_profile(self.contact.profile_pub_key)[0]
                    ratchet = keyset.rx_rk if incoming else keyset.tx_rk
                    assert ratchet is not None
                    expected_state += 3 + len(datagrams)
                    self.assertEqual(ratchet.ratchet_state.value, expected_state)
                    with self.assertRaisesRegex(SoftError, 'expired hash ratchet counter'):
                        self.receive(datagrams[-1])
                    self.chat.add_new_message.assert_called_once()

    def test_bad_header_or_packet_mac_preserves_ratchet_until_the_authentic_packet_arrives(self) -> None:
        """Reject changed ciphertext without committing catch-up or losing the valid retry."""
        _, datagrams = self.packets('Authentic message', incoming=True, skipped=3)
        original = datagrams[0]
        stored = self.keys.get_keysets_for_profile(self.contact.profile_pub_key)[0].serialize()
        for corrupt_header in (True, False):
            with self.subTest(header=corrupt_header):
                header = original.ct_header.ct_bytes
                packet = original.ct_packet.ct_bytes
                if corrupt_header:
                    header = header[:-1] + bytes([header[-1] ^ 1])
                else:
                    packet = packet[:-1] + bytes([packet[-1] ^ 1])
                damaged = DatagramIncomingMessage(self.contact.onion_pub_key, MessageHeaderContactCT(header),
                                                   MessageAssemblyPacketContactCT(packet), timestamp=self.timestamp,
                                                   profile_pub_key=self.contact.profile_pub_key)
                with self.assertRaisesRegex(SoftError, 'invalid.*MAC'):
                    self.receive(damaged)
                restored = KeyStore(self.master, self.settings, self.profiles)
                self.assertEqual(restored.get_keysets_for_profile(self.contact.profile_pub_key)[0].serialize(), stored)
                self.assertEqual(self.keys.get_keysets_for_profile(self.contact.profile_pub_key)[0].serialize(), stored)
                self.chat.add_new_message.assert_not_called()
                self.assertEqual(list(self.log), [])
        self.receive(original)
        self.chat.add_new_message.assert_called_once()

    def test_empty_whispers_display_clear_the_payload_and_leave_no_log_entries(self) -> None:
        """Honor the whisper request for both contact messages and local sent copies."""
        for incoming in (True, False):
            with self.subTest(incoming=incoming):
                self.chat.reset_mock()
                _, datagrams = self.packets('', incoming, whisper=True)
                with self.assertRaisesRegex(SoftError, 'Whisper message complete'):
                    self.receive(datagrams[0])
                self.chat.add_new_message.assert_called_once_with(
                    self.timestamp, self.contact, Origin.CONTACT if incoming else Origin.USER,
                    '', whisper=True, delete_at=0, message_id=bytes(8))
                key = PayloadKey(self.contact.profile_pub_key, self.contact.onion_pub_key)
                if incoming:
                    payload = self.payloads.get_message_payload_from_contact(key)
                else:
                    payload = self.payloads.get_message_payload_from_user(key)
                self.assertFalse(payload.has_packets)
                self.assertEqual(list(self.log), [])
                self.assertEqual(Path(self.log.path_to_db).stat().st_size, 0)
