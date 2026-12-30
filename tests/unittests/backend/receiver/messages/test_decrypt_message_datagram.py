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

from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

import nacl.exceptions

from src.backend.receiver.messages.decrypt_message_datagram import (
    decrypt_assembly_packet_from_contact,
    decrypt_assembly_packet_from_user,
    decrypt_message_datagram,
    process_offset,
)
from src.common.crypto.pt_ct import (
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketContactPT,
    MessageAssemblyPacketUserCT,
    MessageAssemblyPacketUserPT,
    MessageHeaderContactCT,
    MessageHeaderUserCT,
)
from src.common.entities.assembly_packet import FileAssemblyPacketContact, MessageAssemblyPacketUser
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import AsmPacket, CryptoVarLength, HashRatchet, KexStatus, SECURITY_THREAT_PREFIX
from src.database.db_keys import KeyStore
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact


USER_HEADER_CT    = MessageHeaderUserCT(b'user header')
USER_PACKET_CT    = MessageAssemblyPacketUserCT(b'user packet')
CONTACT_HEADER_CT = MessageHeaderContactCT(b'contact header')
CONTACT_PACKET_CT = MessageAssemblyPacketContactCT(b'contact packet')


class TestOffsetValidation(unittest.TestCase):
    """Test replay and ratchet-offset validation."""

    def test_current_and_future_offsets_are_accepted(self) -> None:
        """Allow bounded catch-up offsets."""
        process_offset(0,       'packet')
        process_offset(HashRatchet.MAX_CATCHUP_OFFSET, 'packet')

    def test_authorized_offset_returns_the_progress_callback(self) -> None:
        """Pass the validated offset to the authorizer and preserve its callback."""
        progress  = Mock()
        authorize = Mock(return_value=progress)

        self.assertIs(process_offset(42, 'packet', authorize_catchup=authorize), progress)
        authorize.assert_called_once_with(42)

    def test_excessive_offset_is_reported(self) -> None:
        """Reject an authenticated header that demands excessive hashing."""
        with self.assertRaisesRegex(SoftError, 'excessive hash ratchet offset'):
            process_offset(HashRatchet.MAX_CATCHUP_OFFSET + 1, 'packet')

    def test_expired_offset_reports_security_threat(self) -> None:
        """Report a stale ratchet counter that reached decryption."""
        with self.assertRaises(SoftError) as raised:
            process_offset(-1, 'packet')

        self.assertEqual(
            raised.exception.message,
            'Security threat blocked: Received packet had an expired hash ratchet counter.')
        self.assertTrue(raised.exception.output)


class TestMessageDatagramDispatch(unittest.TestCase):
    """Test direction-specific decryption routing."""

    def setUp(self) -> None:
        """Create real outgoing and incoming typed datagrams."""
        self.contact  = create_contact()
        self.windows  = cast(WindowList, object())
        self.keys     = cast(KeyStore, object())
        self.outgoing = DatagramOutgoingMessage(self.contact.profile_pub_key, self.contact.onion_pub_key,
                                                USER_HEADER_CT, USER_PACKET_CT)
        self.incoming = DatagramIncomingMessage(self.contact.onion_pub_key, CONTACT_HEADER_CT, CONTACT_PACKET_CT, profile_pub_key=self.contact.profile_pub_key)

    def test_outgoing_copy_uses_user_direction_keys(self) -> None:
        """Route local-sender copies through the user-direction ratchet."""
        expected = object()
        with patch('src.backend.receiver.messages.decrypt_message_datagram.decrypt_assembly_packet_from_user', return_value=expected) as user_decrypt, \
             patch('src.backend.receiver.messages.decrypt_message_datagram.decrypt_assembly_packet_from_contact') as contact_decrypt:
            result = decrypt_message_datagram(self.outgoing, self.windows, self.keys, self.contact)

        self.assertIs(result, expected)
        user_decrypt.assert_called_once_with(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT, None)
        contact_decrypt.assert_not_called()

    def test_incoming_message_uses_contact_direction_keys(self) -> None:
        """Route remote-sender messages through the contact-direction ratchet."""
        expected = object()
        with patch('src.backend.receiver.messages.decrypt_message_datagram.decrypt_assembly_packet_from_contact', return_value=expected) as contact_decrypt, \
             patch('src.backend.receiver.messages.decrypt_message_datagram.decrypt_assembly_packet_from_user') as user_decrypt:
            result = decrypt_message_datagram(self.incoming, self.windows, self.keys, self.contact)

        self.assertIs(result, expected)
        contact_decrypt.assert_called_once_with(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT, None)
        user_decrypt.assert_not_called()


class TestAssemblyPacketDecryption(unittest.TestCase):
    """Test header authentication, replay checks, and payload authentication."""

    def setUp(self) -> None:
        """Create a real contact and system-message output boundary."""
        self.contact         = create_contact()
        self.system_messages = Mock()
        self.windows         = cast(WindowList, cast(object, SimpleNamespace(
            sys_msg_win=SimpleNamespace(add_new_system_message=self.system_messages))))
        self.keys = Mock()

    def assert_window_error(self, message: str) -> None:
        """Check exact SoftError reporting through the system window."""
        args, kwargs = self.system_messages.call_args
        self.assertEqual(args[1], message)
        self.assertEqual(kwargs, {})

    def test_malformed_user_header_prevents_payload_decryption(self) -> None:
        """Translate sent-header validation failures into a security notice."""
        error = ValidationError('malformed header')
        self.keys.auth_and_decrypt_sent_packet_header.side_effect = error

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_user(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet sent to Alice had a malformed encrypted header.'
        self.assertEqual(raised.exception.message, message)
        self.assertIs(raised.exception.__cause__, error)
        self.keys.auth_and_decrypt_sent_assembly_packet.assert_not_called()
        self.assert_window_error(message)

    def test_malformed_contact_header_prevents_payload_decryption(self) -> None:
        """Translate received-header validation failures before decrypting content."""
        error = ValidationError('malformed header')
        self.keys.auth_and_decrypt_received_packet_header.side_effect = error

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_contact(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet from Alice had a malformed encrypted header.'
        self.assertEqual(raised.exception.message, message)
        self.assertIs(raised.exception.__cause__, error)
        self.keys.auth_and_decrypt_received_assembly_packet.assert_not_called()
        self.assert_window_error(message)

    def test_malformed_user_payload_reports_validation_failure(self) -> None:
        """Report malformed sent ciphertext after authenticating its offset."""
        error = ValidationError('malformed payload')
        self.keys.auth_and_decrypt_sent_packet_header.return_value = 7
        self.keys.auth_and_decrypt_sent_assembly_packet.side_effect = error

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_user(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet sent to Alice had malformed encrypted payload data.'
        self.assertEqual(raised.exception.message, message)
        self.assertIs(raised.exception.__cause__, error)
        self.keys.auth_and_decrypt_sent_assembly_packet.assert_called_once_with(
            self.contact.onion_pub_key, self.contact.profile_pub_key, USER_PACKET_CT, offset=7, max_offset=7, progress=None)
        self.assert_window_error(message)

    def test_malformed_contact_payload_reports_validation_failure(self) -> None:
        """Report malformed received ciphertext after authenticating its offset."""
        error = ValidationError('malformed payload')
        self.keys.auth_and_decrypt_received_packet_header.return_value = 11
        self.keys.auth_and_decrypt_received_assembly_packet.side_effect = error

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_contact(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet from Alice had malformed encrypted payload data.'
        self.assertEqual(raised.exception.message, message)
        self.assertIs(raised.exception.__cause__, error)
        self.keys.auth_and_decrypt_received_assembly_packet.assert_called_once_with(
            self.contact.onion_pub_key, self.contact.profile_pub_key, CONTACT_PACKET_CT, offset=11, max_offset=11, progress=None)
        self.assert_window_error(message)

    def test_malformed_contact_plaintext_is_rejected_after_decryption(self) -> None:
        """Reject invalid plaintext length or headers despite valid authentication."""
        for raw_packet in (b'too short', b'\xff' + bytes(CryptoVarLength.PADDING)):
            with self.subTest(raw_packet=raw_packet):
                self.system_messages.reset_mock()
                self.keys.auth_and_decrypt_received_packet_header.return_value   = 0
                self.keys.auth_and_decrypt_received_assembly_packet.return_value = MessageAssemblyPacketContactPT(raw_packet)

                with self.assertRaises(SoftError) as raised:
                    decrypt_assembly_packet_from_contact(
                        self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

                message = f'{SECURITY_THREAT_PREFIX} Received packet from Alice had malformed assembly packet data.'
                self.assertEqual(raised.exception.message, message)
                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.assert_window_error(message)

    def test_malformed_user_plaintext_is_rejected_after_decryption(self) -> None:
        """Report malformed sent plaintext through the system window with its cause."""
        for raw_packet in (b'too short', b'\xff' + bytes(CryptoVarLength.PADDING)):
            with self.subTest(raw_packet=raw_packet):
                self.system_messages.reset_mock()
                self.keys.auth_and_decrypt_sent_packet_header.return_value   = 0
                self.keys.auth_and_decrypt_sent_assembly_packet.return_value = MessageAssemblyPacketUserPT(raw_packet)

                with self.assertRaises(SoftError) as raised:
                    decrypt_assembly_packet_from_user(
                        self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

                message = f'{SECURITY_THREAT_PREFIX} Received packet sent to Alice had malformed assembly packet data.'
                self.assertEqual(raised.exception.message, message)
                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.assert_window_error(message)

    def test_user_header_mac_failure_prevents_payload_decryption(self) -> None:
        """Reject an unauthenticated sent-packet offset before using it."""
        self.keys.auth_and_decrypt_sent_packet_header.side_effect = (
            nacl.exceptions.CryptoError())

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_user(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet sent to Alice had an invalid header MAC.'
        self.assertEqual(raised.exception.message, message)
        self.keys.auth_and_decrypt_sent_assembly_packet.assert_not_called()
        self.assert_window_error(message)

    def test_contact_header_mac_failure_prevents_payload_decryption(self) -> None:
        """Reject an unauthenticated received-packet offset before using it."""
        self.keys.auth_and_decrypt_received_packet_header.side_effect = (nacl.exceptions.CryptoError())

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_contact(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet from Alice had an invalid header MAC.'
        self.assertEqual(raised.exception.message, message)
        self.keys.auth_and_decrypt_received_assembly_packet.assert_not_called()
        self.assert_window_error(message)

    def test_psk_header_mac_failure_explains_key_replacement_without_decrypting_payload(self) -> None:
        """Explain a possible incorrect PSK while rejecting an unauthenticated header."""
        contact = create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING)
        self.keys.auth_and_decrypt_received_packet_header.side_effect = nacl.exceptions.CryptoError()

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_contact(self.windows, self.keys, contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        message = (f'{SECURITY_THREAT_PREFIX} Received packet from Alice had an invalid header MAC.'
                   '\n\nIt could also be the case you have installed the wrong Pre-Shared Key for the contact; '
                   'either the one you generated yourself, or the PSK some other contact gave you. '
                   "To correct this, you'll have to perform a new Key Exchange with Alice.")
        self.assertEqual(raised.exception.message, message)
        self.keys.auth_and_decrypt_received_assembly_packet.assert_not_called()
        self.assert_window_error(message)

    def test_expired_user_offset_prevents_payload_decryption(self) -> None:
        """Stop after authenticated replay state identifies an old packet."""
        self.keys.auth_and_decrypt_sent_packet_header.return_value = -1

        with self.assertRaisesRegex(SoftError, 'expired hash ratchet counter'):
            decrypt_assembly_packet_from_user(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

        self.keys.auth_and_decrypt_sent_assembly_packet.assert_not_called()
        self.system_messages.assert_called_once()

    def test_expired_contact_offset_prevents_payload_decryption(self) -> None:
        """Apply the replay boundary equally to remote-sender packets."""
        self.keys.auth_and_decrypt_received_packet_header.return_value = -1

        with self.assertRaisesRegex(SoftError, 'expired hash ratchet counter'):
            decrypt_assembly_packet_from_contact(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        self.keys.auth_and_decrypt_received_assembly_packet.assert_not_called()
        self.system_messages.assert_called_once()

    def test_user_payload_mac_failure_uses_authenticated_offset(self) -> None:
        """Reject unauthenticated sent content after accepting its header."""
        self.keys.auth_and_decrypt_sent_packet_header.return_value = 7
        self.keys.auth_and_decrypt_sent_assembly_packet.side_effect = (
            nacl.exceptions.CryptoError())

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_user(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet sent to Alice had an invalid MAC.'
        self.assertEqual(raised.exception.message, message)
        self.keys.auth_and_decrypt_sent_assembly_packet.assert_called_once_with(self.contact.onion_pub_key,
                                                                                self.contact.profile_pub_key,
                                                                                USER_PACKET_CT, offset=7, max_offset=7, progress=None)
        self.assert_window_error(message)

    def test_contact_payload_mac_failure_uses_authenticated_offset(self) -> None:
        """Reject unauthenticated received content after accepting its header."""
        self.keys.auth_and_decrypt_received_packet_header.return_value  = 11
        self.keys.auth_and_decrypt_received_assembly_packet.side_effect = nacl.exceptions.CryptoError()

        with self.assertRaises(SoftError) as raised:
            decrypt_assembly_packet_from_contact(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        message = f'{SECURITY_THREAT_PREFIX} Received packet from Alice had an invalid MAC.'
        self.assertEqual(raised.exception.message, message)
        self.keys.auth_and_decrypt_received_assembly_packet.assert_called_once_with(self.contact.onion_pub_key,
                                                                                    self.contact.profile_pub_key,
                                                                                    CONTACT_PACKET_CT, offset=11, max_offset=11, progress=None)
        self.assert_window_error(message)

    def test_valid_user_packet_returns_typed_message_assembly_packet(self) -> None:
        """Use exact profile/contact identity and offset to decrypt a sent copy."""
        raw_packet = bytes(AsmPacket.M_S_HEADER) + bytes(CryptoVarLength.PADDING)
        self.keys.auth_and_decrypt_sent_packet_header.return_value   = 3
        self.keys.auth_and_decrypt_sent_assembly_packet.return_value = MessageAssemblyPacketUserPT(raw_packet)

        result = decrypt_assembly_packet_from_user(self.windows, self.keys, self.contact, USER_HEADER_CT, USER_PACKET_CT)

        self.assertIsInstance(result, MessageAssemblyPacketUser)
        self.assertEqual(result.raw_bytes, raw_packet)
        self.keys.auth_and_decrypt_sent_packet_header.assert_called_once_with(  self.contact.onion_pub_key, self.contact.profile_pub_key, USER_HEADER_CT)
        self.keys.auth_and_decrypt_sent_assembly_packet.assert_called_once_with(self.contact.onion_pub_key, self.contact.profile_pub_key, USER_PACKET_CT, offset=3, max_offset=3, progress=None)
        self.system_messages.assert_not_called()

    def test_valid_contact_file_packet_returns_typed_file_assembly_packet(self) -> None:
        """Preserve file packet type after authenticating remote-sender content."""
        raw_packet = bytes(AsmPacket.F_S_HEADER) + bytes(CryptoVarLength.PADDING)
        self.keys.auth_and_decrypt_received_packet_header.return_value   = 5
        self.keys.auth_and_decrypt_received_assembly_packet.return_value = MessageAssemblyPacketContactPT(raw_packet)

        result = decrypt_assembly_packet_from_contact(self.windows, self.keys, self.contact, CONTACT_HEADER_CT, CONTACT_PACKET_CT)

        self.assertIsInstance(result, FileAssemblyPacketContact)
        self.assertEqual(result.raw_bytes, raw_packet)
        self.keys.auth_and_decrypt_received_packet_header.assert_called_once_with(  self.contact.onion_pub_key, self.contact.profile_pub_key, CONTACT_HEADER_CT)
        self.keys.auth_and_decrypt_received_assembly_packet.assert_called_once_with(self.contact.onion_pub_key, self.contact.profile_pub_key, CONTACT_PACKET_CT, offset=5, max_offset=5, progress=None)
        self.system_messages.assert_not_called()


if __name__ == '__main__':
    unittest.main()
