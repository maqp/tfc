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

import base64
import unittest
import zlib

from functools import partial
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import patch

from src.backend.transmitter.files.file_normal import queue_normal_file
from src.backend.transmitter.queue_packet.queue_packet import GeneratedMessageWindow, MessageRequest
from src.backend.transmitter.sender.packet_tracking import unpack_relay_datagram_queue_data
from src.common.crypto.keys.keys_symmetric import MulticastFileKey
from src.common.entities.payload import MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import TxQueue
from src.common.statics import CryptoVarLength, FieldLength, KeyLength, MessageHeader
from src.common.types_custom import BoolContactIsBlocked, BoolTrafficMasking, BytesMessageID
from src.common.utils.encoding import padded_bytes_to_str
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


def settings(*, masking: bool = False) -> Settings:
    """Create real settings with the mode consumed by normal file delivery."""
    value = Settings.__new__(Settings)
    value.traffic_masking = BoolTrafficMasking(masking)
    return value


def queues() -> TxQueue:
    """Create the real queue wrapper using deterministic local queues."""
    with patch('src.common.queues.Queue', Queue):
        return TxQueue()


def window(name: str = 'Alice') -> TxWindow:
    """Create a real selected contact window."""
    selected = TxWindow(cast(ContactList, object()), cast(GroupList, object()))
    selected.contact = create_contact(name)
    return selected


class TestQueueNormalFile(unittest.TestCase):
    """Test validation, authenticated multicast, and per-contact key delivery."""

    def setUp(self) -> None:
        """Create isolated filesystem state and a deterministic real file key."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.file_key = MulticastFileKey(b'K' * KeyLength.SYMMETRIC_KEY)

    def create_file(self, name: str, content: bytes) -> Path:
        """Write one file within the isolated directory."""
        path = Path(self.directory.name) / name
        path.write_bytes(content)
        return path

    def test_rejects_masking_missing_and_empty_files_without_output(self) -> None:
        """Fail before encryption and queue output for every invalid input boundary."""
        output   = queues()
        selected = window()
        missing  = Path(self.directory.name) / 'missing.txt'
        empty    = self.create_file('empty.txt', b'')
        cases    = ((settings(masking=True), missing, 'Error: Command is disabled during traffic masking.'),
                    (settings(), missing, 'Error: File not found.'),
                    (settings(), empty, 'Error: Target file is empty.'))

        for mode, path, message in cases:
            with self.subTest(message=message), self.assertRaises(SoftError) as raised:
                queue_normal_file(path, mode, output, selected)
            self.assertEqual(raised.exception.message, message)

        self.assertTrue(output.relay_packet.empty())
        self.assertTrue(output.message_packet.empty())

    def test_rejects_overlong_filename_before_reading_or_encrypting(self) -> None:
        """Reject names that cannot fit in the padded filename field."""
        output   = queues()
        selected = window()

        for length in (CryptoVarLength.PADDING, CryptoVarLength.PADDING + 1):
            with self.subTest(length=length):
                path = Path(self.directory.name) / ('a' * length)
                with (patch('builtins.open') as read_file,
                      patch('src.backend.transmitter.files.file_normal.MulticastFileKey') as encrypt,
                      self.assertRaises(SoftError) as raised):
                    queue_normal_file(path, settings(), output, selected)

                self.assertEqual(raised.exception.message, 'Error: File name is too long.')
                self.assertTrue(raised.exception.clear_before)
                read_file.assert_not_called()
                encrypt.assert_not_called()
                self.assertTrue(output.relay_packet.empty())
                self.assertTrue(output.message_packet.empty())

    def test_rejects_nonprintable_filename_before_reading(self) -> None:
        """Reject control characters before reading plaintext or queuing output."""
        output = queues()
        path   = self.create_file('invalid\n.txt', b'secret')
        with patch('builtins.open') as read_file, self.assertRaises(SoftError) as raised:
            queue_normal_file(path, settings(), output, window())
        self.assertEqual(raised.exception.message, 'Error: File name is invalid.')
        self.assertTrue(raised.exception.clear_before)
        read_file.assert_not_called()
        self.assertTrue(output.relay_packet.empty())
        self.assertTrue(output.message_packet.empty())

    def test_queues_authenticated_file_and_exact_key_delivery_for_each_contact(self) -> None:
        """Encrypt file once and send its hash-bound key to every intended recipient."""
        from src.backend.transmitter.queue_packet.queue_packet import GeneratedMessageWindow
        from src.common.entities.window_uid import WindowUID

        output   = queues()
        alice    = create_contact()
        bob      = create_contact('Bob', profile_pub_key=alice.profile_pub_key)
        selected = GeneratedMessageWindow(WindowUID.for_contact(alice), [alice, bob])
        path     = self.create_file('report.txt', b'secret report')

        with (patch('src.backend.transmitter.files.file_normal.MulticastFileKey', return_value=self.file_key),
              patch('src.backend.transmitter.files.file_normal.MessageRequest',
                    side_effect=partial(MessageRequest, message_id=BytesMessageID(b'ID123456')))):
            queue_normal_file(path, settings(), output, selected)

        datagram, metadata, correlation = unpack_relay_datagram_queue_data(output.relay_packet.get_nowait())
        assert isinstance(datagram, DatagramFileMulticast)
        self.assertEqual(datagram.recipient_pub_keys, (alice.onion_pub_key, bob.onion_pub_key))
        self.assertEqual(datagram.profile_pub_key, alice.profile_pub_key)
        plaintext = zlib.decompress(self.file_key.auth_and_decrypt(datagram.file_ct).pt_bytes)
        self.assertEqual(padded_bytes_to_str(plaintext[:FieldLength.PADDED_UTF32_STR]), 'report.txt')
        self.assertEqual(plaintext[FieldLength.PADDED_UTF32_STR:], b'secret report')
        self.assertIsNotNone(metadata)
        self.assertIsNotNone(correlation)
        self.assertEqual(len(cast(bytes, correlation)), 16)

        deliveries           = [output.message_packet.get_nowait(), output.message_packet.get_nowait()]
        expected_key_message = base64.b85encode(datagram.file_ct.ct_hash + self.file_key.raw_bytes)
        self.assertEqual([record[2] for record in deliveries], [alice.onion_pub_key, bob.onion_pub_key])

        for record in deliveries:
            assembled = MessagePayload([record[0]]).assemble_message_packet()
            self.assertEqual(assembled, b'\x00ID123456'
                             + bytes(MessageHeader.FILE_KEY) + bytes(8) + expected_key_message)
            self.assertTrue(record[4])

        self.assertTrue(output.relay_packet.empty())
        self.assertTrue(output.message_packet.empty())

    def test_rejects_cross_profile_recipients_before_any_datagram(self) -> None:
        """Prevent a single multicast ciphertext from mixing local profile ownership."""
        output = queues()
        alice  = create_contact()
        bob    = create_contact('Bob', profile_name='Cypherpunks')
        from src.backend.transmitter.queue_packet.queue_packet import GeneratedMessageWindow
        from src.common.entities.window_uid import WindowUID
        selected = GeneratedMessageWindow(WindowUID.for_contact(alice), [alice, bob])
        path = self.create_file('mixed.txt', b'data')

        with self.assertRaises(SoftError) as raised:
            queue_normal_file(path, settings(), output, selected)

        self.assertEqual(raised.exception.message, 'Error: File recipients must belong to one profile.')
        self.assertTrue(output.relay_packet.empty())
        self.assertTrue(output.message_packet.empty())

    def test_any_blocked_recipient_prevents_file_read_encryption_and_all_deliveries(self) -> None:
        """Reject private or multicast delivery before reading plaintext or exporting keys."""
        path = self.create_file('blocked.txt', b'secret contents')
        for count, blocked_index in ((1, 0), (2, 0), (2, 1)):
            with self.subTest(count=count, blocked_index=blocked_index):
                contacts = [create_contact(name) for name in ('Alice', 'Bob')][:count]
                contacts[blocked_index].is_blocked = BoolContactIsBlocked(True)
                selected = GeneratedMessageWindow(WindowUID.for_contact(contacts[0]), contacts)
                output   = queues()
                with patch('builtins.open') as read_file, \
                     patch('src.backend.transmitter.files.file_normal.MulticastFileKey') as encrypt:
                    with self.assertRaises(SoftError) as raised:
                        queue_normal_file(path, settings(), output, selected)

                self.assertEqual(raised.exception.message,
                                 'Contact is currently blocked, no messages can be sent.')
                self.assertFalse(raised.exception.output)
                read_file.assert_not_called()
                encrypt.assert_not_called()
                self.assertTrue(output.relay_packet.empty())
                self.assertTrue(output.message_packet.empty())


if __name__ == '__main__':
    unittest.main()
