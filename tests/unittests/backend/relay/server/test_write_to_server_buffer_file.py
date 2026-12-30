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

import os
import unittest

from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from src.backend.relay.server.read_from_server_buffer_file import list_buffer_files
from src.backend.relay.server.write_to_server_buffer_file import (
    relay_log_datagram_type,
    remove_contact_server_buffer_files,
    write_to_server_buffer_file,
)
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.crypto.pt_ct import MessageAssemblyPacketUserCT, MessageHeaderUserCT, MulticastFileCT
from src.common.exceptions import ValidationError
from src.common.statics import BufferFileDir, BufferFileName, CompoundFieldLength, DatagramTypeHR, MLKEMKeyMaterialType
from src.common.types_custom import StrContactBufferFileDir
from src.common.utils.io import private_file_opener
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast, FILE_MIN_CIPHERTEXT_LENGTH
from src.datagrams.tx_rp.group_management.group_msg import DatagramGroupMessage
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


NOW = datetime(2026, 2, 3, 4, 5, 6)


class TestWriteToServerBufferFile(unittest.TestCase):
    """Test message/file serialization, encryption, storage, and audit events."""

    def setUp(self) -> None:
        """Create one typed contact and an encryption-key double."""
        self.contact    = nick_to_contact_pub_key('Alice')
        self.profile    = nick_to_profile_pub_key('Work')
        self.buffer_key = mock.Mock(spec=BufferKey)
        self.buffer_key.encrypt_and_sign.return_value = b'encrypted'

    def test_missing_profile_is_rejected_before_encryption_or_storage(self) -> None:
        """Require profile ownership before writing an outgoing buffer record."""
        datagram = mock.Mock(profile_pub_key=None)
        with mock.patch('src.backend.relay.server.write_to_server_buffer_file.store_unique') as store:
            with self.assertRaisesRegex(ValidationError, 'requires profile ownership'):
                write_to_server_buffer_file(datagram, self.contact, self.buffer_key)
        self.buffer_key.encrypt_and_sign.assert_not_called()
        store.assert_not_called()

    def test_repeated_message_and_file_writes_preserve_both_encrypted_packets(self) -> None:
        """Keep duplicate deliveries in separate files that decrypt to the original packet."""
        buffer_key = BufferKey(nick_to_key('buffer'))
        message = DatagramOutgoingMessage(
            self.profile,
            self.contact,
            MessageHeaderUserCT(b'h' * CompoundFieldLength.CT_HEADER),
            MessageAssemblyPacketUserCT(b'p' * CompoundFieldLength.CT_ASSEMBLY_PACKET),
            timestamp=NOW)
        file_ct = MulticastFileCT(b'c' * FILE_MIN_CIPHERTEXT_LENGTH)
        file = DatagramFileMulticast(file_ct, recipient_list=(self.contact,), timestamp=NOW, profile_pub_key=self.profile)
        server_file = DatagramFileMulticast(file_ct, pub_key_contact=self.contact, timestamp=NOW, profile_pub_key=self.profile)
        cases = ((message, BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES,
                  BufferFileName.RELAY_BUF_OUTGOING_MESSAGE, message.to_server_b85()),
                 (file, BufferFileDir.RELAY_BUF_OUTGOING_FILES,
                  BufferFileName.RELAY_BUF_OUTGOING_FILE, server_file.to_server_b85()))

        with TemporaryDirectory() as working_dir, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                        return_value=working_dir):
            for datagram, file_dir, file_name, expected_packet in cases:
                with self.subTest(datagram=datagram.DATAGRAM_TYPE_HR):
                    write_to_server_buffer_file(datagram, self.contact, buffer_key)
                    write_to_server_buffer_file(datagram, self.contact, buffer_key)

                    contact_dir = (Path(working_dir) / file_dir
                                   / self.contact.derive_relay_buffer_sub_dir(buffer_key, self.profile))
                    paths = sorted(contact_dir.iterdir())
                    self.assertEqual([path.name for path in paths],
                                     [f'{file_name}.0', f'{file_name}.1'])
                    ciphertexts = [path.read_bytes() for path in paths]
                    self.assertNotEqual(ciphertexts[0], ciphertexts[1])
                    for path, ciphertext in zip(paths, ciphertexts):
                        self.assertNotEqual(ciphertext, expected_packet)
                        self.assertEqual(buffer_key.auth_and_decrypt(ciphertext, database=str(path)),
                                         expected_packet)

    def test_migration_response_syncs_encrypted_record_and_parent_directories(self) -> None:
        """Flush the encrypted response and the directories needed to find it after restart."""
        buffer_key  = BufferKey(nick_to_key('buffer'))
        destination = nick_to_contact_pub_key('Alice new')
        response    = DatagramMigrationResponse(self.profile, self.contact, destination, self.contact, NOW)

        synced_inodes: list[int] = []
        fsync = os.fsync

        def record_sync(descriptor: int) -> None:
            """Record the file or directory made durable by each sync."""
            fsync(descriptor)
            synced_inodes.append(os.fstat(descriptor).st_ino)

        with (TemporaryDirectory() as working_dir,
              mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                         return_value=working_dir),
              mock.patch('os.fsync', side_effect=record_sync)):
            write_to_server_buffer_file(response, self.contact, buffer_key)

            message_dir = Path(working_dir) / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
            contact_dir = message_dir / self.contact.derive_relay_buffer_sub_dir(buffer_key, self.profile)
            record      = contact_dir / f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.0'

            self.assertEqual(list(contact_dir.iterdir()), [record])
            self.assertEqual(buffer_key.auth_and_decrypt(record.read_bytes(), database=str(record)),
                             response.to_server_b85())
            self.assertEqual(synced_inodes,
                             [path.stat().st_ino for path in (record, contact_dir, message_dir, Path(working_dir))])

    def test_outgoing_message_is_invisible_to_polls_until_written(self) -> None:
        """Only offer an encrypted message after the writer has finished publishing it."""
        message = DatagramOutgoingMessage(
            self.profile,
            self.contact,
            MessageHeaderUserCT(b'h' * CompoundFieldLength.CT_HEADER),
            MessageAssemblyPacketUserCT(b'p' * CompoundFieldLength.CT_ASSEMBLY_PACKET),
            timestamp=NOW)
        buffer_key = BufferKey(nick_to_key('buffer'))
        file_name  = BufferFileName.RELAY_BUF_OUTGOING_MESSAGE
        visible_while_writing: list[str] = []

        def observe_open(path: str, flags: int) -> int:
            """List the packets a poll can see after open and before the ciphertext write."""
            descriptor = private_file_opener(path, flags)
            directory  = StrContactBufferFileDir(str(contact_dir))
            visible_while_writing.extend(list_buffer_files(directory, file_name))
            return descriptor

        with (TemporaryDirectory() as working_dir,
              mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                         return_value=working_dir),
              mock.patch('src.common.utils.io.private_file_opener', side_effect=observe_open) as opener):
            contact_dir = (Path(working_dir) / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
                           / self.contact.derive_relay_buffer_sub_dir(buffer_key, self.profile))
            write_to_server_buffer_file(message, self.contact, buffer_key)

            opener.assert_called_once()
            record = contact_dir / f'{file_name}.0'
            self.assertEqual(visible_while_writing, [])
            self.assertEqual(buffer_key.auth_and_decrypt(record.read_bytes(), database=str(record)),
                             message.to_server_b85())

    def test_message_uses_contact_scoped_message_directory_and_logs_when_requested(self) -> None:
        """Serialize once, encrypt once, store uniquely, and emit the exact timestamped label."""
        datagram = mock.Mock()
        datagram.to_server_b85.return_value = b'packet'
        datagram.DATAGRAM_TYPE_HR = DatagramTypeHR.MESSAGE
        datagram.ts = NOW
        queues = mock.Mock()
        with mock.patch.object(type(self.contact), 'derive_relay_buffer_sub_dir',
                               return_value='contact-dir') as derive, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                        return_value='/work'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.ensure_private_dir'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.lock_contact_buffer') as lock, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.store_unique') as store, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.queue_relay_gui_log') as gui_log:
            write_to_server_buffer_file(datagram,
                                        self.contact,
                                        self.buffer_key,
                                        queues)

        derive.assert_called_once_with(self.buffer_key, datagram.profile_pub_key)
        datagram.to_server_b85.assert_called_once_with()
        self.buffer_key.encrypt_and_sign.assert_called_once_with(b'packet')
        directory = os.path.join('/work', BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, 'contact-dir')
        lock.assert_called_once_with(directory)
        store.assert_called_once_with(
            file_dir=directory,
            file_name=BufferFileName.RELAY_BUF_OUTGOING_MESSAGE,
            file_data=b'encrypted', atomic=True)
        gui_log.assert_called_once_with(
            queues,
            f"{'Message':<19} {'to':<4} contact {self.contact.short_address}",
            NOW)

    def test_group_message_logs_management_label_and_preserves_packet(self) -> None:
        """Label group management output with its destination and receive timestamp."""
        datagram = mock.Mock(spec             = DatagramGroupMessage,
                             profile_pub_key  = self.profile,
                             ts               = NOW,
                             DATAGRAM_TYPE_HR = DatagramTypeHR.GROUP_INVITE)
        datagram.to_server_b85.return_value = b'group-packet'
        queues = mock.Mock()
        with mock.patch.object(type(self.contact), 'derive_relay_buffer_sub_dir', return_value='sub'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                        return_value='/work'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.ensure_private_dir'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.lock_contact_buffer'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.store_unique') as store, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.queue_relay_gui_log') as gui_log:
            write_to_server_buffer_file(datagram, self.contact, self.buffer_key, queues)

        datagram.to_server_b85.assert_called_once_with()
        self.buffer_key.encrypt_and_sign.assert_called_once_with(b'group-packet')
        store.assert_called_once_with(
            file_dir=os.path.join('/work', BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES, 'sub'),
            file_name=BufferFileName.RELAY_BUF_OUTGOING_MESSAGE,
            file_data=b'encrypted', atomic=True)
        gui_log.assert_called_once_with(queues,
                                        f'Group management message to {self.contact.short_address}',
                                        NOW)

    def test_message_without_gui_queue_stores_packet_without_logging(self) -> None:
        """Support non-GUI callers without changing persistence behavior."""
        datagram = mock.Mock()
        datagram.to_server_b85.return_value = b'packet'
        datagram.DATAGRAM_TYPE_HR = DatagramTypeHR.COMMAND
        datagram.ts = NOW
        with mock.patch.object(type(self.contact), 'derive_relay_buffer_sub_dir', return_value='sub'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                        return_value='/work'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.ensure_private_dir'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.lock_contact_buffer'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.store_unique') as store, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.queue_relay_gui_log') as gui_log:
            write_to_server_buffer_file(datagram, self.contact, self.buffer_key)

        store.assert_called_once()
        gui_log.assert_not_called()

    def test_file_is_rebound_to_single_contact_before_server_serialization(self) -> None:
        """Strip the Source recipient list and preserve ciphertext and timestamp for one server path."""
        file_ct = MulticastFileCT(b'c' * FILE_MIN_CIPHERTEXT_LENGTH)
        source = DatagramFileMulticast(file_ct,
                                       recipient_list=(self.contact,),
                                       timestamp=NOW, profile_pub_key=self.profile)

        def serialize(file_datagram: DatagramFileMulticast) -> bytes:
            """Assert the reconstructed server-stage datagram before serialization."""
            self.assertIs(file_datagram.file_ct, file_ct)
            self.assertEqual(file_datagram.pub_key_contact, self.contact)
            self.assertEqual(file_datagram.ts, NOW)
            self.assertEqual(file_datagram.recipient_pub_keys, ())
            return b'file-packet'

        with mock.patch.object(type(self.contact), 'derive_relay_buffer_sub_dir', return_value='sub'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                        return_value='/work'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.ensure_private_dir'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.lock_contact_buffer'), \
             mock.patch.object(DatagramFileMulticast, 'to_server_b85', autospec=True,
                               side_effect=serialize), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.store_unique') as store:
            write_to_server_buffer_file(source, self.contact, self.buffer_key)

        self.buffer_key.encrypt_and_sign.assert_called_once_with(b'file-packet')
        store.assert_called_once_with(
            file_dir=os.path.join('/work', BufferFileDir.RELAY_BUF_OUTGOING_FILES, 'sub'),
            file_name=BufferFileName.RELAY_BUF_OUTGOING_FILE,
            file_data=b'encrypted', atomic=True)


class TestRemoveContactServerBufferFiles(unittest.TestCase):
    """Test complete contact-scoped message and file cleanup."""

    def test_removes_both_buffer_directories_and_ignores_missing_paths(self) -> None:
        """Delete message and file queues without failing when either is absent."""
        contact = nick_to_contact_pub_key('Alice')
        profile = nick_to_profile_pub_key('Work')
        buffer_key = BufferKey(nick_to_key('buffer'))
        with mock.patch.object(type(contact), 'derive_relay_buffer_sub_dir',
                               return_value='contact-dir') as derive, \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.get_working_dir',
                        return_value='/work'), \
             mock.patch('src.backend.relay.server.write_to_server_buffer_file.shutil.rmtree') as remove:
            remove_contact_server_buffer_files(contact, buffer_key, profile)

        derive.assert_called_once_with(buffer_key, profile)
        self.assertEqual(remove.call_args_list,
                         [mock.call(os.path.join('/work',
                                                BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES,
                                                'contact-dir'),
                                    ignore_errors=True),
                          mock.call(os.path.join('/work',
                                                BufferFileDir.RELAY_BUF_OUTGOING_FILES,
                                                'contact-dir'),
                                    ignore_errors=True)])


class TestRelayLogDatagramType(unittest.TestCase):
    """Test user-facing packet labels for hybrid key roles and ordinary datagrams."""

    def test_hybrid_key_material_distinguishes_request_and_response(self) -> None:
        """Map the authenticated ML-KEM role marker to the exact GUI wording."""
        request = mock.Mock(spec=DatagramHybridPublicKey)
        request.ml_kem_key_material = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + b'key'
        response = mock.Mock(spec=DatagramHybridPublicKey)
        response.ml_kem_key_material = bytes(MLKEMKeyMaterialType.CIPHERTEXT) + b'ciphertext'

        self.assertEqual(relay_log_datagram_type(request), 'Request public key')
        self.assertEqual(relay_log_datagram_type(response), 'Response public key')

    def test_ordinary_datagram_uses_human_readable_datagram_type(self) -> None:
        """Preserve the type label for non-hybrid traffic."""
        datagram = mock.Mock()
        datagram.DATAGRAM_TYPE_HR = DatagramTypeHR.FILE
        self.assertEqual(relay_log_datagram_type(datagram), 'File')
