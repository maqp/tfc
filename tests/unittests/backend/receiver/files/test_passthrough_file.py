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
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import nacl.exceptions

from src.backend.receiver.files.passthrough_file import receive_passthrough_datagram, receive_passthrough_file
from src.backend.receiver.process_gateway_dispatcher_rx import dispatch_receiver_packet
from src.backend.receiver.process_output import handle_queued_command_datagram
from src.backend.relay.process_gateway_dispatcher import dispatch_relay_source_packet
from src.backend.transmitter.sender.shared import send_command
from src.common.crypto.keys.keys_symmetric import HeaderKeyLocal, MessageKeyLocal
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.pt_ct import CommandAssemblyPacketCT, PassthroughFileCT
from src.common.entities.assembly_packet import CommandAssemblyPacket
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.queues import RelayQueue, RxQueue
from src.common.statics import AsmPacket, CompoundFieldLength, DatagramHeader, FieldLength, KeyLength, ProgramID, RxCommand
from src.database.db_local_key import LocalKeyDB
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough, pack_passthrough_file, serialize_passthrough_file
from src.gui.receiver.backend_and_state.window_state import RxWindow, WindowList


class TestReceivePassthroughFile(unittest.TestCase):
    """Save authenticated files securely before asking the GUI to open their directory."""

    def setUp(self) -> None:
        """Use an isolated home directory and synchronous queues."""
        home = TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home        = Path(home.name)
        self.directory   = self.home / 'tfc' / 'from_source_computer'
        self.window      = Mock(spec=RxWindow)
        self.window_list = Mock(spec=WindowList, sys_msg_win=self.window)
        self.enterContext(patch.object(Path, 'home', return_value=self.home))
        with patch('src.common.queues.Queue', Queue):
            self.queues = RxQueue()

    def test_stores_each_copy_and_requests_open_after_each_save(self) -> None:
        """Use owner-only storage and preserve earlier copies with the same filename."""
        for stored_name, contents in (('report.txt',   b'first\x00copy'),
                                      ('report.txt.0', b''),
                                      ('report.txt.1', b'third copy')):
            command = SerializedCommand(RxCommand.PASSTHROUGH_FILE, b'report.txt\x00' + contents)
            receive_passthrough_file(command, self.window_list, self.queues)
            self.assertEqual(self.queues.receiver_passthrough_directories.get_nowait(), str(self.directory))
            path = self.directory / stored_name
            self.assertEqual(path.read_bytes(), contents)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.directory / 'report.txt').read_bytes(), b'first\x00copy')

    def test_malformed_payload_has_no_storage_or_open_side_effect(self) -> None:
        """Reject traversal before creating the destination directory."""
        command = SerializedCommand(RxCommand.PASSTHROUGH_FILE, b'../report.txt\x00data')
        with self.assertRaisesRegex(SoftError, 'printable basename'):
            receive_passthrough_file(command, self.window_list, self.queues)
        self.assertFalse(self.directory.exists())
        self.assertTrue(self.queues.receiver_passthrough_directories.empty())
        self.window.add_new_system_message.assert_called_once()

    def test_storage_failure_does_not_open_the_directory(self) -> None:
        """Report filesystem errors without claiming a successful transfer."""
        (self.home / 'tfc').touch()
        command = SerializedCommand(RxCommand.PASSTHROUGH_FILE, b'report.txt\x00data')
        with self.assertRaisesRegex(SoftError, 'Unable to save Passthrough file'):
            receive_passthrough_file(command, self.window_list, self.queues)
        self.assertTrue(self.queues.receiver_passthrough_directories.empty())

    def test_storage_rejects_a_name_without_room_for_the_unique_suffix(self) -> None:
        """Save a maximum-length basename once and keep a duplicate failure recoverable."""
        name    = 'a' * 255
        command = SerializedCommand(RxCommand.PASSTHROUGH_FILE, name.encode() + b'\x00')
        receive_passthrough_file(command, self.window_list, self.queues)
        self.assertTrue((self.directory / name).is_file())
        self.assertEqual(self.queues.receiver_passthrough_directories.get_nowait(), str(self.directory))
        with self.assertRaisesRegex(SoftError, 'Unable to save Passthrough file'):
            receive_passthrough_file(command, self.window_list, self.queues)
        self.assertEqual(list(self.directory.iterdir()), [self.directory / name])
        self.assertTrue(self.queues.receiver_passthrough_directories.empty())

    def test_failed_write_leaves_no_published_or_temporary_file(self) -> None:
        """Clean up uncommitted bytes and never request the file manager on failure."""
        command = SerializedCommand(RxCommand.PASSTHROUGH_FILE, b'report.txt\x00data')
        with patch('src.backend.receiver.files.passthrough_file.os.fsync', side_effect=OSError('Disk full')):
            with self.assertRaisesRegex(SoftError, 'Disk full'):
                receive_passthrough_file(command, self.window_list, self.queues)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertTrue(self.queues.receiver_passthrough_directories.empty())

    def local_key_database(self, program_id: ProgramID) -> LocalKeyDB:
        """Install the same local key at each endpoint with isolated storage."""
        settings = Mock(spec=Settings, program_id=program_id)
        storage  = Mock(path_to_db=str(self.home / 'absent'), path_to_temp_db=str(self.home / 'absent-tmp'))
        with patch('src.database.db_local_key.TFCEncryptedDatabase', return_value=storage):
            database = LocalKeyDB(Mock(spec=MasterKey), settings)
        database.add_local_keyset(HeaderKeyLocal(b'h' * KeyLength.SYMMETRIC_KEY),
                                  MessageKeyLocal(b'r' * KeyLength.SYMMETRIC_KEY),
                                  LKPKHash(b'p' * FieldLength.LKPK_HASH))
        return database

    def test_encrypted_file_routes_to_receiver_and_shares_command_ratchet(self) -> None:
        """Authenticate before storage, reject forged and replayed copies, and keep commands in sync."""
        source      = self.local_key_database(ProgramID.TX)
        destination = self.local_key_database(ProgramID.RX)
        settings    = Mock(spec=Settings, program_id=ProgramID.RX, max_decompress_size_mb=1, last_user_activity=0)
        gateway     = Mock(spec=Gateway, settings=settings)
        with patch('src.common.queues.Queue', Queue):
            relay = RelayQueue()

        data = bytes(range(256)) * 16
        plaintext = serialize_passthrough_file('report.txt', data)
        command = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CompoundFieldLength.ASSEMBLY_PACKET_PT - 1))
        source.encrypt_and_sign_command(command)  # Simulate one lost packet before the file.
        gateway.write_command.return_value = 1
        with patch('src.backend.transmitter.sender.packet_tracking.persist_packet_tracking_event'):
            send_command(source, gateway, pack_passthrough_file(plaintext))
        gateway.write_command.assert_called_once()
        sent = gateway.write_command.call_args.args[0]
        self.assertIsInstance(sent, DatagramFilePassthrough)
        self.assertNotIn(plaintext.pt_bytes, sent.to_txp_rep_bytes())

        dispatch_relay_source_packet(relay, gateway, datetime.now(), sent.to_txp_rep_bytes())
        forwarded = relay.from_txp_to_rxp_datagram_command.get_nowait()
        assert isinstance(forwarded, DatagramFilePassthrough)
        result = dispatch_receiver_packet(self.queues, {}, forwarded.to_rep_rxp_bytes())
        assert result is not None
        self.assertEqual(result[1], DatagramHeader.PASSTHROUGH_FILE)

        file_bytes = forwarded.file_ct.ct_bytes
        forged     = PassthroughFileCT(file_bytes[:-1] + bytes([file_bytes[-1] ^ 1]))
        with self.assertRaisesRegex(SoftError, 'failed authentication'):
            receive_passthrough_datagram(self.queues, self.window, settings, destination,
                                         DatagramFilePassthrough(forwarded.ct_header, forged))
        self.assertFalse(self.directory.exists())
        self.assertEqual(settings.last_user_activity, 0)

        offset = destination.auth_and_decrypt_header(forwarded.ct_header)
        with self.assertRaises(nacl.exceptions.CryptoError):
            destination.auth_and_decrypt_packet(CommandAssemblyPacketCT(file_bytes), offset)

        with self.assertRaisesRegex(SoftError, 'Passthrough file received'):
            handle_queued_command_datagram(settings, self.queues, Mock(sys_msg_win=self.window),
                                           Mock(), Mock(), Mock(), destination, Mock(), Mock(), Mock(), Mock(), gateway)
        self.assertEqual((self.directory / 'report.txt').read_bytes(), data)
        self.assertEqual(self.queues.receiver_passthrough_directories.get_nowait(), str(self.directory))
        self.assertGreater(settings.last_user_activity, 0)

        with self.assertRaisesRegex(SoftError, 'invalid offset'):
            receive_passthrough_datagram(self.queues, self.window, settings, destination, forwarded)
        self.assertTrue(self.queues.receiver_passthrough_directories.empty())

        header_ct, command_ct = source.encrypt_and_sign_command(command)
        offset = destination.auth_and_decrypt_header(header_ct)
        with self.assertRaises(nacl.exceptions.CryptoError):
            destination.decrypt_passthrough_file(PassthroughFileCT(command_ct.ct_bytes), offset)
        self.assertEqual(offset, 0)
        self.assertEqual(destination.auth_and_decrypt_packet(command_ct, offset), command)

    def test_receiver_applies_its_own_file_size_limit(self) -> None:
        """Enforce the Receiver's configured limit before creating a file."""
        source      = self.local_key_database(ProgramID.TX)
        destination = self.local_key_database(ProgramID.RX)
        settings    = Mock(spec=Settings, max_decompress_size_mb=1)
        plaintext   = serialize_passthrough_file('report.txt', bytes(1_000_000))
        header_ct, file_ct = source.encrypt_passthrough_file(pack_passthrough_file(plaintext))
        with self.assertRaisesRegex(SoftError, 'Unable to unpack Passthrough file.*Decompression aborted'):
            receive_passthrough_datagram(self.queues, self.window, settings, destination,
                                         DatagramFilePassthrough(header_ct, file_ct))
        self.assertFalse(self.directory.exists())
        self.assertTrue(self.queues.receiver_passthrough_directories.empty())
