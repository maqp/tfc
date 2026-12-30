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

import queue
import sys
import unittest

from contextlib import ExitStack, nullcontext
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import ANY, Mock, patch

from src.backend.receiver import process_output as output_module
from src.backend.receiver.payload_buffer import PayloadBuffer
from src.backend.receiver.process_output import (
    discard_blocked_contact_messages,
    handle_cached_mc_file_datagram,
    handle_cached_message_datagram,
    handle_gui_contact_psk_updates,
    handle_gui_local_key_updates,
    handle_master_key_management,
    handle_queued_command_datagram,
    handle_queued_local_key_datagram,
    handle_queued_mc_file_datagram,
    handle_queued_message_datagram,
    process_output,
    queue_file_transfer_snapshot,
    receive_classified_file,
)
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyLocal, MasterKeyRekeying, MessageKeyContact, MessageKeyLocal
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.pt_ct import CommandHeaderCT, PassthroughFileCT
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.queues import RxQueue
from src.common.statics import CompoundFieldLength, LocalKeyDBMgmt, ReceiverOutputMgmt
from src.common.types_compound import DatagramBufferDict, FileBufferDict, FileKeyDict, FileTransferStatusQueueData, LocalKeyMgmt
from src.common.types_custom import BoolContactIsBlocked, BoolUnitTesting, IntStdInFD
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact

NOW = datetime(2026, 9, 22, 15, 30)


def receiver_queues() -> RxQueue:
    """Return Receiver queues backed by synchronous in-process queues."""
    with patch('src.common.queues.Queue', queue.Queue):
        return RxQueue()


class TestMasterKeyManagement(unittest.TestCase):
    """Test output-process synchronization during database rekeying."""

    def setUp(self) -> None:
        """Create management queues and a typed replacement key."""
        self.queues      = receiver_queues()
        self.master_key  = SimpleNamespace(replace_active_key=Mock())
        self.replacement = MasterKeyRekeying(bytes(range(32)))

    def test_empty_queue_is_a_noop(self) -> None:
        """Return immediately when no synchronization request is pending."""
        handle_master_key_management(self.queues, cast(MasterKey, cast(object, self.master_key)))

        self.master_key.replace_active_key.assert_not_called()
        self.assertTrue(self.queues.receiver_output_ack.empty())

    def test_wait_protocol_acknowledges_pause_then_installs_key(self) -> None:
        """Pause at a safe boundary before installing and acknowledging a new key."""
        self.queues.receiver_output_mgmt.put((ReceiverOutputMgmt.WAIT_FOR_SYNC,))
        self.queues.receiver_output_mgmt.put((ReceiverOutputMgmt.UPDATE_MASTER_KEY, self.replacement))

        handle_master_key_management(self.queues, cast(MasterKey, cast(object, self.master_key)))

        self.master_key.replace_active_key.assert_called_once_with(self.replacement.raw_bytes)
        self.assertEqual([self.queues.receiver_output_ack.get_nowait() for _ in range(2)],
                         [ReceiverOutputMgmt.WAIT_FOR_SYNC, ReceiverOutputMgmt.UPDATE_MASTER_KEY])

    def test_updates_master_key_without_a_pause_request(self) -> None:
        """Install a valid update without requiring a preceding pause request."""
        self.queues.receiver_output_mgmt.put((ReceiverOutputMgmt.UPDATE_MASTER_KEY, self.replacement))

        handle_master_key_management(self.queues, cast(MasterKey, cast(object, self.master_key)))

        self.master_key.replace_active_key.assert_called_once_with(self.replacement.raw_bytes)
        self.assertEqual(self.queues.receiver_output_ack.get_nowait(),
                         ReceiverOutputMgmt.UPDATE_MASTER_KEY)

    def test_malformed_updates_are_critical_before_key_replacement(self) -> None:
        """Reject wrong arity, command, and key type before mutating active key."""
        invalid_updates = ((),
                           (ReceiverOutputMgmt.UPDATE_MASTER_KEY,),
                           (ReceiverOutputMgmt.WAIT_FOR_SYNC, self.replacement),
                           (ReceiverOutputMgmt.UPDATE_MASTER_KEY, b'raw key'))

        for update in invalid_updates:
            with self.subTest(update=update), patch('src.backend.receiver.process_output.CriticalError', ValueError):
                self.queues.receiver_output_mgmt.put(
                    cast(tuple[ReceiverOutputMgmt] | tuple[ReceiverOutputMgmt, MasterKeyRekeying], cast(object, update)))
                with self.assertRaisesRegex(ValueError, 'Invalid Receiver output master-key update'):
                    handle_master_key_management(self.queues, cast(MasterKey, cast(object, self.master_key)))

        self.master_key.replace_active_key.assert_not_called()


class TestGUIKeyUpdates(unittest.TestCase):
    """Test key updates already authenticated by the Receiver GUI."""

    def setUp(self) -> None:
        """Create deterministic update queues."""
        self.queues = receiver_queues()

    def test_local_key_insert_and_delete_are_applied_in_order(self) -> None:
        """Forward complete insert fields and then remove the active local keyset."""
        database = SimpleNamespace(add_local_keyset = Mock(),
                                   remove_keyset    = Mock())
        header_key  = HeaderKeyLocal(b'H' * 32)
        message_key = MessageKeyLocal(b'M' * 32)
        lkpk_hash   = LKPKHash(b'L' * 32)
        self.queues.receiver_local_key_updates.put((LocalKeyDBMgmt.INSERT_ROW, header_key, message_key, lkpk_hash))
        self.queues.receiver_local_key_updates.put((LocalKeyDBMgmt.DELETE_ROW,))

        handle_gui_local_key_updates(
            self.queues, cast(LocalKeyDB, cast(object, database)))

        database.add_local_keyset.assert_called_once_with(header_key, message_key, lkpk_hash)
        database.remove_keyset.assert_called_once_with()

    def test_unknown_local_key_command_is_critical(self) -> None:
        """Reject an unrecognized GUI database mutation command."""
        self.queues.receiver_local_key_updates.put(cast(LocalKeyMgmt, cast(object, ('invalid',))))

        with (patch('src.backend.receiver.process_output.CriticalError', ValueError),
              self.assertRaisesRegex(ValueError, 'Invalid Receiver local-key update command')):
            handle_gui_local_key_updates(self.queues, cast(LocalKeyDB, cast(object, SimpleNamespace())))

    def test_contact_psk_is_installed_and_source_file_is_shredded(self) -> None:
        """Install keys, show the retained request's code, and remove the imported PSK file."""
        keys             = SimpleNamespace(add_contact_psk=Mock(), get_psk_identifier=Mock(return_value=b'psk-id'))
        record           = create_contact()
        profile, contact = record.profile_pub_key, record.onion_pub_key
        code             = ConfirmationCode(b'\x12')
        header_key       = HeaderKeyContact(b'H' * 32)
        message_key      = MessageKeyContact(b'M' * 32)
        contact_window   = SimpleNamespace(pending_psk_confirmation=(b'psk-id', code), add_new_system_message=Mock())
        windows          = Mock()
        windows.get_or_create_window.return_value = contact_window

        self.queues.receiver_contact_psk_updates.put(
            (profile, contact, header_key, message_key, '/media/key.psk', b'psk-id', b'request'))

        with patch('src.backend.receiver.process_output.shred_file', return_value=True) as shred:
            handle_gui_contact_psk_updates(self.queues, cast(KeyStore, cast(object, keys)), windows)

        keys.add_contact_psk.assert_called_once_with(contact, profile, header_key, message_key)
        shred.assert_called_once_with('/media/key.psk')
        self.assertTrue(self.queues.receiver_psk_import_warnings.empty())
        contact_window.add_new_system_message.assert_called_once_with(
            ANY, f'Confirmation code (to Transmitter): {code.hr_code}')
        windows.set_active_rx_window.assert_called_once_with(WindowUID.for_contact(record))
        self.assertIsNone(contact_window.pending_psk_confirmation)
        self.assertEqual(self.queues.receiver_contact_psk_ack.get_nowait(), (b'request', True))

    def test_failed_psk_import_is_rejected_without_feedback_or_shredding_and_queue_continues(self) -> None:
        """Reject stale or failed imports while still accepting the next queued request."""
        record = create_contact()
        update = (record.profile_pub_key, record.onion_pub_key, HeaderKeyContact(b'H' * 32), MessageKeyContact(b'M' * 32))
        for error in (None, KeyError('missing'), OSError('disk failed'), ValidationError('invalid keys')):
            with self.subTest(error=error):
                keys    = Mock()
                windows = Mock()
                windows.get_or_create_window.return_value = SimpleNamespace(pending_psk_confirmation=None)
                if error is None:
                    keys.get_psk_identifier.side_effect = [b'old-id', b'psk-id']
                else:
                    keys.get_psk_identifier.return_value = b'psk-id'
                    keys.add_contact_psk.side_effect    = [error, None]

                self.queues.receiver_contact_psk_updates.put(update + ('bad.psk', b'psk-id', b'bad'))
                self.queues.receiver_contact_psk_updates.put(update + (None, b'psk-id', b'good'))
                with patch('src.backend.receiver.process_output.shred_file') as shred:
                    handle_gui_contact_psk_updates(self.queues, keys, windows)

                self.assertEqual(self.queues.receiver_contact_psk_ack.get_nowait(), (b'bad', False))
                self.assertEqual(self.queues.receiver_contact_psk_ack.get_nowait(), (b'good', True))
                self.assertTrue(self.queues.receiver_contact_psk_ack.empty())
                self.assertTrue(self.queues.receiver_psk_import_warnings.empty())
                windows.get_or_create_window.assert_called_once_with(WindowUID.for_contact(record))
                windows.set_active_rx_window.assert_not_called()
                self.assertEqual(keys.add_contact_psk.call_count, 1 if error is None else 2)
                shred.assert_not_called()

    def test_psk_import_clears_unmatched_pending_confirmation_without_displaying_it(self) -> None:
        """Acknowledge installed keys without showing a code for a different exchange."""
        record = create_contact()
        keys   = Mock()
        keys.get_psk_identifier.return_value = b'psk-id'

        contact_window = SimpleNamespace(pending_psk_confirmation=(b'old-id', ConfirmationCode(b'\x12')),
                                         add_new_system_message=Mock())

        windows = Mock()
        windows.get_or_create_window.return_value = contact_window
        self.queues.receiver_contact_psk_updates.put(
            (record.profile_pub_key, record.onion_pub_key,
             HeaderKeyContact(b'H' * 32), MessageKeyContact(b'M' * 32), None, b'psk-id', b'request'))

        handle_gui_contact_psk_updates(self.queues, keys, windows)

        self.assertIsNone(contact_window.pending_psk_confirmation)
        contact_window.add_new_system_message.assert_not_called()
        windows.set_active_rx_window.assert_not_called()
        self.assertEqual(self.queues.receiver_contact_psk_ack.get_nowait(), (b'request', True))

    def test_missing_path_skips_shredding_and_failure_queues_warning(self) -> None:
        """Only shred a supplied path and timestamp a failed deletion for the GUI."""
        keys   = SimpleNamespace(add_contact_psk=Mock(), get_psk_identifier=Mock(return_value=b'psk-id'))
        record = create_contact()
        update = (record.profile_pub_key, record.onion_pub_key, HeaderKeyContact(b'H' * 32), MessageKeyContact(b'M' * 32))

        windows = Mock()
        windows.get_or_create_window.return_value = SimpleNamespace(pending_psk_confirmation=None)

        self.queues.receiver_contact_psk_updates.put(update + (None, b'psk-id', b'request-1'))
        self.queues.receiver_contact_psk_updates.put(update + ('key.psk', b'psk-id', b'request-2'))

        with (patch('src.backend.receiver.process_output.shred_file', return_value=False) as shred,
              patch('src.backend.receiver.process_output.datetime') as current):
            current.now.return_value = NOW
            handle_gui_contact_psk_updates(self.queues, cast(KeyStore, cast(object, keys)), windows)

        shred.assert_called_once_with('key.psk')
        self.assertEqual(self.queues.receiver_psk_import_warnings.get_nowait(), NOW)


class TestFileTransferSnapshot(unittest.TestCase):
    """Test GUI traffic-masked file-transfer snapshots."""

    def setUp(self) -> None:
        """Create snapshot queue and window collaborator."""
        self.queues  = receiver_queues()
        self.windows = SimpleNamespace(file_transfer_snapshot=Mock())

    def test_terminal_mode_preserves_previous_without_computing_snapshot(self) -> None:
        """Avoid GUI progress work when no GUI queue is configured."""
        previous = [('old',)]

        result = queue_file_transfer_snapshot(self.queues,
                                              cast(WindowList, cast(object, self.windows)),
                                              None,
                                              cast(FileTransferStatusQueueData, cast(object, previous)))

        self.assertIs(result, previous)
        self.windows.file_transfer_snapshot.assert_not_called()

    def test_changed_snapshot_is_queued_once(self) -> None:
        """Publish changed rows while returning the latest comparison state."""
        snapshot = [('report.txt', '1KB', 'Alice', '50%', 0.5, 'uid')]
        self.windows.file_transfer_snapshot.return_value = snapshot

        result = queue_file_transfer_snapshot(
            self.queues, cast(WindowList, cast(object, self.windows)), self.queues.receiver_gui_messages, [])

        self.assertIs(result, snapshot)
        self.assertIs(self.queues.receiver_file_transfers.get_nowait(), snapshot)

    def test_unchanged_snapshot_is_not_queued(self) -> None:
        """Suppress duplicate progress rows while retaining current state."""
        snapshot = [('same',)]
        self.windows.file_transfer_snapshot.return_value = snapshot

        result = queue_file_transfer_snapshot(self.queues,
                                              cast(WindowList, cast(object, self.windows)),
                                              self.queues.receiver_gui_messages,
                                              cast(FileTransferStatusQueueData, cast(object, list(snapshot))))

        self.assertIs(result, snapshot)
        self.assertTrue(self.queues.receiver_file_transfers.empty())


class TestPriorityHandlers(unittest.TestCase):
    """Test local-key and command queue boundaries."""

    def setUp(self) -> None:
        """Create queues and opaque downstream collaborators."""
        self.queues   = receiver_queues()
        self.settings = cast(Settings, object())
        self.windows  = cast(WindowList, object())

    def test_local_key_datagram_is_processed_with_all_replay_state(self) -> None:
        """Forward a queued local-key datagram and retain its deduplication lists."""
        datagram = object()
        database = SimpleNamespace(has_keyset=True)
        lkpk_hashes     : list[Any]   = []
        datagram_hashes : list[bytes] = []
        self.queues.datagram_local_keys.put(cast(DatagramReceiverLocalKey, datagram))

        with patch('src.backend.receiver.process_output.process_local_key') as process:
            handle_queued_local_key_datagram(self.settings,
                                             self.queues,
                                             self.windows,
                                             cast(LocalKeyDB, cast(object, database)),
                                             lkpk_hashes,
                                             datagram_hashes)

        process.assert_called_once_with(datagram,
                                        self.windows,
                                        database,
                                        self.settings,
                                        lkpk_hashes,
                                        datagram_hashes,
                                        self.queues)

    def test_missing_local_key_waits_and_raises_silent_error(self) -> None:
        """Keep the output loop idle until its local decryption key exists."""
        database = SimpleNamespace(has_keyset=False)

        with patch('src.backend.receiver.process_output.time.sleep') as sleep, \
                self.assertRaises(SoftError) as raised:
            handle_queued_local_key_datagram(self.settings,
                                             self.queues,
                                             self.windows,
                                             cast(LocalKeyDB, cast(object, database)),
                                             [],
                                             [])

        self.assertEqual(raised.exception.message, 'No local key')
        self.assertFalse(raised.exception.output)
        sleep.assert_called_once_with(0.1)

    def test_command_datagram_is_forwarded_with_exact_dependencies(self) -> None:
        """Pass the next command and every owned service to its handler."""
        datagram = object()
        self.queues.datagram_commands.put(cast(DatagramReceiverCommand, datagram))

        dependencies = [object() for _ in range(10)]

        (contact_list, group_list, key_store, local_key_db, payload_buf,
         message_log, master_key, profiles, gateway, _unused) = dependencies

        with patch('src.backend.receiver.process_output.handle_command_datagram') as handle:
            handle_queued_command_datagram(self.settings, self.queues, self.windows,
                                           cast(ContactList, contact_list),
                                           cast(GroupList, group_list),
                                           cast(KeyStore, key_store),
                                           cast(LocalKeyDB, local_key_db),
                                           cast(PayloadBuffer, payload_buf),
                                           cast(MessageLog, message_log),
                                           cast(MasterKey, master_key),
                                           cast(ProfileDirectory, profiles),
                                           cast(Gateway, gateway))

        handle.assert_called_once_with(datagram,
                                       self.windows,
                                       payload_buf,
                                       contact_list,
                                       group_list,
                                       key_store,
                                       local_key_db,
                                       message_log,
                                       self.settings,
                                       master_key,
                                       profiles,
                                       gateway,
                                       self.queues)

    def test_passthrough_file_is_received_then_yields_priority(self) -> None:
        """Hand the queued file to the Passthrough receiver and yield silently."""
        header_ct = CommandHeaderCT(b'h' * CompoundFieldLength.CT_HEADER)
        file_ct   = PassthroughFileCT(b'f' * (DatagramFilePassthrough.CT_OVERHEAD + 3))
        datagram  = DatagramFilePassthrough(header_ct, file_ct, NOW)
        self.queues.datagram_commands.put(datagram)

        local_key_db = Mock(spec=LocalKeyDB)
        window_list  = Mock(spec=WindowList)
        with patch('src.backend.receiver.process_output.receive_passthrough_datagram') as receive, \
                patch('src.backend.receiver.process_output.handle_command_datagram') as handle, \
                self.assertRaises(SoftError) as raised:
            handle_queued_command_datagram(self.settings, self.queues, window_list,
                                           contact_list = Mock(),
                                           group_list   = Mock(),
                                           key_store    = Mock(),
                                           local_key_db = local_key_db,
                                           payload_buf  = Mock(),
                                           message_log  = Mock(),
                                           master_key   = Mock(),
                                           profiles     = Mock(),
                                           gateway      = Mock())

        receive.assert_called_once_with(self.queues, window_list.sys_msg_win, self.settings, local_key_db, datagram)
        handle.assert_not_called()
        self.assertEqual(raised.exception.message, 'Passthrough file received.')
        self.assertFalse(raised.exception.output)
        self.assertTrue(self.queues.datagram_commands.empty())

    def test_empty_command_queue_does_nothing(self) -> None:
        """Do not invoke command processing without queued work."""
        dependencies: list[Any] = [object() for _ in range(9)]
        with patch('src.backend.receiver.process_output.handle_command_datagram') as handle:
            handle_queued_command_datagram(self.settings, self.queues, self.windows,
                                           *dependencies)

        handle.assert_not_called()


class TestMessageBuffering(unittest.TestCase):
    """Test message authorization, key readiness, and buffered replay."""

    def setUp(self) -> None:
        """Create a real contact and explicit message dependencies."""
        self.contact  = create_contact()
        self.settings = cast(Settings, object())
        self.windows  = cast(WindowList, object())
        self.groups   = cast(GroupList, object())
        self.log      = cast(MessageLog, object())
        self.payloads = PayloadBuffer()

        self.file_keys: dict[Any, Any] = {}

        self.contacts = SimpleNamespace(has_onion_pub_key         = Mock(return_value=True),
                                        get_contact_by_pub_key    = Mock(return_value=self.contact),
                                        get_contact_by_window_uid = Mock(return_value=self.contact))

        self.keys = SimpleNamespace(has_rx_mk=Mock(return_value=True))

    def cached_args(self, buffer: dict[Any, Any]) -> tuple[Any, ...]:
        """Return cached-message dependencies in production order."""
        return (self.settings,
                self.windows,
                self.contacts,
                self.groups,
                self.keys,
                self.log,
                self.payloads,
                self.file_keys,
                buffer)

    def queued_args(self, queues: RxQueue, buffer: dict[Any, Any]) -> tuple[Any, ...]:
        """Return queued-message dependencies in production order."""
        return (self.settings,
                queues,
                self.windows,
                self.contacts,
                self.groups,
                self.keys,
                self.log,
                self.payloads,
                self.file_keys,
                buffer)

    def test_blocked_cache_cleanup_removes_incoming_and_unknown_contacts_but_retains_outgoing(self) -> None:
        """Remove blocked incoming traffic while preserving outgoing and unblocked messages."""
        self.contact.is_blocked = BoolContactIsBlocked(True)
        other = create_contact(profile_name='Personal')
        other.is_blocked = BoolContactIsBlocked(True)
        allowed = create_contact('Bob')

        uid         = WindowUID.for_contact(self.contact)
        other_uid   = WindowUID.for_contact(other)
        allowed_uid = WindowUID.for_contact(allowed)
        unknown_uid = WindowUID(b'U' * 32)
        incoming    = Mock(is_from_user=False)
        outgoing    = Mock(is_from_user=True)
        buffer      = cast(DatagramBufferDict, {uid: [incoming, outgoing], other_uid: [incoming],
                                                allowed_uid: [incoming], unknown_uid: [incoming]})

        contacts = Mock()
        contacts.get_contact_by_window_uid.side_effect = {uid: self.contact, other_uid: other,
                                                          allowed_uid: allowed}.__getitem__

        discard_blocked_contact_messages(contacts, buffer)

        self.assertEqual(buffer, {uid: [outgoing], allowed_uid: [incoming]})

    def test_blocked_queued_incoming_messages_are_discarded_with_or_without_receive_keys(self) -> None:
        """Enforce blocking before deciding whether to decrypt or cache incoming traffic."""
        self.contact.is_blocked = BoolContactIsBlocked(True)
        for has_keys in (False, True):
            with self.subTest(has_keys=has_keys):
                self.keys.has_rx_mk.return_value = has_keys
                queues = receiver_queues()
                queues.datagram_messages.put(Mock(pub_key_contact=self.contact.onion_pub_key,
                                                   profile_pub_key=self.contact.profile_pub_key,
                                                   is_from_user=False))
                buffer: dict[WindowUID, list[Mock]] = {}
                with patch('src.backend.receiver.process_output.handle_message_datagram') as handle:
                    with self.assertRaisesRegex(SoftError, 'Discarded message from blocked contact') as raised:
                        handle_queued_message_datagram(*self.queued_args(queues, buffer))

                self.assertFalse(raised.exception.output)
                self.assertEqual(buffer, {})
                self.assertTrue(queues.datagram_messages.empty())
                handle.assert_not_called()
        self.keys.has_rx_mk.assert_not_called()

    def test_blocked_contact_outgoing_copy_is_still_processed(self) -> None:
        """Allow local outgoing copies even while incoming traffic is blocked."""
        self.contact.is_blocked = BoolContactIsBlocked(True)
        queues = receiver_queues()
        datagram = Mock(pub_key_contact=self.contact.onion_pub_key,
                        profile_pub_key=self.contact.profile_pub_key,
                        is_from_user=True)
        queues.datagram_messages.put(datagram)
        with patch('src.backend.receiver.process_output.handle_message_datagram') as handle:
            with self.assertRaisesRegex(SoftError, 'Message processing complete'):
                handle_queued_message_datagram(*self.queued_args(queues, {}))

        handle.assert_called_once()
        self.assertIs(handle.call_args.args[0], datagram)

    def test_cached_handler_removes_empty_entries_and_skips_unready_contacts(self) -> None:
        """Remove empty and unknown entries while retaining keyless contact messages."""
        empty_uid   = WindowUID(b'E' * 32)
        unknown_uid = WindowUID(b'U' * 32)
        keyless_uid = WindowUID.for_contact(self.contact)
        unknown_datagram, keyless_datagram = object(), object()

        buffer = {empty_uid   : [],
                  unknown_uid : [unknown_datagram],
                  keyless_uid : [keyless_datagram]}

        self.contacts.get_contact_by_window_uid.side_effect = [KeyError('unknown'), self.contact]
        self.keys.has_rx_mk.return_value = False

        with patch('src.backend.receiver.process_output.handle_message_datagram') as handle:
            handle_cached_message_datagram(*self.cached_args(buffer))

        self.assertNotIn(empty_uid, buffer)
        self.assertNotIn(unknown_uid, buffer)
        self.assertEqual(buffer[keyless_uid], [keyless_datagram])
        handle.assert_not_called()

    def test_cached_handler_processes_one_ready_message_and_removes_empty_key(self) -> None:
        """Process one ready datagram, remove its exhausted list, and yield priority."""
        uid      = WindowUID.for_contact(self.contact)
        datagram = object()
        buffer   = {uid: [datagram]}

        with patch('src.backend.receiver.process_output.handle_message_datagram') as handle, self.assertRaises(SoftError) as raised:
            handle_cached_message_datagram(*self.cached_args(buffer))

        self.assertEqual(raised.exception.message, 'Cached message processing complete.')
        self.assertFalse(raised.exception.output)
        self.assertEqual(buffer, {})
        handle.assert_called_once_with(datagram,
                                       self.windows,
                                       self.payloads,
                                       self.contacts,
                                       self.keys,
                                       self.groups,
                                       self.settings,
                                       self.file_keys,
                                       self.log)

    def test_cached_handler_leaves_remaining_messages_after_processing_one(self) -> None:
        """Preserve FIFO order and remaining work after one cached dispatch."""
        uid           = WindowUID.for_contact(self.contact)
        first, second = object(), object()
        buffer        = {uid: [first, second]}

        with patch('src.backend.receiver.process_output.handle_message_datagram'), self.assertRaises(SoftError):
            handle_cached_message_datagram(*self.cached_args(buffer))

        self.assertEqual(buffer[uid], [second])

    def test_unscoped_queued_message_is_rejected_before_lookup_or_buffering(self) -> None:
        """Discard a missing owner before accessing contacts, keys, or message state."""
        queues   = receiver_queues()
        datagram = SimpleNamespace(pub_key_contact=self.contact.onion_pub_key, profile_pub_key=None)
        queues.datagram_messages.put(cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, datagram)))
        buffer: dict[Any, Any] = {}

        payloads = Mock(spec=PayloadBuffer)
        with patch.object(self, 'payloads', payloads), \
                patch('src.backend.receiver.process_output.handle_message_datagram') as handle:
            with self.assertRaisesRegex(SoftError, 'Discarded message without a local profile') as raised:
                handle_queued_message_datagram(*self.queued_args(queues, buffer))

        self.assertFalse(raised.exception.output)
        self.contacts.has_onion_pub_key.assert_not_called()
        self.contacts.get_contact_by_pub_key.assert_not_called()
        self.keys.has_rx_mk.assert_not_called()
        handle.assert_not_called()
        self.assertEqual(buffer, {})
        self.assertEqual(payloads.mock_calls, [])

    def test_unknown_queued_sender_is_rejected_before_contact_lookup(self) -> None:
        """Reject an unknown account without creating buffer or decryption state."""
        queues    = receiver_queues()
        datagram = SimpleNamespace(pub_key_contact=self.contact.onion_pub_key,
                                   profile_pub_key=self.contact.profile_pub_key)

        queues.datagram_messages.put(cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, datagram)))

        self.contacts.has_onion_pub_key.return_value = False
        buffer: dict[Any, Any] = {}

        with self.assertRaises(SoftError) as raised:
            handle_queued_message_datagram(*self.queued_args(queues, buffer))

        self.assertEqual(raised.exception.message,
                         f'Received message from unknown onion address {self.contact.onion_pub_key.onion_address}.')
        self.assertFalse(raised.exception.output)
        self.contacts.get_contact_by_pub_key.assert_not_called()
        self.assertEqual(buffer, {})

    def test_ready_queued_message_is_processed_then_yields_priority(self) -> None:
        """Dispatch an authorized message immediately when its receive key exists."""
        queues   = receiver_queues()
        datagram = SimpleNamespace(pub_key_contact=self.contact.onion_pub_key,
                                   profile_pub_key=self.contact.profile_pub_key)
        queues.datagram_messages.put(cast(DatagramIncomingMessage | DatagramOutgoingMessage, cast(object, datagram)))

        with patch('src.backend.receiver.process_output.handle_message_datagram') as handle, self.assertRaises(SoftError) as raised:
            handle_queued_message_datagram(*self.queued_args(queues, {}))

        self.assertEqual(raised.exception.message, 'Message processing complete.')
        self.assertFalse(raised.exception.output)
        handle.assert_called_once()

    def test_keyless_message_is_cached_with_direction_specific_feedback(self) -> None:
        """Cache both message directions and tell the user which PSK action is blocked."""
        self.keys.has_rx_mk.return_value = False
        for is_from_user, expected in (
                (True,  "Error: Unable to decrypt messsage sent to Alice until you add their PSK with '/psk'."),
                (False, "Error: Unable to decrypt message from Alice until you add their PSK with '/psk'.")):
            with self.subTest(is_from_user=is_from_user):
                queues   = receiver_queues()
                datagram = SimpleNamespace(pub_key_contact= self.contact.onion_pub_key,
                                           profile_pub_key= self.contact.profile_pub_key,
                                           is_from_user   = is_from_user)
                queues.datagram_messages.put(cast(DatagramIncomingMessage | DatagramOutgoingMessage,
                                                  cast(object, datagram)))
                buffer: dict[Any, list[Any]] = {}

                with self.assertRaises(SoftError) as raised:
                    handle_queued_message_datagram(
                        *self.queued_args(queues, buffer))

                self.assertEqual(raised.exception.message, expected)
                self.assertEqual(buffer, {WindowUID.for_contact(self.contact): [datagram]})

    def test_full_pending_cache_discards_new_message_and_preserves_buffer(self) -> None:
        """Enforce contact and total cache limits without evicting earlier messages."""
        self.keys.has_rx_mk.return_value = False

        system_window = SimpleNamespace(add_new_system_message=Mock())
        self.windows  = cast(WindowList, cast(object, SimpleNamespace(sys_msg_win=system_window)))

        uid       = WindowUID.for_contact(self.contact)
        other_uid = WindowUID(b'O' * 32)

        first, second, other = object(), object(), object()

        for contact_limit, total_limit in ((2, 4), (3, 3)):
            with self.subTest(contact_limit=contact_limit, total_limit=total_limit):
                queues   = receiver_queues()
                datagram = SimpleNamespace(pub_key_contact=self.contact.onion_pub_key,
                                           profile_pub_key=self.contact.profile_pub_key)
                queues.datagram_messages.put(cast(DatagramIncomingMessage | DatagramOutgoingMessage,
                                                  cast(object, datagram)))
                buffer = {uid: [first, second], other_uid: [other]}
                system_window.add_new_system_message.reset_mock()

                with (patch('src.backend.receiver.process_output.MAX_PENDING_MESSAGES_PER_CONTACT', contact_limit),
                      patch('src.backend.receiver.process_output.MAX_PENDING_MESSAGES_TOTAL', total_limit),
                      patch('src.backend.receiver.process_output.handle_message_datagram') as handle,
                      self.assertRaises(SoftError) as raised):
                    handle_queued_message_datagram(*self.queued_args(queues, buffer))

                message = 'Error: Discarded message awaiting a receive key: pending-message cache is full.'
                self.assertEqual(raised.exception.message, message)
                system_window.add_new_system_message.assert_called_once_with(ANY, message)
                self.assertEqual(buffer, {uid: [first, second], other_uid: [other]})
                self.assertTrue(queues.datagram_messages.empty())
                handle.assert_not_called()

    def test_empty_message_queue_does_nothing(self) -> None:
        """Leave message state untouched without queued work."""
        queues = receiver_queues()
        buffer: dict[Any, Any] = {}
        with patch('src.backend.receiver.process_output.handle_message_datagram') as handle:
            handle_queued_message_datagram(*self.queued_args(queues, buffer))
        handle.assert_not_called()
        self.assertEqual(buffer, {})


class TestFileBuffering(unittest.TestCase):
    """Test multicast ciphertext/key rendezvous and queue handling."""

    def setUp(self) -> None:
        """Create file dependencies and identity-keyed buffers."""
        self.settings = cast(Settings, object())
        self.windows  = cast(WindowList, object())
        self.contacts = cast(ContactList, object())

    def test_cached_handler_returns_without_keys(self) -> None:
        """Avoid scanning buffered ciphertexts until at least one key arrives."""
        file_buffer = {object(): (NOW, object())}
        with patch('src.backend.receiver.process_output.store_file') as store:
            handle_cached_mc_file_datagram(self.settings,
                                           self.windows,
                                           self.contacts,
                                           {},
                                           cast(FileBufferDict, cast(object, file_buffer)))
        store.assert_not_called()

    def test_cached_handler_skips_nonmatching_key_and_stores_match(self) -> None:
        """Remove the matched ciphertext and give storage its still-available key."""
        first_identity, second_identity = object(), object()
        first_ct  = SimpleNamespace(ct_hash=b'first')
        second_ct = SimpleNamespace(ct_hash=b'second')
        file_buffer = {first_identity  : (NOW, first_ct),
                       second_identity : (NOW, second_ct)}
        file_key  = object()
        file_keys = {(second_identity, b'second'): file_key}

        with patch('src.backend.receiver.process_output.store_file') as store, self.assertRaises(SoftError) as raised:
            handle_cached_mc_file_datagram(self.settings, self.windows, self.contacts,
                                           cast(FileKeyDict, cast(object, file_keys)),
                                           cast(FileBufferDict, cast(object, file_buffer)))

        self.assertEqual(raised.exception.message, 'Cached file processing complete.')
        self.assertFalse(raised.exception.output)
        self.assertIn(first_identity, file_buffer)
        self.assertNotIn(second_identity, file_buffer)
        self.assertEqual(file_keys, {(second_identity, b'second'): file_key})
        store.assert_called_once_with(file_keys, self.contacts, self.windows, self.settings,
                                      NOW, (second_identity, b'second'), second_ct)

    def test_cached_handler_preserves_files_without_matching_keys(self) -> None:
        """Leave every buffered ciphertext intact when available keys belong elsewhere."""
        identity    = object()
        file_ct     = SimpleNamespace(ct_hash=b'ciphertext')
        file_buffer = {identity: (NOW, file_ct)}
        file_keys   = {(object(), b'other'): object()}

        with patch('src.backend.receiver.process_output.store_file') as store:
            handle_cached_mc_file_datagram(self.settings, self.windows, self.contacts,
                                           cast(FileKeyDict, cast(object, file_keys)),
                                           cast(FileBufferDict, cast(object, file_buffer)))

        self.assertEqual(file_buffer, {identity: (NOW, file_ct)})
        self.assertEqual(len(file_keys), 1)
        store.assert_not_called()

    def test_queued_file_is_processed_then_yields_priority(self) -> None:
        """Forward one complete file datagram and stop the current priority pass."""
        queues   = receiver_queues()
        datagram = object()
        queues.datagram_mc_files.put(cast(DatagramFileMulticast, datagram))
        file_keys   : FileKeyDict    = {}
        file_buffer : FileBufferDict = {}

        with patch('src.backend.receiver.process_output.cache_or_store_file') as process, self.assertRaises(SoftError) as raised:
            handle_queued_mc_file_datagram(self.settings, queues, self.windows, self.contacts,
                                           file_keys, file_buffer)

        self.assertEqual(raised.exception.message, 'File processing complete.')
        self.assertFalse(raised.exception.output)
        process.assert_called_once_with(datagram, file_keys, file_buffer,
                                        self.contacts, self.windows, self.settings)

    def test_empty_file_queue_does_nothing(self) -> None:
        """Leave file state untouched without queued work."""
        queues = receiver_queues()
        with patch('src.backend.receiver.process_output.cache_or_store_file') as process:
            handle_queued_mc_file_datagram(self.settings, queues, self.windows, self.contacts, {}, {})
        process.assert_not_called()


class TestReceiveClassifiedFile(unittest.TestCase):
    """Test classified import queue consumption and system feedback."""

    def setUp(self) -> None:
        """Create one commitment and isolated import and window collaborators."""
        self.queues   = receiver_queues()
        self.datagram = DatagramClassifyCommit(b't' * 32, b'h' * 32, NOW)
        self.payload  = SimpleNamespace(classify_import=SimpleNamespace(receive=Mock()))
        self.windows  = SimpleNamespace(sys_msg_win=Mock())

    def test_empty_queue_does_not_call_importer(self) -> None:
        """Return without feedback when there is no classified packet."""
        receive_classified_file(self.queues,
                                cast(PayloadBuffer, cast(object, self.payload)),
                                cast(WindowList, cast(object, self.windows)))
        self.payload.classify_import.receive.assert_not_called()
        self.windows.sys_msg_win.add_new_system_message.assert_not_called()

    def test_import_result_yields_priority_with_appropriate_feedback(self) -> None:
        """Report saved paths and silently yield after incomplete imports."""
        for result in (None, Path('/downloads/classified/report.txt')):
            with self.subTest(result=result):
                self.queues.datagram_classify_files.put(self.datagram)
                self.payload.classify_import.receive.reset_mock()
                self.payload.classify_import.receive.return_value = result
                self.windows.sys_msg_win.reset_mock()

                with self.assertRaises(SoftError) as raised:
                    receive_classified_file(self.queues,
                                            cast(PayloadBuffer, cast(object, self.payload)),
                                            cast(WindowList, cast(object, self.windows)))

                self.payload.classify_import.receive.assert_called_once_with(self.datagram)
                self.assertTrue(self.queues.datagram_classify_files.empty())
                self.assertEqual(raised.exception.output, result is not None)
                if result is None:
                    self.assertEqual(raised.exception.message, 'Classify packet processed.')
                    self.windows.sys_msg_win.add_new_system_message.assert_not_called()
                else:
                    message = f'Classified file saved to {result}'
                    self.assertEqual(raised.exception.message, message)
                    self.windows.sys_msg_win.add_new_system_message.assert_called_once_with(ANY, message)

    def test_import_errors_are_reported_and_chained(self) -> None:
        """Translate validation and storage failures into recoverable feedback."""
        for error in (OSError('disk full'), ValidationError('checksum failed')):
            with self.subTest(error=error):
                self.queues.datagram_classify_files.put(self.datagram)
                self.payload.classify_import.receive.side_effect = error
                self.windows.sys_msg_win.reset_mock()

                with self.assertRaises(SoftError) as raised:
                    receive_classified_file(self.queues,
                                            cast(PayloadBuffer, cast(object, self.payload)),
                                            cast(WindowList, cast(object, self.windows)))

                message = f'Unable to import classified file: {error}'
                self.assertEqual(raised.exception.message, message)
                self.assertIs(raised.exception.__cause__, error)
                self.assertTrue(self.queues.datagram_classify_files.empty())
                self.windows.sys_msg_win.add_new_system_message.assert_called_once_with(ANY, message)


class TestOutputProcess(unittest.TestCase):
    """Test output-loop construction, priority order, and recovery boundaries."""

    def setUp(self) -> None:
        """Create opaque services and deterministic Receiver queues."""
        original_stdin = sys.stdin
        self.addCleanup(setattr, sys, 'stdin', original_stdin)
        self.queues = receiver_queues()

        self.services: list[Any] = [object() for _ in range(9)]

        self.gateway, self.settings, self.contacts, self.keys, self.local_keys, self.groups, self.master_key, self.log, self.profiles = self.services
        self.settings = SimpleNamespace(auto_lock_timeout=0, last_user_activity=100.0)
        self.log      = Mock()
        self.stdin    = Mock()

    def run_output(self, *, gui_queue: Any = None) -> None:
        """Invoke the output process with fixed service ordering."""
        process_output(self.queues, self.gateway, self.settings, self.contacts,
                       self.keys, self.local_keys, self.groups, self.master_key,
                       self.log, self.profiles, IntStdInFD(7), BoolUnitTesting(True),
                       system_message_queue = self.queues.receiver_system_messages,
                       gui_message_queue    = gui_queue)

    def test_terminal_iteration_runs_priority_order_and_closes_stdin(self) -> None:
        """Construct shared state, invoke handlers in order, snapshot, and exit cleanly."""
        self.queues.unit_test.put(BoolUnitTesting(True))
        self.queues.receiver_cache_clear.put(True)
        windows = SimpleNamespace(sys_msg_win=object(), prune_expired_messages=Mock(), pending_contact_files=Mock())

        handlers = (
            handle_master_key_management,   handle_gui_local_key_updates,
            handle_gui_contact_psk_updates, handle_queued_local_key_datagram,
            handle_queued_command_datagram, handle_cached_message_datagram,
            handle_queued_message_datagram, receive_classified_file,
            handle_cached_mc_file_datagram,
            handle_queued_mc_file_datagram)
        names = [handler.__name__ for handler in handlers]
        events: list[str] = []

        def record_snapshot(*_args: object) -> FileTransferStatusQueueData:
            """Record the progress snapshot after all priority handlers."""
            events.append('snapshot')
            return []

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.PayloadBuffer') as payload_type,
              patch('src.backend.receiver.process_output.WindowList', return_value=windows) as window_type,
              patch('src.backend.receiver.process_output.time.sleep') as sleep,
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot',
                    side_effect=record_snapshot) as snapshot, ExitStack() as stack):
            for name in names:
                stack.enter_context(patch.object(output_module, name,
                                                 side_effect=lambda *_args, _name=name: events.append(_name)))
            self.run_output()

        self.assertEqual(events, [*names, 'snapshot'])
        payload = payload_type.return_value
        self.assertTrue(self.queues.receiver_cache_clear.empty())
        window_type.assert_called_once_with(self.settings,
                                            self.contacts,
                                            self.groups,
                                            payload,
                                            system_message_queue   = ANY,
                                            gui_message_queue      = None,
                                            window_selection_queue = self.queues.receiver_window_selection,
                                            message_history_queue  = None,
                                            ratchet_catchup        = None)
        sleep.assert_called_once_with(0.01)
        snapshot.assert_called_once()
        self.stdin.close.assert_called_once_with()

    def test_auto_lock_expires_once_per_activity_even_when_commands_keep_arriving(self) -> None:
        """Lock on time, ignore idle loop traffic, and rearm after authenticated activity."""
        self.settings.auto_lock_timeout = 60
        lock_counts: list[int] = []

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList'),
              patch('src.backend.receiver.process_output.time.monotonic', return_value=160.0) as clock,
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot')):
            def next_iteration(*_args: object) -> None:
                """Advance the worker through idle, recent activity, and the next deadline."""
                lock_counts.append(self.queues.receiver_lock_screen.qsize())
                if len(lock_counts) == 2:
                    self.settings.last_user_activity = 160.0
                    clock.return_value = 219.0
                elif len(lock_counts) == 3:
                    clock.return_value = 220.0
                elif len(lock_counts) == 4:
                    raise RuntimeError('stop')
                raise SoftError('Continue polling.', output=False)

            with (patch('src.backend.receiver.process_output.handle_master_key_management',
                        side_effect=next_iteration),
                  self.assertRaisesRegex(RuntimeError, 'stop')):
                self.run_output()

        self.assertEqual(lock_counts, [1, 1, 1, 2])
        self.assertIsInstance(self.queues.receiver_lock_screen.get_nowait(), datetime)
        self.assertIsInstance(self.queues.receiver_lock_screen.get_nowait(), datetime)
        self.assertTrue(self.queues.receiver_lock_screen.empty())

    def test_local_unlock_restarts_an_expired_fallback_timer_before_locking(self) -> None:
        """Consume authenticated local unlocks before evaluating an expired deadline."""
        self.settings.auto_lock_timeout = 60
        self.queues.receiver_auto_lock_reset.put(True)
        self.queues.receiver_auto_lock_reset.put(True)

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList'),
              patch('src.backend.receiver.process_output.time.monotonic', return_value=160.0),
              patch('src.backend.receiver.process_output.handle_master_key_management',
                    side_effect=RuntimeError('stop')),
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot'),
              self.assertRaisesRegex(RuntimeError, 'stop')):
            self.run_output()

        self.assertEqual(self.settings.last_user_activity, 160.0)
        self.assertTrue(self.queues.receiver_auto_lock_reset.empty())
        self.assertTrue(self.queues.receiver_lock_screen.empty())

    def test_gui_without_local_key_waits_before_datagram_handlers(self) -> None:
        """Keep GUI output idle and snapshot progress until local-key import completes."""
        local_keys      = SimpleNamespace(has_keyset=False)
        self.local_keys = local_keys
        windows         = SimpleNamespace(sys_msg_win=object(), prune_expired_messages=Mock(), pending_contact_files=Mock())

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList', return_value=windows),
              patch('src.backend.receiver.process_output.handle_master_key_management', side_effect=[None, RuntimeError('stop')]),
              patch('src.backend.receiver.process_output.handle_gui_local_key_updates'),
              patch('src.backend.receiver.process_output.handle_gui_contact_psk_updates'),
              patch('src.backend.receiver.process_output.handle_queued_command_datagram') as command,
              patch('src.backend.receiver.process_output.time.sleep') as sleep,
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot') as snapshot):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                self.run_output(gui_queue=object())

        sleep.assert_called_once_with(0.1)
        command.assert_not_called()
        self.assertEqual(snapshot.call_count, 2)

    def test_gui_with_local_key_processes_work_and_continues(self) -> None:
        """Process GUI work when the local key exists and continue after an idle pass."""
        self.local_keys = SimpleNamespace(has_keyset=True)
        windows = SimpleNamespace(sys_msg_win=object(), prune_expired_messages=Mock(), pending_contact_files=Mock())

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList', return_value=windows),
              patch('src.backend.receiver.process_output.handle_master_key_management', side_effect=[None, RuntimeError('stop')]),
              patch('src.backend.receiver.process_output.handle_queued_local_key_datagram') as local_key,
              patch('src.backend.receiver.process_output.handle_queued_command_datagram') as command,
              patch('src.backend.receiver.process_output.time.sleep') as sleep,
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot') as snapshot):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                self.run_output(gui_queue=object())

        local_key.assert_not_called()
        command.assert_called_once()
        sleep.assert_called_once_with(0.01)
        self.assertEqual(snapshot.call_count, 2)

    def test_gui_resumes_confirmed_datagrams_after_priority_commands(self) -> None:
        """Clear deferred work on cache reset and pass an approved packet through the normal handler."""
        self.local_keys = SimpleNamespace(has_keyset=True)
        self.queues.receiver_cache_clear.put(True)
        datagram = object()
        windows  = SimpleNamespace(sys_msg_win=object(), prune_expired_messages=Mock(), pending_contact_files=Mock())

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList', return_value=windows),
              patch('src.backend.receiver.process_output.RatchetCatchup') as catchup_type,
              patch('src.backend.receiver.process_output.handle_master_key_management', side_effect=[None, RuntimeError('stop')]),
              patch('src.backend.receiver.process_output.handle_queued_command_datagram') as command,
              patch('src.backend.receiver.process_output.handle_message_datagram', side_effect=SoftError('Packet processed.', output=False)) as message,
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot'),
              self.assertRaisesRegex(RuntimeError, 'stop')):
            catchup = catchup_type.return_value
            catchup.approved_datagram.return_value = nullcontext(datagram)
            self.run_output(gui_queue=object())

        catchup.discard_pending.assert_called_once_with()
        command.assert_called_once()
        message.assert_called_once()
        self.assertEqual(message.call_args.args[:2], (datagram, windows))

    def test_authenticated_gui_traffic_completes_each_local_key_setup_once(self) -> None:
        """Notify setup from finally after authenticated traffic yields priority."""
        self.local_keys = SimpleNamespace(has_keyset=True, lkpk_hash=b'first')

        def authenticate_command(*_args: object) -> None:
            """Record authenticated activity before yielding to higher priority work."""
            self.settings.last_user_activity += 1
            if self.settings.last_user_activity == 103.0:
                self.local_keys.lkpk_hash = b'second'
            raise SoftError('Command processed.', output=False)

        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList'),
              patch('src.backend.receiver.process_output.handle_master_key_management',
                    side_effect=[None, None, None, RuntimeError('stop')]),
              patch('src.backend.receiver.process_output.handle_queued_command_datagram',
                    side_effect=authenticate_command),
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot'),
              self.assertRaisesRegex(RuntimeError, 'stop')):
            self.run_output(gui_queue=object())

        self.assertEqual(self.queues.receiver_local_key_setup_done.get_nowait(), b'first')
        self.assertEqual(self.queues.receiver_local_key_setup_done.get_nowait(), b'second')
        self.assertTrue(self.queues.receiver_local_key_setup_done.empty())

    def test_lookup_failure_reports_system_error_and_continues(self) -> None:
        """Translate missing Receiver state into a system-window error each pass."""
        system_window = SimpleNamespace(add_new_system_message=Mock())
        windows       = SimpleNamespace(sys_msg_win=system_window)

        with (patch('src.backend.receiver.process_output.os.fdopen',  return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList', return_value=windows),
              patch('src.backend.receiver.process_output.handle_master_key_management', side_effect=[KeyError('missing'), RuntimeError('stop')]),
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot') as snapshot):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                self.run_output()

        self.assertEqual(
            system_window.add_new_system_message.call_args.args[1],
            'Error: Receiver state lookup failed.')
        self.assertEqual(snapshot.call_count, 2)

    def test_keyboard_interrupt_is_ignored_and_snapshot_runs(self) -> None:
        """Recover from terminal interruption at the same safe loop boundary."""
        windows = SimpleNamespace(sys_msg_win=object(), prune_expired_messages=Mock(), pending_contact_files=Mock())
        with (patch('src.backend.receiver.process_output.os.fdopen', return_value=self.stdin),
              patch('src.backend.receiver.process_output.WindowList', return_value=windows),
              patch('src.backend.receiver.process_output.handle_master_key_management', side_effect=[KeyboardInterrupt, RuntimeError('stop')]),
              patch('src.backend.receiver.process_output.queue_file_transfer_snapshot') as snapshot):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                self.run_output()

        self.assertEqual(snapshot.call_count, 2)


if __name__ == '__main__':
    unittest.main()
