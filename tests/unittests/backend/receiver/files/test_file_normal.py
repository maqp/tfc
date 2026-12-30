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
import stat
import unittest
import zlib

from contextlib import redirect_stdout
from datetime import datetime
from io import StringIO
from pathlib import Path
from queue import Queue
from types import SimpleNamespace
from typing import cast, Optional as O
from unittest.mock import Mock, call, patch

from src.backend.receiver.files.contact_file_reception import PendingContactFiles
from src.backend.receiver.files.file_normal import cache_or_store_file, discard_unavailable_contact_files, store_file
from src.backend.receiver.messages.file_key_message import process_file_key_message
from src.backend.receiver.process_output import handle_cached_mc_file_datagram
from src.common.crypto.keys.keys_symmetric import MulticastFileKey
from src.common.crypto.pt_ct import MulticastFileCT, MulticastFilePT
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import FileReceptionMode, CryptoVarLength, Origin
from src.common.types_compound import FileBufferDict, FileKeyDict
from src.common.types_custom import BoolContactIsBlocked, BytesAssembledMessage
from src.common.utils.encoding import str_to_padded_bytes
from src.database.db_contacts import ContactList
from src.database.db_settings import Settings
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact
from tests.utils import cd_unit_test, cleanup, TFCTestCase


TS = datetime(2026, 9, 20, 12, 30)


class IsolatedDataDir:
    """Redirect received files into the current per-test directory."""

    RECEIVED_FILES = 'received_files'


class ContactDirectory:
    """Minimal contact lookup service used by the file receiver."""

    def __init__(self, contacts: tuple[Contact, ...]) -> None:
        self.contacts = contacts

    def has_onion_pub_key(self, onion_pub_key: object, profile_pub_key: object) -> bool:
        """Return whether the scoped contact identity exists."""
        return any(c.onion_pub_key == onion_pub_key and c.profile_pub_key == profile_pub_key
                   for c in self.contacts)

    def get_contact_by_pub_key(self, onion_pub_key: object, profile_pub_key: object) -> Contact:
        """Return the contact matching both identity components."""
        return next(c for c in self.contacts
                    if c.onion_pub_key == onion_pub_key and c.profile_pub_key == profile_pub_key)

    def get_contact_by_window_uid(self, window_uid: WindowUID) -> Contact:
        """Return the contact addressed by a profile-scoped window ID."""
        return next(c for c in self.contacts if WindowUID.for_contact(c) == window_uid)


class WindowDirectory:
    """Record contact-window selection while exposing an optional active window."""

    def __init__(self,
                 contact_window : Mock,
                 active_win     : O[Mock] = None
                 ) -> None:
        self.contact_window            = contact_window
        self.active_win                = active_win
        self.sys_msg_win               = Mock()
        self.requests: list[WindowUID] = []

    def get_or_create_window(self, window_uid: WindowUID) -> Mock:
        """Record and return the selected contact window."""
        self.requests.append(window_uid)
        return self.contact_window


class TestNormalFileReception(TFCTestCase):
    """Test ciphertext caching, authentication, and safe file creation."""

    def setUp(self) -> None:
        """Enter an isolated directory and build deterministic real objects."""
        directory = cd_unit_test()
        self.addCleanup(cleanup, directory)
        data_dir = patch('src.backend.receiver.files.contact_file_reception.DataDir', IsolatedDataDir)
        data_dir.start()

        self.addCleanup(data_dir.stop)
        self.contact  = create_contact()
        self.contacts = cast(ContactList, cast(object, ContactDirectory((self.contact,))))
        self.window   = Mock()
        self.windows  = WindowDirectory(self.window)
        self.settings = cast(Settings, cast(object, SimpleNamespace(max_decompress_size_mb=1, traffic_masking=False)))
        self.key      = MulticastFileKey(b'K' * 32)

    def encrypted_file(self,
                       name : str,
                       data : bytes,
                       key  : O[MulticastFileKey] = None,
                       ) -> MulticastFileCT:
        """Create a real authenticated multicast ciphertext."""
        plaintext = str_to_padded_bytes(name) + data
        return (key or self.key).encrypt_and_sign(MulticastFilePT(zlib.compress(plaintext)))

    def datagram(self,
                 file_ct : O[MulticastFileCT] = None,
                 contact : O[Contact]         = None,
                 ) -> DatagramFileMulticast:
        """Create a real Receiver-stage multicast datagram."""
        selected = contact or self.contact
        return DatagramFileMulticast(file_ct or self.encrypted_file('report.txt', b'secret report'),
                                     pub_key_contact = selected.onion_pub_key,
                                     timestamp       = TS,
                                     profile_pub_key = selected.profile_pub_key)

    def test_manual_reception_keeps_files_in_memory_until_the_receiver_decides(self) -> None:
        """Accept exactly one file, discard the rejected one, and ignore repeated decisions."""
        self.contact.file_reception = FileReceptionMode.ACCEPT_MANUALLY
        pending = PendingContactFiles()
        windows = cast(WindowList, cast(object, SimpleNamespace(
            pending_contact_files = pending,
            contact_list         = self.contacts,
            get_or_create_window = self.windows.get_or_create_window,
            sys_msg_win          = self.windows.sys_msg_win,
        )))
        decisions: Queue[tuple[bytes, bool]] = Queue()
        queues = cast(RxQueue, cast(object, SimpleNamespace(receiver_file_decisions=decisions)))
        uid    = WindowUID.for_contact(self.contact)

        for name in ('accepted.txt', 'rejected.txt'):
            file_ct   = self.encrypted_file(name, b'secret contents')
            file_keys = {(uid, file_ct.ct_hash): self.key}
            cache_or_store_file(self.datagram(file_ct), file_keys, {}, self.contacts, windows, self.settings)
            self.assertEqual(file_keys, {})

        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()
        accepted, rejected = pending.notices()
        self.assertEqual((accepted.uid, accepted.file_name, rejected.file_name),
                         (str(uid), 'accepted.txt', 'rejected.txt'))

        decisions.put((rejected.file_id, False))
        pending.apply_decision(queues, windows)
        self.assertEqual(pending.notices(), [accepted])
        self.assertFalse(Path('received_files').exists())

        decisions.put((accepted.file_id, True))
        with (patch('src.backend.receiver.files.contact_file_reception.store_unique',
                    side_effect=OSError('disk unavailable')),
              self.assertRaisesRegex(SoftError, 'Unable to save received file: disk unavailable')):
            pending.apply_decision(queues, windows)
        self.assertEqual(pending.notices(), [accepted])

        for file_id in (accepted.file_id, accepted.file_id, rejected.file_id):
            decisions.put((file_id, True))
            pending.apply_decision(queues, windows)
        self.assertEqual(pending.notices(), [])
        self.assertEqual(Path('received_files/Alice/accepted.txt.0').read_bytes(), b'secret contents')
        self.assertFalse(Path('received_files/Alice/rejected.txt.0').exists())
        self.window.add_new_message.assert_called_once()

    def test_full_approval_queue_consumes_an_authenticated_key_in_either_arrival_order(self) -> None:
        """Consume the matched key when a valid file cannot fit in the approval queue."""
        self.contact.file_reception = FileReceptionMode.ACCEPT_MANUALLY
        pending = PendingContactFiles()
        windows = cast(WindowList, cast(object, SimpleNamespace(
            pending_contact_files = pending,
            sys_msg_win          = self.windows.sys_msg_win,
        )))
        uid     = WindowUID.for_contact(self.contact)
        limits  = SimpleNamespace(PENDING_FILE_COUNT=1, PAYLOAD_BYTES=1024)
        pending.add(TS, uid, 'waiting.txt', b'waiting')
        original = pending.notices()

        with patch('src.backend.receiver.files.contact_file_reception.ReceiverLimits', limits):
            for key_first in (True, False):
                with self.subTest(key_first=key_first):
                    file_ct     = self.encrypted_file('report.txt', b'contents')
                    file_keys   = {(uid, file_ct.ct_hash): self.key}
                    file_buffer : FileBufferDict = {}

                    with self.assertRaisesRegex(SoftError, 'approval queue is full'):
                        if key_first:
                            cache_or_store_file(self.datagram(file_ct), file_keys, file_buffer,
                                                self.contacts, windows, self.settings)
                        else:
                            file_buffer[uid] = (TS, file_ct)
                            handle_cached_mc_file_datagram(self.settings, windows, self.contacts, file_keys, file_buffer)

                    self.assertEqual(file_keys, {})
                    self.assertEqual(file_buffer, {})
                    self.assertEqual(pending.notices(), original)

        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()

    def test_unknown_contact_is_rejected_before_lookup_or_caching(self) -> None:
        """Do not accept storage input from an unrecognized scoped identity."""
        file_keys : FileKeyDict    = {}
        file_buf  : FileBufferDict = {}
        unknown = create_contact('Bob')

        self.assert_se('File from an unknown address.',
                       cache_or_store_file,
                       self.datagram(contact=unknown),
                       file_keys,
                       file_buf,
                       self.contacts, self.windows, self.settings)
        self.assertEqual(file_keys, {})
        self.assertEqual(file_buf, {})
        self.window.add_new_message.assert_not_called()

    def test_contact_policy_rejects_file_without_mutating_caches(self) -> None:
        """Honor contact policy before caching ciphertext or consuming a key."""
        blocked = create_contact()
        blocked.is_blocked = BoolContactIsBlocked(True)

        for contact, reason in (
                (create_contact(file_reception=FileReceptionMode.REJECT_AUTOMATICALLY),
                 'Alert! Discarded file from Alice as file reception for them is disabled.'),
                (blocked, 'Discarded file from blocked contact.')):
            with self.subTest(reason=reason):
                contacts  = cast(ContactList, cast(object, ContactDirectory((contact,))))
                file_ct   = self.encrypted_file('report.txt', b'data')
                dict_key  = (WindowUID.for_contact(contact), file_ct.ct_hash)
                file_keys = {dict_key: self.key}

                file_buf: FileBufferDict = {}

                self.assert_se(reason, cache_or_store_file, self.datagram(file_ct, contact),
                               file_keys, file_buf, contacts, self.windows, self.settings)
                self.assertIn(dict_key, file_keys)
                self.assertEqual(file_buf, {})

    def test_unavailable_contact_files_are_discarded_without_affecting_other_profiles(self) -> None:
        """Remove pending keys and ciphertext from blocked or removed profile-scoped contacts."""
        blocked = create_contact(profile_name='Cypherpunks')
        blocked.is_blocked = BoolContactIsBlocked(True)

        uid         = WindowUID.for_contact(self.contact)
        removed_uid = WindowUID.for_contact(create_contact(profile_name='Personal'))
        blocked_uid = WindowUID.for_contact(blocked)

        file_keys = {(removed_uid, b'A' * CryptoVarLength.BLAKE2_DIGEST): self.key,
                     (uid,         b'B' * CryptoVarLength.BLAKE2_DIGEST): self.key,
                     (removed_uid, b'C' * CryptoVarLength.BLAKE2_DIGEST): self.key,
                     (blocked_uid, b'D' * CryptoVarLength.BLAKE2_DIGEST): self.key}
        file_ct  = self.encrypted_file('report.txt', b'data')
        file_buf = {identity: (TS, file_ct) for identity in (removed_uid, uid, blocked_uid)}

        contacts = Mock()
        contacts.get_contact_by_window_uid.side_effect = {uid: self.contact, blocked_uid: blocked}.__getitem__

        discard_unavailable_contact_files(contacts, file_keys, file_buf)

        self.assertEqual(file_keys, {(uid, b'B' * CryptoVarLength.BLAKE2_DIGEST): self.key})
        self.assertEqual(file_buf, {uid: (TS, file_ct)})
        self.assertEqual(contacts.get_contact_by_window_uid.call_args_list,
                         [call(removed_uid), call(uid), call(removed_uid), call(blocked_uid),
                          call(removed_uid), call(uid), call(blocked_uid)])

    def test_missing_key_caches_ciphertext_under_profile_scoped_window(self) -> None:
        """Keep equal remote identities isolated by their local profile owner."""
        window_list = cast(WindowList, cast(object, self.windows))

        other   = create_contact(profile_name='Cypherpunks')
        contacts = cast(ContactList, cast(object, ContactDirectory((self.contact, other))))
        file_ct  = self.encrypted_file('report.txt', b'data')

        file_buf: FileBufferDict = {}

        cache_or_store_file(self.datagram(file_ct, self.contact), {}, file_buf, contacts, window_list, self.settings)
        cache_or_store_file(self.datagram(file_ct, other),        {}, file_buf, contacts, window_list, self.settings)

        first_uid = WindowUID.for_contact(self.contact)
        other_uid = WindowUID.for_contact(other)
        self.assertNotEqual(first_uid, other_uid)
        self.assertEqual(file_buf, {first_uid: (TS, file_ct), other_uid: (TS, file_ct)})

    def test_caching_file_does_not_print_ciphertext_identity_when_tracing_is_enabled(self) -> None:
        """Keep file caching silent even when legacy file tracing is enabled."""
        file_ct = self.encrypted_file('report.txt', b'data')
        file_buf: FileBufferDict = {}
        output = StringIO()

        with patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}), redirect_stdout(output):
            cache_or_store_file(self.datagram(file_ct), {}, file_buf,
                                self.contacts, cast(WindowList, cast(object, self.windows)), self.settings)

        uid = WindowUID.for_contact(self.contact)
        self.assertEqual(file_buf[uid], (TS, file_ct))
        self.assertEqual(output.getvalue(), '')

    def test_pending_cache_limit_preserves_entries_and_counts_replacement_once(self) -> None:
        """Reject an overflowing ciphertext and allow replacement at the exact byte limit."""
        window_list = cast(WindowList, cast(object, self.windows))

        other     = create_contact(profile_name='Personal')
        file_ct   = self.encrypted_file('report.txt', b'data')
        old_ct    = self.encrypted_file('old.txt', b'old data')
        uid       = WindowUID.for_contact(self.contact)
        other_uid = WindowUID.for_contact(other)

        file_buf = {uid: (TS, old_ct), other_uid: (TS, old_ct)}
        original = file_buf.copy()

        byte_limit = len(old_ct.ct_bytes) + len(file_ct.ct_bytes)

        with patch('src.backend.receiver.files.file_normal.MAX_PENDING_FILE_BYTES', byte_limit - 1):
            with self.assertRaisesRegex(SoftError, 'pending-file cache is full'):
                cache_or_store_file(self.datagram(file_ct), {}, file_buf,
                                    self.contacts, window_list, self.settings)

        self.assertEqual(file_buf, original)
        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()

        with patch('src.backend.receiver.files.file_normal.MAX_PENDING_FILE_BYTES', byte_limit):
            cache_or_store_file(self.datagram(file_ct), {}, file_buf,
                                self.contacts, window_list, self.settings)

        self.assertEqual(file_buf, {uid: (TS, file_ct), other_uid: (TS, old_ct)})

    def test_new_ciphertext_replaces_only_its_own_profile_cached_file(self) -> None:
        """Retain the newest transfer for one sender without dropping the same account's other profile."""
        other = create_contact(profile_name='Personal')
        contacts = cast(ContactList, cast(object, ContactDirectory((self.contact, other))))
        older = self.encrypted_file('old.txt', b'old')
        newer = self.encrypted_file('new.txt', b'new')
        uid, other_uid = WindowUID.for_contact(self.contact), WindowUID.for_contact(other)
        file_buffer = {uid: (TS, older), other_uid: (TS, older)}
        cache_or_store_file(self.datagram(newer), {}, file_buffer,
                            contacts,
                            cast(WindowList, cast(object, self.windows)),
                            self.settings)
        self.assertEqual(file_buffer, {uid: (TS, newer), other_uid: (TS, older)})
        self.window.add_new_message.assert_not_called()
        self.assertFalse(Path('received_files').exists())

    def test_new_stored_file_discards_only_its_own_profile_stale_cached_file(self) -> None:
        """A newer completed transfer supersedes an older waiting ciphertext from the same sender."""
        other = create_contact(profile_name='Personal')
        contacts = cast(ContactList, cast(object, ContactDirectory((self.contact, other))))
        older = self.encrypted_file('old.txt', b'old')
        newer = self.encrypted_file('new.txt', b'new')
        uid, other_uid = WindowUID.for_contact(self.contact), WindowUID.for_contact(other)
        file_buffer = {uid: (TS, older), other_uid: (TS, older)}
        file_keys = {(uid, newer.ct_hash): self.key}
        cache_or_store_file(self.datagram(newer), file_keys, file_buffer,
                            contacts,
                            cast(WindowList, cast(object, self.windows)),
                            self.settings)
        self.assertEqual(Path('received_files/Alice/new.txt.0').read_bytes(), b'new')
        self.assertEqual(file_keys, {})
        self.assertEqual(file_buffer, {other_uid: (TS, older)})

    def test_delayed_key_message_releases_cached_ciphertext_through_output_handler(self) -> None:
        """Join real key delivery and cached-file storage without sleeping or mocking the file processor."""
        window_list = cast(WindowList, cast(object, self.windows))

        contents = b'confidential report'
        file_ct = self.encrypted_file('report.txt', contents)
        file_keys   : FileKeyDict    = {}
        file_buffer : FileBufferDict = {}
        uid = WindowUID.for_contact(self.contact)
        cache_or_store_file(self.datagram(file_ct), file_keys, file_buffer,
                            self.contacts, window_list, self.settings)
        self.assertEqual(file_buffer, {uid: (TS, file_ct)})
        self.assertFalse(Path('received_files').exists())

        key_message = BytesAssembledMessage(base64.b85encode(file_ct.ct_hash + self.key.raw_bytes))
        self.assertEqual(process_file_key_message(key_message, self.contact, Origin.CONTACT, file_keys),
                         self.contact.nick)
        with self.assertRaisesRegex(SoftError, 'Cached file processing complete') as complete:
            handle_cached_mc_file_datagram(self.settings, window_list, self.contacts, file_keys, file_buffer)
        self.assertFalse(complete.exception.output)
        self.assertEqual(Path('received_files/Alice/report.txt.0').read_bytes(), contents)
        self.assertEqual(file_keys, {})
        self.assertEqual(file_buffer, {})
        self.window.add_new_message.assert_called_once()
        self.assertEqual(self.window.add_new_message.call_args.args[0], TS)

    def test_repeated_filenames_and_slash_nickname_preserve_each_received_file(self) -> None:
        """Escape the sender directory and retain distinct deliveries under increasing suffixes."""
        self.contact.nick = Nick('Alice/Bob')
        window_list       = cast(WindowList, cast(object, self.windows))
        uid               = WindowUID.for_contact(self.contact)

        for index, contents in enumerate((b'first', b'second', b'third')):
            file_ct = self.encrypted_file('report.txt', contents)
            key_id  = (uid, file_ct.ct_hash)
            store_file({key_id: self.key}, self.contacts, window_list, self.settings, TS, key_id, file_ct)
            self.assertEqual(Path(f'received_files/Alice-Bob/report.txt.{index}').read_bytes(), contents)
        self.assertEqual([Path(f'received_files/Alice-Bob/report.txt.{index}').read_bytes() for index in range(3)],
                         [b'first', b'second', b'third'])
        self.assertFalse(Path('received_files/Alice').exists())

    def test_matching_key_stores_exact_bytes_consumes_key_and_reports_metadata(self) -> None:
        """Consume the matched key and report the stored file after authentication."""
        contents   = b'confidential\nreport\n'
        file_ct    = self.encrypted_file('report.txt', contents)
        window_uid = WindowUID.for_contact(self.contact)
        dict_key   = (window_uid, file_ct.ct_hash)
        file_keys  = {dict_key: self.key}

        cache_or_store_file(self.datagram(file_ct), file_keys, {},
                            self.contacts,
                            cast(WindowList, cast(object, self.windows)),
                            self.settings)

        saved_path = Path('received_files/Alice/report.txt.0')
        self.assertEqual(saved_path.read_bytes(), contents)
        self.assertEqual(saved_path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), 0)
        self.assertNotIn(dict_key, file_keys)
        self.assertEqual(self.windows.requests, [window_uid])
        self.window.add_new_message.assert_called_once_with(
            TS,
            self.contact,
            Origin.CONTACT, "Stored file from Alice as 'report.txt.0'.",
            event_msg = True,
            file_name = 'report.txt.0',
            file_size = '20.0B',
            file_path = 'received_files/Alice/report.txt.0')

    def test_failed_authentication_preserves_key_and_creates_no_file(self) -> None:
        """Keep a delivery key available when its ciphertext cannot authenticate."""
        file_ct   = self.encrypted_file('report.txt', b'data', MulticastFileKey(b'J' * 32))
        dict_key  = (WindowUID.for_contact(self.contact), file_ct.ct_hash)
        file_keys = {dict_key: self.key}

        self.assert_se('Error: Decryption key for file from Alice was invalid.',
                       cache_or_store_file,
                       self.datagram(file_ct),
                       file_keys, {},
                       self.contacts,
                       self.windows,
                       self.settings)
        self.assertIn(dict_key, file_keys)
        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()

    def test_cached_file_authentication_failure_discards_ciphertext_and_preserves_key(self) -> None:
        """Keep the matched key available after authentication fails in the ciphertext-first path."""
        file_ct     = self.encrypted_file('report.txt', b'data', MulticastFileKey(b'J' * 32))
        uid         = WindowUID.for_contact(self.contact)
        key_id      = (uid, file_ct.ct_hash)
        file_keys   = {key_id: self.key}
        file_buffer = {uid: (TS, file_ct)}
        window_list = cast(WindowList, cast(object, self.windows))

        with self.assertRaisesRegex(SoftError, 'Decryption key for file from Alice was invalid'):
            handle_cached_mc_file_datagram(self.settings, window_list, self.contacts, file_keys, file_buffer)

        self.assertEqual(file_buffer, {})
        self.assertEqual(file_keys, {key_id: self.key})
        self.assertFalse(Path('received_files').exists())

    def test_store_rechecks_reception_policy(self) -> None:
        """Reject a file if policy changed after the ciphertext was cached."""
        contact   = create_contact(file_reception=FileReceptionMode.REJECT_AUTOMATICALLY)
        contacts  = cast(ContactList, cast(object, ContactDirectory((contact,))))
        file_ct   = self.encrypted_file('report.txt', b'data')
        key_id    = (WindowUID.for_contact(contact), file_ct.ct_hash)
        file_keys = {key_id: self.key}

        self.assert_se('Alert! Discarded file from Alice as file reception for them is disabled.',
                       store_file,
                       file_keys,
                       contacts,
                       self.windows,
                       self.settings,
                       TS, key_id, file_ct)
        self.assertEqual(file_keys, {})
        self.assertFalse(Path('received_files').exists())

    def test_store_translates_decompression_and_filename_failures(self) -> None:
        """Reject malformed plaintext before any filesystem or GUI side effect."""
        window_uid = WindowUID.for_contact(self.contact)
        file_ct    = self.encrypted_file('report.txt', b'data')
        key_id     = (window_uid, file_ct.ct_hash)
        file_keys  = {key_id: self.key}
        with patch('src.backend.receiver.files.file_normal.decompress', side_effect=zlib.error):
            self.assert_se('Error: Failed to decompress file from Alice.',
                           store_file,
                           file_keys, self.contacts, self.windows, self.settings, TS, key_id, file_ct)
        self.assertEqual(file_keys, {})

        undecodable = self.key.encrypt_and_sign(MulticastFilePT(zlib.compress(b'\xff' * 1024 + b'data')))
        key_id      = (window_uid, undecodable.ct_hash)
        self.assert_se('Error: Name of file from Alice had an invalid encoding.',
                       store_file,
                       {key_id: self.key}, self.contacts, self.windows, self.settings, TS, key_id, undecodable)

        for name in ('', 'bad/name', 'bad\nname'):
            with self.subTest(name=repr(name)):
                file_ct = self.encrypted_file(name, b'data')
                key_id  = (window_uid, file_ct.ct_hash)
                self.assert_se('Error: Name of file from Alice was invalid.',
                               store_file,
                               {key_id: self.key}, self.contacts, self.windows, self.settings, TS, key_id, file_ct)

        self.assertFalse(Path('received_files').exists())
        self.window.add_new_message.assert_not_called()

    def test_traffic_masking_reports_to_active_window_and_preserves_existing_file(self) -> None:
        """Use the active window and a unique name without overwriting prior data."""
        Path('received_files/Alice').mkdir(parents=True)
        Path('received_files/Alice/report.txt').write_bytes(b'original')
        active   = Mock()
        windows  = WindowDirectory(self.window, active)
        settings = cast(Settings, cast(object, SimpleNamespace(max_decompress_size_mb=1, traffic_masking=True)))
        file_ct  = self.encrypted_file('report.txt', b'new')
        key_id   = (WindowUID.for_contact(self.contact), file_ct.ct_hash)

        store_file({key_id: self.key}, self.contacts, cast(WindowList, cast(object, windows)), settings, TS, key_id, file_ct)

        self.assertEqual(Path('received_files/Alice/report.txt').read_bytes(), b'original')

        saved_path = Path('received_files/Alice/report.txt.0')
        self.assertEqual(saved_path.read_bytes(), b'new')
        self.assertEqual(saved_path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), 0)
        self.assertEqual(windows.requests, [])
        self.window.add_new_message.assert_not_called()

        active.add_new_message.assert_called_once_with(
            TS,
            self.contact,
            Origin.CONTACT,
            "Stored file from Alice as 'report.txt.0'.",
            event_msg = True,
            file_name = 'report.txt.0',
            file_size = '3.0B',
            file_path = 'received_files/Alice/report.txt.0')


if __name__ == '__main__':
    unittest.main()
