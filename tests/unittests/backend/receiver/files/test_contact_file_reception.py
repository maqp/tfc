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
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.receiver.files.contact_file_reception import PendingContactFiles, receive_contact_file
from src.common.entities.nick import Nick
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import DataDir, FileReceptionMode, Origin
from src.common.types_custom import BoolContactIsBlocked
from src.database.db_contacts import ContactList
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact


TIMESTAMP = datetime(2026, 12, 27, 12)


class TestContactFileReception(unittest.TestCase):
    """Cover pending file retention, limits, and authorization on Receiver."""

    def setUp(self) -> None:
        """Create a profile-scoped file sender and a local decision queue."""
        self.alice     = create_contact(file_reception=FileReceptionMode.ACCEPT_MANUALLY)
        self.work      = WindowUID.for_contact(self.alice)
        self.roster    = Mock(spec=ContactList)
        self.system    = Mock()
        self.pending   = PendingContactFiles()
        self.window    = Mock()
        self.active    = Mock()
        self.decisions : Queue[tuple[bytes, bool]] = Queue()

        scope = SimpleNamespace(contact_list          = self.roster,
                                sys_msg_win           = self.system,
                                get_or_create_window  = self.window,
                                active_win            = self.active,
                                pending_contact_files = self.pending)
        self.windows = cast(WindowList, cast(object, scope))
        self.queues  = cast(RxQueue, cast(object, SimpleNamespace(receiver_file_decisions=self.decisions)))
        self.roster.get_contact_by_window_uid.return_value = self.alice

    def test_pending_limits_reject_new_files_and_preserve_existing_choices(self) -> None:
        """Bound both file bytes and the number of pending requests."""
        limits = SimpleNamespace(PENDING_FILE_COUNT=2, PAYLOAD_BYTES=4)
        with patch('src.backend.receiver.files.contact_file_reception.ReceiverLimits', limits):
            for name, data in (('first', b'123'), ('fits', b'4')):
                receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, name, data,
                                     self.windows, use_active_window=False)

            with self.assertRaisesRegex(SoftError, 'approval queue is full'):
                receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'empty', b'',
                                     self.windows, use_active_window=False)

            self.decisions.put((self.pending.notices()[1].file_id, False))
            self.pending.apply_decision(self.queues, self.windows)
            with self.assertRaisesRegex(SoftError, 'approval queue is full'):
                self.pending.add(TIMESTAMP, self.work, 'too large', b'12')

        self.assertEqual([file.file_name for file in self.pending.notices()], ['first'])
        self.system.add_new_system_message.assert_called_once()
        self.window.assert_not_called()

    def test_pending_files_are_discarded_when_a_contact_becomes_unavailable(self) -> None:
        """Retain requests for the same address only in profiles that still allow them."""
        family = create_contact(profile_name='Family', file_reception=FileReceptionMode.ACCEPT_MANUALLY)
        home   = WindowUID.for_contact(family)
        self.roster.get_contact_by_window_uid.side_effect = {self.work: self.alice, home: family}.__getitem__

        for uid in (self.work, home):
            self.pending.add(TIMESTAMP, uid, 'report.txt', b'contents')

        self.alice.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY
        self.pending.discard_unavailable(self.roster)
        self.assertEqual([file.uid for file in self.pending.notices()], [str(home)])

        family.is_blocked = BoolContactIsBlocked(True)
        self.pending.discard_unavailable(self.roster)
        self.assertEqual(self.pending.notices(), [])

    def test_accept_checks_that_the_contact_still_exists(self) -> None:
        """Discard the bytes if the contact was removed before its approval arrived."""
        self.pending.apply_decision(self.queues, self.windows)
        self.pending.add(TIMESTAMP, self.work, 'report.txt', b'contents')
        self.roster.get_contact_by_window_uid.side_effect = KeyError(self.work)

        notice, = self.pending.notices()
        self.decisions.put((notice.file_id, True))
        self.pending.apply_decision(self.queues, self.windows)

        self.assertEqual(self.pending.notices(), [])
        self.window.assert_not_called()

    def test_clear_discards_files_and_queued_decisions(self) -> None:
        """Clear pending approvals and ignore decisions received after clearing."""
        self.pending.add(TIMESTAMP, self.work, 'report.txt', b'contents')
        notice, = self.pending.notices()
        self.decisions.put((notice.file_id, True))
        self.decisions.put((notice.file_id, False))

        self.pending.clear(self.queues)

        self.assertEqual(self.pending.notices(), [])
        self.assertTrue(self.decisions.empty())

        self.decisions.put((notice.file_id, True))
        self.pending.apply_decision(self.queues, self.windows)
        self.roster.get_contact_by_window_uid.assert_not_called()
        self.window.assert_not_called()

    def test_failed_approval_can_be_retried(self) -> None:
        """Report a save failure and keep the pending file until a retry succeeds."""
        self.pending.add(TIMESTAMP, self.work, 'report.txt', b'contents')
        notice,  = self.pending.notices()
        window   = self.window.return_value
        file_dir = f'{DataDir.RECEIVED_FILES}/{self.alice.nick.sender_dir_name}'

        with patch('src.backend.receiver.files.contact_file_reception.store_unique',
                   side_effect=[OSError('disk full'), 'report.txt']) as store:
            self.decisions.put((notice.file_id, True))
            with self.assertRaisesRegex(SoftError, 'Unable to save received file: disk full'):
                self.pending.apply_decision(self.queues, self.windows)

            self.assertEqual(self.pending.notices(), [notice])
            self.system.add_new_system_message.assert_called_once()
            self.assertEqual(self.system.add_new_system_message.call_args.args[1],
                             'Unable to save received file: disk full')
            window.add_new_message.assert_not_called()

            self.decisions.put((notice.file_id, True))
            self.pending.apply_decision(self.queues, self.windows)

        self.assertEqual(self.pending.notices(), [])
        self.assertEqual(store.call_count, 2)
        store.assert_called_with(file_dir=file_dir, file_name='report.txt', file_data=b'contents', atomic=True)
        self.window.assert_called_with(self.work)
        window.add_new_message.assert_called_once_with(TIMESTAMP,
                                                      self.alice,
                                                      Origin.CONTACT,
                                                      "Stored file from Alice as 'report.txt'.",
                                                      event_msg = True,
                                                      file_name = 'report.txt',
                                                      file_size = notice.size,
                                                      file_path = f'{file_dir}/report.txt')

    def test_automatic_reception_reports_saved_file_in_sender_window(self) -> None:
        """Use the sender's conversation when active-window delivery is disabled."""
        self.alice.file_reception = FileReceptionMode.ACCEPT_AUTOMATICALLY
        file_dir = f'{DataDir.RECEIVED_FILES}/{self.alice.nick.sender_dir_name}'

        with patch('src.backend.receiver.files.contact_file_reception.store_unique', return_value='report.1.txt'):
            receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'contents',
                                 self.windows, use_active_window=False)

        self.assertEqual(self.pending.notices(), [])
        self.window.assert_called_once_with(self.work)
        self.active.add_new_message.assert_not_called()
        window = self.window.return_value
        window.add_new_message.assert_called_once_with(TIMESTAMP,
                                                      self.alice,
                                                      Origin.CONTACT,
                                                      "Stored file from Alice as 'report.1.txt'.",
                                                      event_msg = True,
                                                      file_name = 'report.1.txt',
                                                      file_size = '8.0B',
                                                      file_path = f'{file_dir}/report.1.txt')

    def test_dot_nicknames_save_files_inside_received_root(self) -> None:
        """Create a safe sender directory for either dot nickname."""
        self.alice.file_reception = FileReceptionMode.ACCEPT_AUTOMATICALLY
        window = self.window.return_value

        for nickname in ('.', '..'):
            for existing_root in (False, True):
                with (self.subTest(nickname=nickname, existing_root=existing_root),
                      TemporaryDirectory() as directory):
                    parent = Path(directory)
                    root   = parent / 'received'
                    if existing_root:
                        root.mkdir()
                    self.alice.nick = Nick(nickname)
                    window.reset_mock()

                    with patch('src.backend.receiver.files.contact_file_reception.DataDir',
                               SimpleNamespace(RECEIVED_FILES=root)):
                        receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'contents',
                                             self.windows, use_active_window=False)

                    expected = root / f'_{nickname}' / 'report.txt.0'
                    self.assertEqual(list(parent.iterdir()), [root])
                    self.assertEqual(list(root.rglob('report.txt.0')), [expected])
                    self.assertEqual(expected.read_bytes(), b'contents')
                    window.add_new_message.assert_called_once()
                    self.assertEqual(window.add_new_message.call_args.kwargs['file_path'], str(expected))

    def test_approval_uses_current_nickname_after_rename(self) -> None:
        """Keep older files in place and save approved files under the current nickname."""
        with TemporaryDirectory() as directory:
            root = Path(directory) / 'received'
            with patch('src.backend.receiver.files.contact_file_reception.DataDir',
                       SimpleNamespace(RECEIVED_FILES=root)):
                self.alice.file_reception = FileReceptionMode.ACCEPT_AUTOMATICALLY
                receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'first',
                                     self.windows, use_active_window=False)

                self.alice.file_reception = FileReceptionMode.ACCEPT_MANUALLY
                receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'second',
                                     self.windows, use_active_window=False)
                self.alice.nick = Nick('..')
                notice, = self.pending.notices()
                self.decisions.put((notice.file_id, True))
                self.pending.apply_decision(self.queues, self.windows)

            self.assertEqual((root / 'Alice' / 'report.txt.0').read_bytes(), b'first')
            self.assertEqual((root / '_..' / 'report.txt.0').read_bytes(), b'second')
            self.assertEqual(self.pending.notices(), [])

    def test_storage_rejects_directory_names_that_are_not_direct_children(self) -> None:
        """Check the storage boundary before passing a sender directory to the writer."""
        self.alice.file_reception = FileReceptionMode.ACCEPT_AUTOMATICALLY

        for name in ('', '.', '..', 'nested/child', '/absolute'):
            with (self.subTest(name=name),
                  patch.object(Nick, 'sender_dir_name', name),
                  patch('src.backend.receiver.files.contact_file_reception.store_unique') as store,
                  self.assertRaisesRegex(SoftError, 'Invalid received-file directory name')):
                receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'contents',
                                     self.windows, use_active_window=False)

            store.assert_not_called()
        self.window.return_value.add_new_message.assert_not_called()

    def test_automatic_reception_refuses_symlinked_directories(self) -> None:
        """Report a storage failure if either received directory is a symlink."""
        self.alice.file_reception = FileReceptionMode.ACCEPT_AUTOMATICALLY

        for symlink_is_root in (False, True):
            with (self.subTest(symlink_is_root=symlink_is_root), TemporaryDirectory() as directory):
                parent = Path(directory)
                root   = parent / 'received'
                target = parent / 'other'
                target.mkdir()
                if symlink_is_root:
                    link = root
                else:
                    root.mkdir()
                    link = root / 'Alice'
                link.symlink_to(target, target_is_directory=True)
                self.system.reset_mock()

                with (patch('src.backend.receiver.files.contact_file_reception.DataDir',
                            SimpleNamespace(RECEIVED_FILES=root)),
                      self.assertRaisesRegex(SoftError, 'Unable to save received file')):
                    receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'contents',
                                         self.windows, use_active_window=False)

                self.assertEqual(list(target.iterdir()), [])
                self.system.add_new_system_message.assert_called_once()
        self.window.return_value.add_new_message.assert_not_called()

    def test_local_masked_transfer_reports_saved_file_in_active_window(self) -> None:
        """Store a locally sent copy immediately and report it in the active conversation."""
        self.alice.file_reception = FileReceptionMode.REJECT_AUTOMATICALLY

        with patch('src.backend.receiver.files.contact_file_reception.store_unique', return_value='report.txt'):
            receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'contents',
                                 self.windows, use_active_window=True, masked_transfer=True, origin=Origin.USER)

        self.assertEqual(self.pending.notices(), [])
        self.window.assert_not_called()
        self.active.add_new_message.assert_called_once()
        self.assertEqual(self.active.add_new_message.call_args.args[3], "Stored file from Alice into 'report.txt'.")

    def test_contact_reception_rejects_a_file_after_policy_changes(self) -> None:
        """Drop a completed file when its sender is blocked or configured to reject."""
        for mode, blocked in ((FileReceptionMode.REJECT_AUTOMATICALLY, False),
                              (FileReceptionMode.ACCEPT_AUTOMATICALLY, True)):
            with self.subTest(mode=mode, blocked=blocked):
                self.alice.file_reception = mode
                self.alice.is_blocked      = BoolContactIsBlocked(blocked)
                receive_contact_file(TIMESTAMP, self.alice, self.alice.nick, 'report.txt', b'contents',
                                     self.windows, use_active_window=False)

        self.assertEqual(self.pending.notices(), [])
        self.window.assert_not_called()
