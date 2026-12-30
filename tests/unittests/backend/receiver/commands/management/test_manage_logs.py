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
from queue import Empty, Queue
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import call, Mock, patch

from src.backend.receiver.commands.management.manage_logs import export_logs, remove_message_log, search_logs, show_logs
from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_name import WindowName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import RxQueue
from src.common.statics import RxCommand, WindowType
from src.common.types_custom import BoolExportLog, IntMsgToLoad
from src.common.utils.encoding import int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact, nick_to_profile_pub_key
from tests.utils import group_name_to_group_id


class WindowStore:
    """Resolve known windows and record active-window changes."""

    def __init__(self,
                 window : Any,
                 *,
                 gui    : bool = False
                 ) -> None:
        self.window                = window
        self.gui_message_queue     = object() if gui else None
        self.sys_msg_win           = SimpleNamespace(add_new_system_message=Mock())

        self.message_history_queue: O[Queue[tuple[bytes, int, O[int]]]] = Queue() if gui else None
        self.window_selectors = [window.window_uid] if window is not None else []

        self.has_window_calls : list[WindowUID] = []
        self.selections       : list[WindowUID] = []

    def has_window(self, uid: WindowUID) -> bool:
        """Return whether the fixture owns the requested window."""
        self.has_window_calls.append(uid)
        return self.window is not None and self.window.window_uid == uid

    def get_or_create_window(self, uid: WindowUID) -> Any:
        """Return the fixture window after checking its identity."""
        if self.window is None or self.window.window_uid != uid:
            raise AssertionError(f'Unexpected window UID: {uid}')
        return self.window

    def set_active_rx_window(self, uid: WindowUID) -> None:
        """Record GUI history selection."""
        self.selections.append(uid)


def log_command(header: RxCommand, count: int, uid: WindowUID) -> SerializedCommand:
    """Create a serialized log command with an independent count field."""
    return SerializedCommand(header, int_to_bytes(count) + uid.raw_bytes)


def contact_selection() -> MessageLogSelection:
    """Create a real profile-scoped contact log selection."""
    return MessageLogSelection.for_contact(create_contact())


class TestRemoveMessageLog(unittest.TestCase):
    """Test selector decoding and ephemeral cleanup after persistent removal."""

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_selector_forms_resolve_to_exact_window_uids(self, message_log: Mock) -> None:
        """Resolve profile-contact, profile-group, and unscoped selectors independently."""
        profile = nick_to_profile_pub_key('Work')
        contact = create_contact()
        group_id = GroupID(group_name_to_group_id('Cypherpunks'))
        cases = (
            (profile.public_bytes_raw + contact.onion_pub_key.public_bytes_raw, True,  WindowUID.for_profile_contact(profile, contact.onion_pub_key)),
            (profile.public_bytes_raw + group_id.raw_bytes,                     False, WindowUID.for_profile_group(profile, group_id)),
            (b'old!', False, WindowUID(b'old!')),
        )
        contacts, groups, settings, master_key = object(), object(), object(), object()

        for selector, is_contact, expected_uid in cases:
            with self.subTest(selector=selector):
                message_log.reset_mock()
                message_log.return_value.parse_log_selector.return_value = selector, is_contact
                windows = WindowStore(None)
                command = SerializedCommand(RxCommand.LOG_REMOVE, b'command selector')

                remove_message_log(command,
                                   cast(WindowList, cast(object, windows)),
                                   cast(ContactList, contacts),
                                   cast(GroupList, groups),
                                   cast(Settings, settings),
                                   cast(MasterKey, master_key))

                message_log.assert_called_once_with(master_key, settings)
                message_log.return_value.parse_log_selector.assert_called_once_with(b'command selector')
                message_log.return_value.remove_logs.assert_called_once_with(contacts, groups, selector)
                self.assertEqual(windows.has_window_calls, [expected_uid])

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_persistent_failure_still_clears_active_ephemeral_log(self, message_log: Mock) -> None:
        """Clear visible plaintext even when persistent log removal reports an error."""
        uid      = WindowUID(b'actv')
        window   = SimpleNamespace(window_uid=uid, clear_message_log=Mock(), is_active=True)
        windows  = WindowStore(window)
        command  = SerializedCommand(RxCommand.LOG_REMOVE, b'selector')
        error    = SoftError('No log database available.')

        message_log.return_value.parse_log_selector.return_value = uid.raw_bytes, False
        message_log.return_value.remove_logs.side_effect = error

        with self.assertRaisesRegex(SoftError, error.message):
            remove_message_log(command, cast(WindowList, cast(object, windows)),
                               cast(ContactList, object()),
                               cast(GroupList, object()),
                               cast(Settings, object()),
                               cast(MasterKey, object()))

        window.clear_message_log.assert_called_once_with()

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_gui_cleanup_emits_exact_reset_and_clears_inactive_log(self, message_log: Mock) -> None:
        """Notify the GUI after cleanup and clear an inactive window's message log."""
        uid     = WindowUID(b'know')
        command = SerializedCommand(RxCommand.LOG_REMOVE, b'selector')
        message_log.return_value.parse_log_selector.return_value = uid.raw_bytes, False

        gui_window = SimpleNamespace(window_uid=uid, clear_message_log=Mock(), is_active=True)
        gui_store  = WindowStore(gui_window, gui=True)
        queues     = SimpleNamespace(receiver_screen_resets=Queue())
        remove_message_log(command,
                           cast(WindowList, cast(object, gui_store)),
                           cast(ContactList, object()),
                           cast(GroupList, object()),
                           cast(Settings, object()),
                           cast(MasterKey, object()),
                           cast(RxQueue, cast(object, queues)))

        gui_window.clear_message_log.assert_called_once_with()
        self.assertEqual(queues.receiver_screen_resets.get_nowait(), uid.raw_bytes)

        inactive = SimpleNamespace(window_uid=uid, clear_message_log=Mock(), is_active=False)
        remove_message_log(command, cast(WindowList, cast(object, WindowStore(inactive))),
                           cast(ContactList, object()),
                           cast(GroupList, object()),
                           cast(Settings, object()),
                           cast(MasterKey, object()))
        inactive.clear_message_log.assert_called_once_with()


class TestShowLogs(unittest.TestCase):
    """Test local display and GUI history routing."""

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_gui_routes_exact_window_and_count_without_database_access(self, message_log: Mock) -> None:
        """Forward GUI history requests without opening the persistent log locally."""
        selection = contact_selection()
        window    = SimpleNamespace(window_uid=selection.window_uid, message_log_selection=selection)
        windows   = WindowStore(window, gui=True)

        show_logs(log_command(RxCommand.LOG_DISPLAY, 7, selection.window_uid),
                  cast(WindowList, cast(object, windows)),
                  cast(ContactList, object()),
                  cast(Settings, object()),
                  cast(MasterKey, object()))

        self.assertEqual(windows.selections, [selection.window_uid])
        history_queue = cast(Queue[Any], windows.message_history_queue)
        self.assertEqual(history_queue.get_nowait(), (selection.window_uid.raw_bytes, 7, None))
        message_log.assert_not_called()

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_terminal_accesses_exact_selection_and_count(self, message_log: Mock) -> None:
        """Read the selected persistent log with the requested bounded count."""
        selection = contact_selection()
        window    = SimpleNamespace(window_uid=selection.window_uid, message_log_selection=selection)
        windows   = WindowStore(window)
        contacts, groups, settings, master_key = object(), object(), object(), object()

        show_logs(log_command(RxCommand.LOG_DISPLAY, 9, selection.window_uid),
                  cast(WindowList, cast(object, windows)),
                  cast(ContactList, contacts),
                  cast(Settings, settings),
                  cast(MasterKey, master_key))

        message_log.assert_called_once_with(master_key, settings)
        message_log.return_value.export_logs.assert_called_once_with(contacts, selection, msg_to_load=IntMsgToLoad(9), since=None)

    def test_date_range_selects_a_known_conversation_and_keeps_the_unix_second(self) -> None:
        """Forward the inclusive cutoff and reject incomplete or unknown targets."""
        selection = contact_selection()
        window    = SimpleNamespace(window_uid=selection.window_uid)
        windows   = WindowStore(window, gui=True)
        since     = 1_767_225_600

        calls = (cast(WindowList, cast(object, windows)), cast(ContactList, object()),
                 cast(Settings, object()), cast(MasterKey, object()))
        show_logs(log_command(RxCommand.LOG_DISPLAY_SINCE, since, selection.window_uid), *calls)
        history_queue = cast(Queue[Any], windows.message_history_queue)
        self.assertEqual(history_queue.get_nowait(), (selection.window_uid.raw_bytes, 0, since))

        for data in (b'short', int_to_bytes(since) + b'?', int_to_bytes(since) + bytes(32)):
            with self.subTest(data=data), self.assertRaisesRegex(SoftError, 'Invalid message-history'):
                show_logs(SerializedCommand(RxCommand.LOG_DISPLAY_SINCE, data), *calls)
        self.assertEqual(windows.selections, [selection.window_uid])
        self.assertTrue(history_queue.empty())


class TestSearchLogs(unittest.TestCase):
    """Protect Receiver search routing and malformed-command rejection."""

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_search_routes_full_query_and_history_scope_without_opening_logs(self, message_log: Mock) -> None:
        """Select the exact scoped conversation before publishing one GUI search."""
        contact_uid = contact_selection().window_uid
        group_uid   = WindowUID.for_profile_group(nick_to_profile_pub_key('Work'), GroupID(b'GRP1'))
        query       = '  Straße <tag> & onion 🧅\n' + 'long query ' * 400 + '\t '

        for uid in (contact_uid, group_uid):
            for include_history in (False, True):
                with self.subTest(uid=uid, include_history=include_history):
                    requests: Queue[tuple[bytes, str, bool]] = Queue()
                    queues = cast(RxQueue, cast(object, SimpleNamespace(receiver_message_searches=requests)))
                    windows = Mock(spec=WindowList)
                    command = SerializedCommand(RxCommand.LOG_SEARCH,
                                                uid.raw_bytes + bytes([include_history]) + query.encode())

                    search_logs(command, windows, queues)

                    self.assertEqual(windows.mock_calls,
                                     [call.get_or_create_window(uid),
                                      call.set_active_rx_window(uid)])
                    self.assertEqual(requests.get_nowait(), (uid.raw_bytes, query, include_history))
                    self.assertTrue(requests.empty())
                    message_log.assert_not_called()

    def test_malformed_search_has_no_window_or_queue_side_effects(self) -> None:
        """Reject incomplete scope, invalid history flags, and invalid UTF-8 before routing."""
        uid      = contact_selection().window_uid
        payloads = (b'', uid.raw_bytes[:-1], uid.raw_bytes,
                    uid.raw_bytes + b'\x02needle', uid.raw_bytes + b'\xffneedle',
                    uid.raw_bytes + b'\x00\xff', uid.raw_bytes + b'\x01\xc3')

        for payload in payloads:
            with self.subTest(payload=payload):
                requests: Queue[tuple[bytes, str, bool]] = Queue()
                queues = cast(RxQueue, cast(object, SimpleNamespace(receiver_message_searches=requests)))
                windows = Mock(spec=WindowList)

                with self.assertRaises(SoftError) as raised:
                    search_logs(SerializedCommand(RxCommand.LOG_SEARCH, payload), windows, queues)

                self.assertEqual(raised.exception.message, 'Invalid message-search command.')
                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.assertEqual(windows.mock_calls, [])
                self.assertTrue(requests.empty())


class TestExportLogs(unittest.TestCase):
    """Test authenticated export output and GUI empty-log feedback."""

    def setUp(self) -> None:
        """Create a selected contact window and deterministic command."""
        self.ts        = datetime(2026, 9, 20, 12, 30)
        self.selection = contact_selection()
        self.window    = SimpleNamespace(window_uid            = self.selection.window_uid,
                                         message_log_selection = self.selection,
                                         window_type           = WindowType.CONTACT,
                                         window_name           = WindowName('Alice'))
        self.windows   = WindowStore(self.window)
        self.command   = log_command(RxCommand.LOG_EXPORT, 5, self.selection.window_uid)

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_success_exports_exact_selection_and_reports_completion(self, message_log: Mock) -> None:
        """Export the selected records and display an exact completion message."""
        contacts, groups, settings, master_key = object(), object(), object(), object()

        export_logs(self.command,
                    self.ts,
                    cast(WindowList, cast(object, self.windows)),
                    cast(ContactList, contacts),
                    cast(Settings, settings),
                    cast(MasterKey, master_key))

        message_log.assert_called_once_with(master_key, settings)
        message_log.return_value.export_logs.assert_called_once_with(
            contacts, self.selection,
            msg_to_load=IntMsgToLoad(5), export=BoolExportLog(True))
        self.windows.sys_msg_win.add_new_system_message.assert_called_once_with(
            self.ts, "Exported log file of contact 'Alice'.")

    @patch('src.backend.receiver.commands.management.manage_logs.MessageLog')
    def test_only_empty_log_errors_emit_gui_feedback(self, message_log: Mock) -> None:
        """Identify empty authorized exports without misclassifying unrelated failures."""
        queues = SimpleNamespace(receiver_empty_log_accesses=Queue())
        errors = ('No logged messages for contact \'Alice\'.',
                  'Unable to read the message log database.')

        for error_message in errors:
            with self.subTest(error_message=error_message):
                message_log.return_value.export_logs.side_effect = SoftError(error_message)
                with self.assertRaisesRegex(SoftError, error_message):
                    export_logs(self.command,
                                self.ts,
                                cast(WindowList, cast(object, self.windows)),
                                cast(ContactList, object()),
                                cast(Settings, object()),
                                cast(MasterKey, object()),
                                cast(RxQueue, cast(object, queues)))

                if error_message.startswith('No logged messages for '):
                    self.assertEqual(queues.receiver_empty_log_accesses.get_nowait(),
                                     (self.selection.window_uid.raw_bytes, True))
                else:
                    with self.assertRaises(Empty):
                        queues.receiver_empty_log_accesses.get_nowait()

        self.windows.sys_msg_win.add_new_system_message.assert_not_called()


if __name__ == '__main__':
    unittest.main()
