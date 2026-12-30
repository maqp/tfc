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
from multiprocessing import Process
from queue import Queue
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.manage_logs import (
    LogAccessDisplay, LoggedMessage, MessageHistoryDisplay, MessageLogBackend,
)
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.statics import LogWriterMgmt, RxCommand
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.db_settings import Settings
from tests.factories import create_contact, nick_to_profile_pub_key


def group() -> Group:
    """Create one real profile-scoped group."""
    profile = nick_to_profile_pub_key('Work')
    return Group(GroupName('Cypherpunks'),
                 GroupID(b'GRP1'),
                 BoolLogMessages(True),
                 BoolShowNotifications(True),
                 [],
                 cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))),
                 Mock(),
                 profile)


class Backend(MessageLogBackend):
    """Compose log management with an explicit selected window."""

    settings      : Any
    queues        : Any
    contact_list  : Any
    group_list    : Any
    master_key    : Any
    window        : Any
    onion_service : Any

    def __init__(self, selection: MessageLogSelection) -> None:
        """Initialize the selected conversation and recipient-selection records."""
        self.settings      = SimpleNamespace(traffic_masking=False)
        self.queues        = object()
        self.contact_list  = object()
        self.group_list    = object()
        self.master_key    = object()
        self.process_list  = []
        self.window        = SimpleNamespace(message_log_selection=selection)
        self.onion_service = SimpleNamespace(profiles=SimpleNamespace(active_profile_pub_key=nick_to_profile_pub_key('Work')))
        self.matches       = True

        self.selections : list[tuple[str | GroupID, O[bool]]] = []
        self.groups     : dict[str, Group]                    = {}

    def _window_matches_recipient(self, recipient: str | GroupID) -> bool:
        """Return whether the requested recipient is already selected."""
        return self.matches

    def _select_recipient(self, recipient: str | GroupID, *, queue_receiver: O[bool] = None) -> None:
        """Record the requested recipient and Receiver selection policy."""
        self.selections.append((recipient, queue_receiver))

    def _resolve_group_selector(self, selector: str) -> O[Group]:
        """Resolve one registered group by its selector."""
        return self.groups.get(selector)


class TestLogAccess(unittest.TestCase):
    """Test Receiver commands and presentation-neutral results."""

    def setUp(self) -> None:
        """Create one selected contact history."""
        self.contact   = create_contact()
        self.selection = MessageLogSelection.for_contact(self.contact)
        self.backend   = Backend(self.selection)

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    @patch.object(MessageLogBackend, '_load_local_message_history')
    def test_display_selects_recipient_and_returns_messages(self, load_history: Mock, queue_command: Mock) -> None:
        """Select a different target and request the exact bounded local and Receiver history."""
        row = MessageHistoryDisplay(datetime(2026, 1, 1), 'Alice', 'hello', False)
        load_history.return_value = (row,)
        self.backend.matches = False

        result = self.backend.access_message_log('Alice', 25, False)
        self.assertEqual(result, LogAccessDisplay('', 'Message history loaded', (row,), True))
        self.assertEqual(self.backend.selections, [('Alice', None)])

        command = queue_command.call_args.args[2]
        self.assertIsInstance(command, SerializedCommand)
        self.assertEqual(command.raw_bytes[:2], RxCommand.LOG_DISPLAY)
        self.assertEqual(command.command_bytes[8:], self.selection.window_uid.raw_bytes)

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    @patch.object(MessageLogBackend, '_load_local_message_history', return_value=())
    def test_date_range_uses_the_same_unix_second_on_both_programs(self, load_history: Mock, queue_command: Mock) -> None:
        """Send the inclusive cutoff in its own encrypted command."""
        since = 1_767_225_600
        self.backend.access_message_log('Alice', 0, False, since=since)
        load_history.assert_called_once_with(self.selection, 0, since=since)
        command = queue_command.call_args.args[2]
        self.assertEqual(command.raw_bytes, RxCommand.LOG_DISPLAY_SINCE
                         + since.to_bytes(8) + self.selection.window_uid.raw_bytes)

        with self.assertRaisesRegex(SoftError, 'Invalid start time'):
            self.backend.access_message_log('Alice', 0, True, since=since)
        queue_command.assert_called_once()

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    @patch.object(MessageLogBackend, '_access_local_message_log', return_value='saved.txt')
    def test_export_returns_captured_output(self, access_local: Mock, queue_command: Mock) -> None:
        """Report successful export while preserving the target type and name."""
        result = self.backend.access_message_log('Alice', 10, True)
        self.assertEqual(result.output, 'saved.txt')
        self.assertEqual(result.message, "Exported log file of contact 'Alice'.")
        self.assertTrue(result.messages_found)
        self.assertEqual(queue_command.call_args.args[2].raw_bytes[:2], RxCommand.LOG_EXPORT)

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    @patch.object(MessageLogBackend, '_access_local_message_log',
                  side_effect=RuntimeError("No logged messages for contact 'Alice'."))
    def test_empty_export_returns_explicit_absence(self, access_local: Mock, queue_command: Mock) -> None:
        """Translate only the expected empty-history error into a GUI result."""
        result = self.backend.access_message_log('Alice', 10, True)
        self.assertEqual(result.message, 'No message logs were found.')
        self.assertFalse(result.messages_found)

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    @patch.object(MessageLogBackend, '_access_local_message_log', side_effect=RuntimeError('database corrupt'))
    def test_export_raises_other_log_errors(self, access_local: Mock, queue_command: Mock) -> None:
        """Do not disguise storage failures as an empty conversation."""
        with self.assertRaisesRegex(RuntimeError, 'database corrupt'):
            self.backend.access_message_log('Alice', 10, True)


class TestMessageSearch(unittest.TestCase):
    """Check full-query commands and selection of the matching conversation."""

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_active_contact_and_group_queue_exact_query_and_history_flag(self, queue_command: Mock) -> None:
        """Preserve Unicode, whitespace, empty queries, and queries larger than one packet."""
        selections = (MessageLogSelection.for_contact(create_contact()), MessageLogSelection.for_group(group()))
        queries    = ('', '  Straße <tag> & onion 🧅\n' + 'long query ' * 400 + '\t ')

        for selection in selections:
            for query in queries:
                for include_history in (False, True):
                    with self.subTest(uid=selection.window_uid, query_length=len(query), include_history=include_history):
                        queue_command.reset_mock()
                        backend = Backend(selection)

                        backend.search_messages('selected conversation', query, include_history=include_history)

                        expected = SerializedCommand(RxCommand.LOG_SEARCH,
                                                     selection.window_uid.raw_bytes + bytes([include_history]) + query.encode())
                        queue_command.assert_called_once_with(backend.settings, backend.queues, expected)
                        self.assertEqual(backend.selections, [])

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_selects_new_recipient_before_encoding_its_window_uid(self, queue_command: Mock) -> None:
        """Use the newly selected group rather than the previously active contact."""
        backend   = Backend(MessageLogSelection.for_contact(create_contact()))
        selection = MessageLogSelection.for_group(group())

        backend.matches = False

        def select_recipient(recipient: str) -> None:
            """Apply the target selection through the recipient selector."""
            self.assertEqual(recipient, 'Cypherpunks')
            queue_command.assert_not_called()
            backend.window.message_log_selection = selection

        with patch.object(backend, '_select_recipient', side_effect=select_recipient) as select:
            backend.search_messages('Cypherpunks', 'exact query', include_history=False)
            select.assert_called_once_with('Cypherpunks')

        expected = SerializedCommand(RxCommand.LOG_SEARCH, selection.window_uid.raw_bytes + b'\x00exact query')
        queue_command.assert_called_once_with(backend.settings, backend.queues, expected)

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_failed_selection_never_queues_a_search_for_the_previous_conversation(self, queue_command: Mock) -> None:
        """Raise the selection error before queuing a search."""
        backend = Backend(MessageLogSelection.for_contact(create_contact()))
        backend.matches = False
        error = RuntimeError('Unknown conversation.')

        with patch.object(backend, '_select_recipient', side_effect=error):
            with self.assertRaises(RuntimeError) as raised:
                backend.search_messages('unknown', 'needle', include_history=True)

        self.assertIs(raised.exception, error)
        queue_command.assert_not_called()


class TestLocalLogBoundary(unittest.TestCase):
    """Test database export results and failure translation."""

    def setUp(self) -> None:
        """Create a system-message log selection."""
        self.backend   = Backend(MessageLogSelection.for_system_messages())
        self.selection = self.backend.window.message_log_selection

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    def test_access_returns_export_path(self, message_log: Mock) -> None:
        """Return the database export path while passing typed access arguments."""
        message_log.return_value.export_logs.return_value = '/tmp/exported-log'
        output = self.backend._access_local_message_log(self.selection, 5, True)  # noqa: SLF001
        self.assertEqual(output, '/tmp/exported-log')

        args = message_log.return_value.export_logs.call_args.args
        self.assertEqual(int(args[2]), 5)
        self.assertTrue(message_log.return_value.export_logs.call_args.kwargs['export'])

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    def test_access_and_collection_translate_soft_errors(self, message_log: Mock) -> None:
        """Expose database errors without their terminal-only exception type."""
        message_log.return_value.export_logs.side_effect = SoftError('access failed', output=False)
        with self.assertRaisesRegex(RuntimeError, 'access failed'):
            self.backend._access_local_message_log(self.selection, 1, False)  # noqa: SLF001
        message_log.return_value.collect_logs.side_effect = SoftError('collect failed', output=False)
        with self.assertRaisesRegex(RuntimeError, 'collect failed'):
            self.backend.load_local_message_history_from(message_log.return_value, self.selection, 1)

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    def test_default_loader_constructs_database_and_converts_rows(self, message_log: Mock) -> None:
        """Create the configured database boundary and return typed rows."""
        stored = SimpleNamespace(timestamp=datetime(2026, 1, 1), msg_content='notice',
                                 is_system_message=True, is_whispered=False)
        message_log.return_value.collect_logs.return_value = ({1: stored}, None)
        rows = self.backend._load_local_message_history(self.selection, 3)  # noqa: SLF001
        self.assertEqual(rows[0].sender, 'System')
        message_log.assert_called_once_with(self.backend.master_key, self.backend.settings)


class TestMessageHistoryProjection(unittest.TestCase):
    """Test exact sender and flag projection for stored rows."""

    def test_projects_system_event_user_contact_and_whisper_rows(self) -> None:
        """Distinguish trusted row roles without leaking terminal formatting."""
        timestamp = datetime(2026, 2, 3, 4, 5)
        contact    = SimpleNamespace(nick=SimpleNamespace(value='Alice'))
        cases: list[tuple[SimpleNamespace, tuple[str, bool, bool, bool]]] = [
            (SimpleNamespace(timestamp=timestamp, msg_content='system',   is_system_message=True,  is_whispered=True),                                                           ('System',        True,  False, False)),
            (SimpleNamespace(timestamp=timestamp, msg_content='event',    is_system_message=False, is_whispered=True,  is_event_msg=True,  is_from_user=False, contact=contact, delete_at=0, message_id=b'', revisions=()), ('Event',         False, True,  False)),
            (SimpleNamespace(timestamp=timestamp, msg_content='sent',     is_system_message=False, is_whispered=True,  is_event_msg=False, is_from_user=True, contact=contact, delete_at=0, message_id=b'', revisions=()),  ('You (whisper)', False, False, True )),
            (SimpleNamespace(timestamp=timestamp, msg_content='received', is_system_message=False, is_whispered=False, is_event_msg=False, is_from_user=False, contact=contact, delete_at=0, message_id=b'', revisions=()), ('Alice',         False, False, False)),
        ]
        for message, expected in cases:
            with self.subTest(content=message.msg_content):
                row = MessageLogBackend._message_history_display(cast(LoggedMessage, cast(object, message)))  # noqa: SLF001
                self.assertEqual((row.sender, row.system, row.event, row.is_from_user), expected)
                self.assertEqual(row.content, message.msg_content)
                self.assertEqual(row.whisper, bool(message.is_whispered))

    def test_abstract_composition_hooks_raise(self) -> None:
        """Require the concrete application backend to provide recipient selection."""
        backend = MessageLogBackend()
        with self.assertRaises(NotImplementedError):
            backend._window_matches_recipient('Alice')  # noqa: SLF001
        with self.assertRaises(NotImplementedError):
            backend._select_recipient('Alice')  # noqa: SLF001


class TestLogRemoval(unittest.TestCase):
    """Test selector resolution and local/Receiver removal."""

    def setUp(self) -> None:
        """Create a contact-bound removal backend."""
        self.contact              = create_contact()
        self.backend              = Backend(MessageLogSelection.for_contact(self.contact))
        self.backend.contact_list = SimpleNamespace(get_list_of_contacts=lambda: [self.contact])
        self.backend.queues       = SimpleNamespace(log_writer_mgmt=Queue(), log_writer_ack=Queue())

    def test_resolves_contact_group_and_rejects_bad_selectors(self) -> None:
        """Keep contact and group history bound to the owning local profile."""
        expected_contact = (self.contact.profile_pub_key.public_bytes_raw
                            + self.contact.onion_pub_key.public_bytes_raw)
        self.assertEqual(self.backend._resolve_log_remove_selector('Alice'), expected_contact)  # noqa: SLF001

        item = group()
        self.backend.groups['Cypherpunks'] = item
        expected_group = item.profile_pub_key.public_bytes_raw + item.group_id.raw_bytes
        self.assertEqual(self.backend._resolve_log_remove_selector('Cypherpunks'), expected_group)  # noqa: SLF001
        self.backend.group_list = SimpleNamespace(get_group_by_id={item.group_id: item}.__getitem__)
        self.assertEqual(self.backend._resolve_log_remove_selector(item.group_id), expected_group)  # noqa: SLF001

        for selector, message in [('', 'No contact or group specified'), ('unknown', 'Invalid contact or group')]:
            with self.subTest(selector=selector), self.assertRaisesRegex(RuntimeError, message):
                self.backend._resolve_log_remove_selector(selector)  # noqa: SLF001

    def test_preserves_ambiguous_contact_prefix_error(self) -> None:
        """Do not reinterpret an ambiguous account prefix as an invalid group."""
        profile = self.contact.profile_pub_key

        contacts = [SimpleNamespace(nick=SimpleNamespace(value='Alice'), onion_address='same-one', profile_pub_key=profile),
                    SimpleNamespace(nick=SimpleNamespace(value='Bob'),   onion_address='same-two', profile_pub_key=profile)]
        self.backend.contact_list = SimpleNamespace(get_list_of_contacts=lambda: contacts)
        with self.assertRaisesRegex(RuntimeError, 'matches multiple contacts'):
            self.backend._resolve_log_remove_selector('same')  # noqa: SLF001

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_removes_logs_and_returns_database_result(self, queue_command: Mock, message_log: Mock) -> None:
        """Queue the exact selector before applying local removal."""
        self.assertEqual(self.backend.remove_message_log('Alice'), 'Log entries removed.')
        selector = (self.contact.profile_pub_key.public_bytes_raw
                    + self.contact.onion_pub_key.public_bytes_raw)
        command = queue_command.call_args.args[2]
        self.assertEqual(command.raw_bytes[:2], RxCommand.LOG_REMOVE)
        self.assertEqual(command.command_bytes, selector)
        message_log.return_value.remove_logs.assert_called_once_with(
            self.backend.contact_list, self.backend.group_list, selector)

        message_log.return_value.remove_logs.side_effect = SoftError('Nothing to remove.', output=False)
        self.assertEqual(self.backend.remove_message_log('Alice'), 'Nothing to remove.')

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_running_writer_is_paused_before_removal_and_resumed_after(self,
                                                                     queue_command: Mock,
                                                                     message_log: Mock,
                                                                     ) -> None:
        """Wait for the live writer's acknowledgement before rewriting its database."""
        writer = Mock(spec=Process, name='writer')
        writer.name = 'log_writer'
        writer.is_alive.return_value = True
        self.backend.process_list = [writer]
        self.backend.queues.log_writer_ack.put(LogWriterMgmt.RELEASE_WAIT)

        selector = (self.contact.profile_pub_key.public_bytes_raw
                    + self.contact.onion_pub_key.public_bytes_raw)

        def remove_logs(contact_list: object, group_list: object, selector_bytes: bytes) -> None:
            """Verify that removal starts only after the writer has stopped."""
            self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.WAIT_FOR_SYNC,))
            self.assertTrue(self.backend.queues.log_writer_ack.empty())
            self.assertTrue(self.backend.queues.log_writer_mgmt.empty())
            queue_command.assert_called_once_with(self.backend.settings, self.backend.queues,
                                                  SerializedCommand(RxCommand.LOG_REMOVE, selector))
            self.assertIs(contact_list, self.backend.contact_list)
            self.assertIs(group_list, self.backend.group_list)
            self.assertEqual(selector_bytes, selector)

        message_log.return_value.remove_logs.side_effect = remove_logs
        self.assertEqual(self.backend.remove_message_log('Alice'), 'Log entries removed.')
        message_log.return_value.remove_logs.assert_called_once()
        self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.RELEASE_WAIT,))
        self.assertTrue(self.backend.queues.log_writer_mgmt.empty())

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_running_writer_is_resumed_when_database_access_fails(self,
                                                                queue_command: Mock,
                                                                message_log: Mock,
                                                                ) -> None:
        """Release the writer after database-open, rewrite, and empty-history failures."""
        writer = Mock(spec=Process, name='writer')
        writer.name = 'log_writer'
        writer.is_alive.return_value = True
        self.backend.process_list = [writer]

        cases = (('open',   OSError('cannot open log')),
                 ('remove', OSError('cannot rewrite log')),
                 ('remove', SoftError('Nothing to remove.', output=False)))
        for operation, error in cases:
            with self.subTest(operation=operation, error=type(error).__name__):
                message_log.side_effect = None
                message_log.return_value.remove_logs.side_effect = None
                self.backend.queues.log_writer_ack.put(LogWriterMgmt.RELEASE_WAIT)

                def fail_database_access(*_args: object) -> None:
                    """Fail only after the writer's pause has been acknowledged."""
                    self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.WAIT_FOR_SYNC,))
                    self.assertTrue(self.backend.queues.log_writer_ack.empty())
                    self.assertTrue(self.backend.queues.log_writer_mgmt.empty())
                    raise error

                if operation == 'open':
                    message_log.side_effect = fail_database_access
                else:
                    message_log.return_value.remove_logs.side_effect = fail_database_access

                if isinstance(error, SoftError):
                    self.assertEqual(self.backend.remove_message_log('Alice'), error.message)
                else:
                    with self.assertRaises(OSError) as raised:
                        self.backend.remove_message_log('Alice')
                    self.assertIs(raised.exception, error)

                self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.RELEASE_WAIT,))
                self.assertTrue(self.backend.queues.log_writer_mgmt.empty())

        self.assertEqual(queue_command.call_count, len(cases))

    @patch('src.backend.transmitter.commands.management.manage_logs.MessageLog')
    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_stopped_writer_does_not_require_synchronization(self,
                                                           queue_command: Mock,
                                                           message_log: Mock,
                                                           ) -> None:
        """Remove logs without waiting for an acknowledgement from a stopped process."""
        writer = Mock(spec=Process, name='writer')
        writer.name = 'log_writer'
        writer.is_alive.return_value = False
        self.backend.process_list = [writer]

        self.assertEqual(self.backend.remove_message_log('Alice'), 'Log entries removed.')
        queue_command.assert_called_once()
        message_log.return_value.remove_logs.assert_called_once()
        self.assertTrue(self.backend.queues.log_writer_mgmt.empty())
        self.assertTrue(self.backend.queues.log_writer_ack.empty())

    @patch('src.backend.transmitter.commands.management.manage_logs.queue_command')
    def test_masking_rejects_removal_before_receiver_command(self, queue_command: Mock) -> None:
        """Prevent observable history deletion while traffic masking is active."""
        self.backend.settings.traffic_masking = True
        with self.assertRaises(SoftError):
            self.backend.remove_message_log('Alice')
        queue_command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
