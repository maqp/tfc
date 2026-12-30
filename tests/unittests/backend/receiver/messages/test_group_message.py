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

from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.receiver.messages.group_message import apply_received_delete, apply_received_edit, process_group_message
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import CompoundFieldLength, FieldLength, MessageHeader, Origin
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogMessages, BoolRespectMsgDelReq, BoolShowNotifications, BytesAssembledMessage, BytesMessageID
from src.database.db_groups import GroupList
from src.database.db_logs import MessageLog
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import Message, RxWindow, SystemMessage, WindowList
from tests.factories import create_contact


class TestGroupMessage(unittest.TestCase):
    """Test profile-scoped group lookup, authorization, and de-duplication."""

    def setUp(self) -> None:
        """Create a real contact and explicit group/window collaborators."""
        self.ts           = datetime(2026, 9, 21, 12, 30)
        self.contact      = create_contact()
        self.group_id     = GroupID(b'GRP1')
        self.group_msg_id = b'M' * FieldLength.GROUP_MSG_ID
        self.group        = Group(GroupName('Cypherpunks'),
                                  self.group_id,
                                  BoolLogMessages(False),
                                  BoolShowNotifications(True),
                                  [self.contact],
                                  cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))),
                                  Mock(),
                                  self.contact.profile_pub_key)

        self.group_list = Mock(spec=GroupList,
                               has_group_id    = Mock(return_value=True),
                               get_group_by_id = Mock(return_value=self.group))

        self.window = SimpleNamespace(group_msg_id    = b'\x00' * FieldLength.GROUP_MSG_ID,
                                      add_new_message = Mock())

        self.window_list = Mock(spec=WindowList, get_or_create_window=Mock(return_value=self.window))

    def assembled(self, message: bytes = b'hello group') -> BytesAssembledMessage:
        """Build the decoded group-message fields independently."""
        return BytesAssembledMessage(self.group_id.raw_bytes + self.group_msg_id + message)

    def test_group_message_limit_leaves_room_for_headers_and_four_byte_characters(self) -> None:
        """Apply the same text limit as direct messages after separating the group IDs."""
        text = '🙂' * FieldLength.MESSAGE_MAX_LEN
        assembled = self.assembled(text.encode())
        common_header_bytes = FieldLength.ENCODED_BYTE + FieldLength.MESSAGE_ID + FieldLength.MESSAGE_HEADER + FieldLength.ENCODED_INTEGER
        self.assertEqual(common_header_bytes + len(assembled), CompoundFieldLength.ASSEMBLED_MESSAGE_MAX)

        process_group_message(self.ts, assembled, self.contact, Origin.CONTACT,
                              BoolIsWhisperedMessage(False), self.group_list, self.window_list)
        self.window.add_new_message.assert_called_once()
        self.assertEqual(self.window.add_new_message.call_args.args[3], text)
        self.window_list.get_or_create_window.reset_mock()

        with self.assertRaisesRegex(SoftError, 'exceeds 32,767 characters'):
            process_group_message(self.ts, self.assembled((text + 'x').encode()), self.contact,
                                  Origin.CONTACT, BoolIsWhisperedMessage(False), self.group_list, self.window_list)

        self.window_list.get_or_create_window.assert_not_called()

    def test_truncated_group_identity_is_rejected_before_lookup_or_display(self) -> None:
        """Require both complete group identifiers before consulting Receiver state."""
        minimum_length = FieldLength.GROUP_ID + FieldLength.GROUP_MSG_ID
        for length in (0, FieldLength.GROUP_ID, minimum_length - 1):
            with self.subTest(length=length):
                with self.assertRaisesRegex(SoftError, 'Received an invalid group message'):
                    process_group_message(self.ts, BytesAssembledMessage(bytes(length)), self.contact,
                                          Origin.CONTACT, BoolIsWhisperedMessage(False),
                                          self.group_list, self.window_list)

        self.group_list.has_group_id.assert_not_called()
        self.group_list.get_group_by_id.assert_not_called()
        self.window_list.get_or_create_window.assert_not_called()

    def test_unknown_group_is_rejected_before_lookup_or_display(self) -> None:
        """Reject an unknown group in the contact's owning profile."""
        self.group_list.has_group_id.return_value = False

        with self.assertRaises(SoftError) as raised:
            process_group_message(self.ts,
                                  self.assembled(),
                                  self.contact,
                                  Origin.CONTACT,
                                  BoolIsWhisperedMessage(False),
                                  self.group_list,
                                  self.window_list)

        self.assertEqual(raised.exception.message, 'Error: Received message to an unknown group.')
        self.assertFalse(raised.exception.output)
        self.group_list.has_group_id.assert_called_once_with(self.group_id, self.contact.profile_pub_key)
        self.group_list.get_group_by_id.assert_not_called()
        self.window_list.get_or_create_window.assert_not_called()

    def test_non_member_is_rejected_before_window_lookup(self) -> None:
        """Do not expose group content sent by an account outside the membership list."""
        self.group.members = []

        with self.assertRaises(SoftError) as raised:
            process_group_message(self.ts,
                                  self.assembled(),
                                  self.contact,
                                  Origin.CONTACT,
                                  BoolIsWhisperedMessage(False),
                                  self.group_list,
                                  self.window_list)

        self.assertEqual(raised.exception.message, 'Error: Address is not a member of the group.')
        self.assertFalse(raised.exception.output)
        self.group_list.get_group_by_id.assert_called_once_with(self.group_id, self.contact.profile_pub_key)
        self.window_list.get_or_create_window.assert_not_called()

    def test_invalid_utf8_is_rejected_before_window_lookup(self) -> None:
        """Reject malformed text without creating a visible group window."""
        with self.assertRaises(SoftError) as raised:
            process_group_message(self.ts,
                                  self.assembled(b'\xff'),
                                  self.contact,
                                  Origin.CONTACT,
                                  BoolIsWhisperedMessage(False),
                                  self.group_list,
                                  self.window_list)

        self.assertEqual(raised.exception.message, 'Error: Received an invalid group message.')
        self.window_list.get_or_create_window.assert_not_called()

    def test_new_user_copy_is_displayed_once_and_records_message_id(self) -> None:
        """Display the first local copy in the profile-scoped group window."""
        whisper = BoolIsWhisperedMessage(True)

        logging = process_group_message(self.ts,
                                        self.assembled(),
                                        self.contact,
                                        Origin.USER,
                                        whisper,
                                        self.group_list,
                                        self.window_list)

        self.assertFalse(logging)
        self.assertEqual(self.window.group_msg_id, self.group_msg_id)

        self.window_list.get_or_create_window.assert_called_once_with(
            WindowUID.for_profile_group(self.contact.profile_pub_key, self.group_id))

        self.window.add_new_message.assert_called_once_with(
            self.ts,
            self.contact,
            Origin.USER,
            'hello group',
            whisper=whisper,
            delete_at=0, message_id=b'')

    def test_duplicate_user_copy_is_not_displayed_again(self) -> None:
        """Suppress a repeated outgoing multicast copy with the same message ID."""
        self.window.group_msg_id = self.group_msg_id

        logging = process_group_message(self.ts,
                                        self.assembled(),
                                        self.contact,
                                        Origin.USER,
                                        BoolIsWhisperedMessage(False),
                                        self.group_list,
                                        self.window_list)

        self.assertFalse(logging)
        self.window.add_new_message.assert_not_called()

    def test_contact_copy_is_always_displayed_without_mutating_user_id(self) -> None:
        """Display incoming messages even when their ID matches the last local copy."""
        self.window.group_msg_id = self.group_msg_id
        self.group.log_messages  = BoolLogMessages(True)
        whisper                  = BoolIsWhisperedMessage(False)

        logging = process_group_message(self.ts,
                                        self.assembled(),
                                        self.contact,
                                        Origin.CONTACT,
                                        whisper,
                                        self.group_list,
                                        self.window_list)

        self.assertTrue(logging)
        self.assertEqual(self.window.group_msg_id, self.group_msg_id)
        self.window.add_new_message.assert_called_once_with(self.ts,
                                                            self.contact,
                                                            Origin.CONTACT,
                                                            'hello group',
                                                            whisper=whisper,
                                                            delete_at=0, message_id=b'')

    def test_unrecognized_origin_does_not_display_message(self) -> None:
        """Leave authorized content undisplayed when its direction is unrecognized."""
        origin = cast(Origin, b'?')

        logging = process_group_message(self.ts,
                                        self.assembled(),
                                        self.contact,
                                        origin,
                                        BoolIsWhisperedMessage(False),
                                        self.group_list,
                                        self.window_list)

        self.assertFalse(logging)
        self.window.add_new_message.assert_not_called()

    def test_group_edits_preserve_metadata_and_suppress_duplicate_user_copies(self) -> None:
        """Apply incoming and first outgoing edits once, retaining the group policy."""
        message_id = BytesMessageID(b'EDIT0001')
        whisper    = BoolIsWhisperedMessage(True)
        edit_log   = Mock(spec=MessageLog)

        for origin in (Origin.CONTACT, Origin.USER):
            with self.subTest(origin=origin):
                self.window.group_msg_id = bytes(FieldLength.GROUP_MSG_ID)
                with patch('src.backend.receiver.messages.group_message.apply_received_edit') as edit:
                    logging = process_group_message(self.ts, self.assembled(b'edited'), self.contact, origin,
                                                    whisper, self.group_list, self.window_list,
                                                    delete_at=123, message_id=message_id, edit_log=edit_log)

                    self.assertEqual(logging, self.group.log_messages)
                    edit.assert_called_once_with(self.window, edit_log, self.contact, origin, message_id,
                                                 'edited', whisper, 123, timestamp=self.ts)
                    expected_id = self.group_msg_id if origin == Origin.USER else bytes(FieldLength.GROUP_MSG_ID)
                    self.assertEqual(self.window.group_msg_id, expected_id)

                    if origin == Origin.USER:
                        edit.reset_mock()
                        logging = process_group_message(self.ts, self.assembled(b'edited'), self.contact, origin,
                                                        whisper, self.group_list, self.window_list,
                                                        delete_at=123, message_id=message_id, edit_log=edit_log)
                        self.assertEqual(logging, self.group.log_messages)
                        edit.assert_not_called()

        self.window.add_new_message.assert_not_called()

    def test_group_deletion_forwards_identity_without_adding_a_message(self) -> None:
        """Route an empty deletion request to the authenticated deletion worker."""
        message_id = BytesMessageID(b'DELETE01')
        delete_log = Mock(spec=MessageLog)
        with patch('src.backend.receiver.messages.group_message.apply_received_delete') as delete:
            logging = process_group_message(self.ts, self.assembled(b''), self.contact, Origin.CONTACT,
                                            BoolIsWhisperedMessage(False), self.group_list, self.window_list,
                                            message_id=message_id, delete_log=delete_log)

        self.assertEqual(logging, self.group.log_messages)
        delete.assert_called_once_with(self.window, delete_log, self.contact, Origin.CONTACT, message_id)
        self.window.add_new_message.assert_not_called()

    def test_group_deletion_with_content_is_rejected(self) -> None:
        """Reject deletion content before modifying messages or persistent logs."""
        with (patch('src.backend.receiver.messages.group_message.apply_received_delete') as delete,
              self.assertRaisesRegex(SoftError, 'Message deletion had unexpected content')):
            process_group_message(self.ts, self.assembled(), self.contact, Origin.CONTACT,
                                  BoolIsWhisperedMessage(False), self.group_list, self.window_list,
                                  delete_log=Mock(spec=MessageLog))
        delete.assert_not_called()
        self.window.add_new_message.assert_not_called()


class TestReceivedEdit(unittest.TestCase):
    """Test live edit dispatch and recovery of authenticated originals from logs."""

    def setUp(self) -> None:
        """Create a real author and originals with explicit window/log collaborators."""
        self.ts         = datetime(2026, 9, 21, 12, 30)
        self.contact    = create_contact()
        self.message_id = BytesMessageID(b'EDIT0001')
        self.whisper    = BoolIsWhisperedMessage(False)
        self.original   = Message(self.ts, self.contact, Origin.CONTACT, 'original', self.whisper, False,
                                  message_id=self.message_id)

        self.window = Mock(spec=RxWindow)

        self.window.edit_message.return_value = False
        self.window.contact_list              = Mock()
        self.window.message_log_selection     = MessageLogSelection.for_contact(self.contact)
        self.window.message_log               = {}
        self.window.gui_message_queue         = None

        self.log = Mock(spec=MessageLog)
        self.log.collect_logs.return_value = ({self.ts: self.original}, '')

    def apply_edit(self) -> None:
        """Apply one edit with a stable identity and a later revision timestamp."""
        apply_received_edit(self.window, self.log, self.contact, Origin.CONTACT, self.message_id,
                            'edited', self.whisper, 0, timestamp=self.ts + timedelta(seconds=1))

    def test_live_edit_does_not_read_persistent_logs(self) -> None:
        """Leave publication to the window when its retained original accepts the edit."""
        self.window.edit_message.return_value = True
        self.apply_edit()

        self.window.edit_message.assert_called_once_with(
            self.contact, Origin.CONTACT, self.message_id, 'edited', self.whisper, 0,
            timestamp=self.ts + timedelta(seconds=1))
        self.log.collect_logs.assert_not_called()
        self.window.queue_gui_message.assert_not_called()
        self.window.mark_read.assert_not_called()
        self.assertEqual(self.window.message_log, {})

    def test_unavailable_log_leaves_window_unchanged(self) -> None:
        """Ignore an absent log without inventing an original message."""
        self.log.collect_logs.side_effect = SoftError('No logged messages.', output=False)
        self.apply_edit()

        self.log.collect_logs.assert_called_once_with(self.window.contact_list, self.window.message_log_selection)
        self.assertEqual(self.window.message_log, {})
        self.window.queue_gui_message.assert_not_called()
        self.window.mark_read.assert_not_called()

    def test_log_recovery_skips_system_and_unmatched_messages_and_preserves_collisions(self) -> None:
        """Restore the matching original without overwriting same-second live entries."""
        system    = SystemMessage(self.ts, 'system notice')
        unmatched = Message(self.ts, self.contact, Origin.CONTACT, 'unrelated', self.whisper, False,
                            message_id=BytesMessageID(b'OTHER001'))

        next_ts = self.ts + timedelta(microseconds=1)

        self.log.collect_logs.return_value = ({self.ts - timedelta(seconds=2): system,
                                               self.ts - timedelta(seconds=1): unmatched,
                                               self.ts: self.original}, '')
        self.window.message_log = {self.ts: system, next_ts: unmatched}
        self.apply_edit()

        self.assertEqual(self.window.message_log,
                         {self.ts: system, next_ts: unmatched,
                          self.ts + timedelta(microseconds=2): self.original})
        self.assertEqual(self.original.timestamp, self.ts)
        self.assertEqual(self.original.msg_content, 'edited')
        self.assertEqual([revision.content for revision in self.original.revisions], ['original', 'edited'])
        self.assertEqual(unmatched.msg_content, 'unrelated')
        self.window.queue_gui_message.assert_called_once_with(self.original)
        self.window.mark_read.assert_called_once_with()

    def test_log_recovery_with_gui_queue_does_not_redraw_terminal(self) -> None:
        """Publish a recovered original through the GUI without a terminal redraw."""
        self.window.gui_message_queue = Mock()
        self.apply_edit()

        self.assertEqual(self.window.message_log, {self.ts: self.original})
        self.assertEqual(self.original.msg_content, 'edited')
        self.window.queue_gui_message.assert_called_once_with(self.original)
        self.window.mark_read.assert_not_called()

    def test_log_without_matching_original_does_not_publish_an_edit(self) -> None:
        """Leave the log and window unchanged when no authenticated original matches."""
        self.original.message_id = BytesMessageID(b'OTHER001')
        self.apply_edit()

        self.assertEqual(self.original.msg_content, 'original')
        self.assertEqual(self.original.revisions, ())
        self.assertEqual(self.window.message_log, {})
        self.window.queue_gui_message.assert_not_called()
        self.window.mark_read.assert_not_called()


class TestReceivedDelete(unittest.TestCase):
    """Test deletion policy, authenticated identity, and live/history publication."""

    def setUp(self) -> None:
        """Create an author and a retained message with an editable history."""
        self.ts         = datetime(2026, 9, 21, 12, 30)
        self.contact    = create_contact()
        self.message_id = BytesMessageID(b'DELETE01')
        self.whisper    = BoolIsWhisperedMessage(False)
        self.original   = Message(self.ts, self.contact, Origin.CONTACT, 'original', self.whisper, False,
                                  message_id=self.message_id)
        self.original.apply_edit(self.contact, Origin.CONTACT, self.message_id, 'edited', self.whisper, 0,
                                 timestamp=self.ts + timedelta(seconds=1))

        self.window = Mock(spec=RxWindow)
        self.window.contact_list          = Mock()
        self.window.message_log_selection = MessageLogSelection.for_contact(self.contact)
        self.window.message_log           = {self.ts: self.original}
        self.window.gui_message_queue     = None

        self.log = Mock(spec=MessageLog)
        self.log.collect_logs.return_value = ({}, '')

    def test_disabled_contact_deletion_has_no_side_effects(self) -> None:
        """Honor the local policy before reading logs or deleting anything."""
        self.contact.respect_msg_del_req = BoolRespectMsgDelReq(False)
        apply_received_delete(self.window, self.log, self.contact, Origin.CONTACT, self.message_id)

        self.assertEqual(self.window.message_log, {self.ts: self.original})
        self.assertEqual(self.original.msg_content, 'edited')
        self.log.collect_logs.assert_not_called()
        self.log.remove_message_logs.assert_not_called()
        self.window.queue_gui_message.assert_not_called()
        self.window.mark_read.assert_not_called()

    def test_live_deletion_survives_unavailable_history(self) -> None:
        """Clear a retained original and revisions even when no history is available."""
        self.log.collect_logs.side_effect = SoftError('No logged messages.', output=False)
        apply_received_delete(self.window, self.log, self.contact, Origin.CONTACT, self.message_id)

        self.log.remove_message_logs.assert_called_once_with(
            self.contact.profile_pub_key, self.contact.onion_pub_key, Origin.CONTACT, self.message_id,
            MessageHeader.PRIVATE_MESSAGE, b'')
        self.assertEqual(self.window.message_log, {})
        self.assertEqual(self.original.msg_content, '')
        self.assertEqual(self.original.revisions, ())
        self.assertEqual(self.original.delete_at, 1)
        self.window.queue_gui_message.assert_called_once_with(self.original)
        self.window.mark_read.assert_called_once_with()

    def test_deletion_preserves_unrelated_messages(self) -> None:
        """Require the original identity, direction, profile, author, and text kind."""
        other_author  = create_contact(nick='Bob')
        other_profile = create_contact(profile_name='Other')

        messages: list[Message | SystemMessage] = [
            SystemMessage(self.ts, 'notice'),
            Message(self.ts, self.contact, Origin.CONTACT, 'other ID', self.whisper, False,
                    message_id=BytesMessageID(b'OTHER001')),
            Message(self.ts, self.contact, Origin.USER, 'outgoing', self.whisper, False,
                    message_id=self.message_id),
            Message(self.ts, self.contact, Origin.CONTACT, 'event', self.whisper, True,
                    message_id=self.message_id),
            Message(self.ts, self.contact, Origin.CONTACT, 'file', self.whisper, False,
                    file_name='file.txt', message_id=self.message_id),
            Message(self.ts, other_profile, Origin.CONTACT, 'other profile', self.whisper, False,
                    message_id=self.message_id),
            Message(self.ts, other_author, Origin.CONTACT, 'other author', self.whisper, False,
                    message_id=self.message_id),
        ]
        retained = {self.ts + timedelta(seconds=index): message for index, message in enumerate(messages)}
        self.window.message_log = retained.copy()
        self.window.gui_message_queue = Mock()
        apply_received_delete(self.window, self.log, self.contact, Origin.CONTACT, self.message_id)

        self.assertEqual(self.window.message_log, retained)
        self.assertEqual([message.msg_content for message in messages],
                         ['notice', 'other ID', 'outgoing', 'event', 'file', 'other profile', 'other author'])
        self.window.queue_gui_message.assert_not_called()
        self.window.mark_read.assert_not_called()

    def test_outgoing_group_deletion_recovers_history_across_member_copies(self) -> None:
        """Allow local deletions despite contact policy and publish history through the GUI."""
        other_member = create_contact(nick='Bob')
        group = Group(GroupName('Cypherpunks'), GroupID(b'GRP1'), BoolLogMessages(True),
                      BoolShowNotifications(True), [self.contact, other_member],
                      cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))), Mock(),
                      self.contact.profile_pub_key)
        self.original.contact    = other_member
        self.original.msg_origin = Origin.USER

        unrelated = SystemMessage(self.ts, 'notice')
        self.contact.respect_msg_del_req = BoolRespectMsgDelReq(False)
        self.window.message_log_selection = MessageLogSelection.for_group(group)
        self.window.message_log = {self.ts: unrelated}
        self.window.gui_message_queue = Mock()
        self.log.collect_logs.return_value = ({self.ts: self.original}, '')
        apply_received_delete(self.window, self.log, self.contact, Origin.USER, self.message_id)

        self.log.collect_logs.assert_called_once_with(self.window.contact_list, self.window.message_log_selection)
        self.log.remove_message_logs.assert_called_once_with(
            self.contact.profile_pub_key, self.contact.onion_pub_key, Origin.USER, self.message_id,
            MessageHeader.GROUP_MESSAGE, group.group_id.raw_bytes)
        self.assertEqual(self.window.message_log, {self.ts: unrelated})
        self.assertEqual(self.original.msg_content, '')
        self.assertEqual(self.original.revisions, ())
        self.assertEqual(self.original.delete_at, 1)
        self.window.queue_gui_message.assert_called_once_with(self.original)
        self.window.mark_read.assert_not_called()


if __name__ == '__main__':
    unittest.main()
