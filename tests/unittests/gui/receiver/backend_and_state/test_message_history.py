"""Test profile-bound history selection and authenticated message display conversion.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from datetime import datetime, timedelta
from unittest.mock import call, Mock

from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import Origin
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogMessages, BoolShowNotifications, IntMsgToLoad
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_logs import MessageLog
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.backend_and_state.message_history import ReceiverMessageHistoryLoader
from src.gui.receiver.backend_and_state.window_state import Message, SystemMessage
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverMessageHistory(unittest.TestCase):
    """Keep domain messages/windows real and mock encrypted database access."""

    def setUp(self) -> None:
        """Use overlapping contact/group identities in two different owning profiles."""
        self.work = nick_to_profile_pub_key('Work')
        self.family = nick_to_profile_pub_key('Family')
        self.alice_work = create_contact(profile_pub_key=self.work)
        self.alice_family = create_contact(profile_pub_key=self.family)
        self.bob = create_contact('Bob', profile_pub_key=self.work)
        self.settings = Mock(spec=Settings)
        self.settings.max_number_of_group_members = 10
        group_id = GroupID(b'\x01\x02\x03\x04')
        self.work_group = Group(GroupName('Work group'), group_id, BoolLogMessages(True), BoolShowNotifications(True),
                                [self.alice_work, self.bob], self.settings, Mock(), self.work)
        self.family_group = Group(GroupName('Family group'), group_id, BoolLogMessages(True), BoolShowNotifications(True),
                                  [self.alice_family], self.settings, Mock(), self.family)
        self.contacts = {WindowUID.for_contact(contact): contact for contact in (self.alice_work, self.alice_family, self.bob)}
        self.groups = {WindowUID.for_group(group): group for group in (self.work_group, self.family_group)}
        self.contact_list = Mock(spec=ContactList)
        self.contact_list.get_contact_by_window_uid.side_effect = self.contacts.__getitem__
        self.group_list = Mock(spec=GroupList)
        self.group_list.get_group_by_window_uid.side_effect = self.groups.__getitem__
        self.message_log = Mock(spec=MessageLog)
        self.message_log.collect_logs.return_value = ({}, None)
        self.loader = ReceiverMessageHistoryLoader()
        self.loader.settings = self.settings
        self.loader.contact_list = self.contact_list
        self.loader.group_list = self.group_list
        self.loader.message_log = self.message_log
        self.timestamp = datetime(2026, 7, 16, 12, 30)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_and_group_history_requests_preserve_owner_and_exact_count(self) -> None:
        """Identical remote keys/group IDs must select different profile-scoped encrypted histories."""
        selections = [MessageLogSelection.for_contact(self.alice_work), MessageLogSelection.for_contact(self.alice_family),
                      MessageLogSelection.for_group(self.work_group), MessageLogSelection.for_group(self.family_group)]
        for selection in selections:
            with self.subTest(profile=selection.profile_pub_key, group=selection.group_id):
                self.message_log.collect_logs.reset_mock()
                self.assertEqual(self.loader.load_message_history(str(selection.window_uid), 7), [])
                self.message_log.collect_logs.assert_called_once_with(self.contact_list, selection, IntMsgToLoad(7), since=None)
        self.assertNotEqual(selections[0].window_uid, selections[1].window_uid)
        self.assertNotEqual(selections[2].window_uid, selections[3].window_uid)
        self.assertEqual(self.group_list.get_group_by_window_uid.call_args_list,
                         [call(selections[2].window_uid), call(selections[3].window_uid)])

    def test_default_system_history_uses_system_selection_without_contact_queries(self) -> None:
        """System history has no contact/group/profile identity and uses the default unlimited count."""
        self.assertEqual(self.loader.load_message_history(str(WindowUID.system_messages())), [])
        self.message_log.collect_logs.assert_called_once_with(self.contact_list,
                                                              MessageLogSelection.for_system_messages(), IntMsgToLoad(0), since=None)
        self.contact_list.get_contact_by_window_uid.assert_not_called()
        self.group_list.get_group_by_window_uid.assert_not_called()

    def test_missing_or_inaccessible_history_returns_empty_without_alternate_identity_lookup(self) -> None:
        """An unavailable log cannot trigger a retry for another contact or profile."""
        for error in (KeyError('missing history'), SoftError('History unavailable', output=False)):
            with self.subTest(error=type(error).__name__):
                self.message_log.collect_logs.reset_mock()
                self.message_log.collect_logs.side_effect = error
                self.assertEqual(self.loader.load_message_history(str(WindowUID.for_contact(self.alice_family)), 12), [])
                self.message_log.collect_logs.assert_called_once_with(
                    self.contact_list, MessageLogSelection.for_contact(self.alice_family), IntMsgToLoad(12), since=None)
        self.group_list.get_group_by_window_uid.assert_not_called()

    def test_unexpected_database_error_is_not_disguised_as_missing_history(self) -> None:
        """Database I/O failures remain visible to the caller."""
        self.message_log.collect_logs.side_effect = OSError('read failed')
        with self.assertRaisesRegex(OSError, 'read failed'):
            self.loader.load_message_history(str(WindowUID.for_contact(self.alice_work)))

    def test_invalid_hex_identifier_never_reaches_database(self) -> None:
        """Malformed identifiers fail before encrypted log access."""
        with self.assertRaises(ValueError):
            self.loader.load_message_history('not a hexadecimal UID')
        self.message_log.collect_logs.assert_not_called()
        self.contact_list.get_contact_by_window_uid.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_loaded_history_keeps_database_order_and_each_authenticated_author(self) -> None:
        """Stored group messages render their own authors in the collector's order."""
        alice = Message(self.timestamp, self.alice_work, Origin.CONTACT, 'Alice message', BoolIsWhisperedMessage(False), False)
        bob = Message(self.timestamp + timedelta(seconds=1), self.bob, Origin.CONTACT,
                      'Bob message', BoolIsWhisperedMessage(True), False)
        self.message_log.collect_logs.return_value = ({alice.timestamp: alice, bob.timestamp: bob}, self.timestamp)
        since = int(self.timestamp.timestamp())
        self.assertEqual(self.loader.load_message_history(str(WindowUID.for_group(self.work_group)), 2, since=since),
                         [MessageDisplay(alice.timestamp, 'Alice', 'Alice message', False, False, False),
                          MessageDisplay(bob.timestamp, 'Bob (whisper)', 'Bob message', True, False, False)])
        self.message_log.collect_logs.assert_called_once_with(self.contact_list,
                                                              MessageLogSelection.for_group(self.work_group), IntMsgToLoad(2),
                                                              since=since)

    def test_conversion_preserves_authors_whispers_events_system_and_file_metadata(self) -> None:
        """Convert real window messages using the helper's full domain contract, independently of persistence."""
        timestamp = self.timestamp
        messages = [Message(timestamp, self.alice_work, Origin.CONTACT, '<b>Raw & text</b>',
                            BoolIsWhisperedMessage(False), False),
                    Message(timestamp + timedelta(seconds=1), self.bob, Origin.CONTACT, 'secret',
                            BoolIsWhisperedMessage(True), False),
                    Message(timestamp + timedelta(seconds=2), self.alice_work, Origin.USER, 'outgoing',
                            BoolIsWhisperedMessage(False), False, 'report.txt', '2 MB', '/tmp/report.txt'),
                    Message(timestamp + timedelta(seconds=3), self.bob, Origin.USER, 'local secret',
                            BoolIsWhisperedMessage(True), False),
                    Message(timestamp + timedelta(seconds=4), self.alice_work, Origin.USER, 'notice',
                            BoolIsWhisperedMessage(True), True),
                    SystemMessage(timestamp + timedelta(seconds=5), 'system notice')]
        displayed = [self.loader._message_display(message) for message in messages]
        expected = [MessageDisplay(timestamp, 'Alice', '<b>Raw & text</b>', False, False, False),
                    MessageDisplay(timestamp + timedelta(seconds=1), 'Bob (whisper)', 'secret', True, False, False),
                    MessageDisplay(timestamp + timedelta(seconds=2), 'You', 'outgoing', False, False, False,
                                   True, 'report.txt', '2 MB', '/tmp/report.txt'),
                    MessageDisplay(timestamp + timedelta(seconds=3), 'You (whisper)', 'local secret', True, False, False, True),
                    MessageDisplay(timestamp + timedelta(seconds=4), 'Event', 'notice', True, False, True, True),
                    MessageDisplay(timestamp + timedelta(seconds=5), 'System', 'system notice', False, True, False)]
        self.assertEqual(displayed, expected)
        self.message_log.collect_logs.assert_not_called()


if __name__ == '__main__':
    unittest.main()
