"""Test Receiver window identities, queue routing and explicit history output.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from datetime import datetime, timedelta
from io import StringIO
from multiprocessing.queues import Queue as ProcessQueue
from queue import Queue
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.message_revision import MessageRevision
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength, Origin, WindowType
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogMessages, BoolShowNotifications, BytesMessageID
from src.gui.receiver.backend_and_state.window_state import Message, ReceiverGUIMessageQueueData, RxWindow, SystemMessage, WindowList
from tests.factories import create_contact


class TestReceiverWindowState(unittest.TestCase):
    """Keep domain messages real and isolate database/process communication boundaries."""

    def setUp(self) -> None:
        """Create Alice in two profiles, Bob and a profile-owned group."""
        self.alice = create_contact()
        self.bob = create_contact('Bob')
        self.family = create_contact(profile_name='Family')
        self.group = Group(GroupName('Friends'), GroupID(b'abcd'), BoolLogMessages(False),
                           BoolShowNotifications(True), [self.alice, self.bob], Mock(max_number_of_group_members=10), Mock(), self.alice.profile_pub_key)
        self.contacts = Mock()
        self.groups = Mock()
        self.contact_by_uid = {WindowUID.for_contact(c): c for c in (self.alice, self.bob, self.family)}
        self.group_by_uid = {WindowUID.for_group(self.group): self.group}
        self.contacts.get_contact_by_window_uid.side_effect = self.contact_by_uid.__getitem__
        self.groups.get_group_by_window_uid.side_effect = self.group_by_uid.__getitem__
        self.contacts.get_list_of_win_uids.return_value = list(self.contact_by_uid)
        self.groups.get_list_of_win_uids.return_value = [WindowUID.for_group(self.group)]
        self.contacts.has_pub_key.return_value = True
        self.contacts.get_nick_by_pub_key.return_value = self.alice.nick
        self.settings = Mock(new_message_notify_preview=True)
        self.payloads = Mock()
        self.timestamp = datetime(2026, 1, 2, 12, 30, 45, 123456)
        self.window = self.make_window(WindowUID.for_contact(self.alice))
        self.window.last_read_msg_timestamp = self.timestamp - timedelta(seconds=1)

    def make_window(self, uid: WindowUID, **queues) -> RxWindow:
        """Construct one real window with optional real communication queues."""
        return RxWindow(self.settings, self.contacts, self.groups, self.payloads, uid, **queues)

    def message(self, contact=None, *, origin=Origin.CONTACT, whisper=False, event=False, content='Secret Alice text') -> Message:
        """Create an authenticated message independently of queue serialization."""
        return Message(self.timestamp, contact or self.alice, origin, content, BoolIsWhisperedMessage(whisper), event)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_message_variants_expose_authenticated_author_and_flags(self) -> None:
        """Retain authenticated authors and distinguish outgoing, event and system rows."""
        for origin, event in ((Origin.CONTACT, False), (Origin.USER, False), (Origin.USER, True)):
            with self.subTest(origin=origin, event=event):
                message = self.message(origin=origin, event=event)
                self.assertIs(message.contact, self.alice)
                self.assertEqual(message.is_event_msg, event)
                self.assertEqual(message.is_from_user, origin == Origin.USER)
                self.assertFalse(message.is_system_message)
        system = SystemMessage(self.timestamp, 'warning')
        self.assertTrue(system.is_system_message)
        self.assertFalse(system.is_whispered)
        self.assertFalse(system.is_event_msg)

    def test_message_edit_rejects_mismatched_identity_and_non_text_rows(self) -> None:
        """Reject edits across authors, profiles, roles, IDs, and immutable metadata."""
        message_id = BytesMessageID(b'a' * FieldLength.MESSAGE_ID)
        whisper    = BoolIsWhisperedMessage(False)

        for mismatch in ('id', 'origin', 'profile', 'author', 'event', 'file', 'whisper', 'deadline'):
            with self.subTest(mismatch=mismatch):
                message = Message(self.timestamp, self.alice, Origin.CONTACT, 'Original', whisper, False,
                                  message_id=message_id)
                if mismatch == 'id':
                    message.message_id = BytesMessageID(b'b' * FieldLength.MESSAGE_ID)
                elif mismatch == 'origin':
                    message.msg_origin = Origin.USER
                elif mismatch == 'profile':
                    message.contact = self.family
                elif mismatch == 'author':
                    message.contact = self.bob
                elif mismatch == 'event':
                    message.is_event_msg = True
                elif mismatch == 'file':
                    message.file_name = 'report.txt'
                elif mismatch == 'whisper':
                    message.is_whispered = BoolIsWhisperedMessage(True)
                else:
                    message.delete_at = 1
                retained = vars(message).copy()

                self.assertFalse(message.apply_edit(self.alice, Origin.CONTACT, message_id, 'Replacement', whisper, 0,
                                                    timestamp=self.timestamp + timedelta(seconds=1)))
                self.assertEqual(vars(message), retained)

    def test_message_edits_preserve_original_metadata_and_append_revision_history(self) -> None:
        """Retain the original row and accept outgoing group edits through another member."""
        message_id = BytesMessageID(b'a' * FieldLength.MESSAGE_ID)
        whisper    = BoolIsWhisperedMessage(True)
        now        = int(self.timestamp.timestamp())
        for origin in (Origin.CONTACT, Origin.USER):
            with self.subTest(origin=origin):
                message = Message(self.timestamp, self.alice, origin, 'Original', whisper, False,
                                  delete_at=now + 60, message_id=message_id)
                author   = self.bob if origin == Origin.USER else self.alice
                expected = [MessageRevision(self.timestamp, 'Original')]
                with patch('src.gui.receiver.backend_and_state.window_state.time.time', return_value=now):
                    for index, content in enumerate(('First edit', 'Second edit'), start=1):
                        edited_at = self.timestamp + timedelta(seconds=index)
                        self.assertTrue(message.apply_edit(author, origin, message_id, content, whisper, now + 60,
                                                           timestamp=edited_at))
                        expected.append(MessageRevision(edited_at, content))
                        self.assertEqual(message.revisions, tuple(expected))
                        self.assertEqual(message.msg_content, content)
                        self.assertEqual(message.timestamp, self.timestamp)
                        self.assertIs(message.contact, self.alice)
                        self.assertEqual(message.msg_origin, origin)
                        self.assertEqual(message.message_id, message_id)
                        self.assertEqual(message.is_whispered, whisper)
                        self.assertEqual(message.delete_at, now + 60)

    def test_message_edit_expiry_rejects_at_and_after_the_deadline(self) -> None:
        """Accept an edit only while its matching original deadline remains in the future."""
        message_id = BytesMessageID(b'a' * FieldLength.MESSAGE_ID)
        whisper    = BoolIsWhisperedMessage(False)
        now        = int(self.timestamp.timestamp())
        with patch('src.gui.receiver.backend_and_state.window_state.time.time', return_value=now):
            for deadline in (now - 1, now, now + 1):
                with self.subTest(deadline=deadline):
                    message = Message(self.timestamp, self.alice, Origin.CONTACT, 'Original', whisper, False,
                                      delete_at=deadline, message_id=message_id)
                    retained = vars(message).copy()

                    accepted = message.apply_edit(self.alice, Origin.CONTACT, message_id, 'Edit', whisper, deadline,
                                                  timestamp=self.timestamp + timedelta(seconds=1))

                    self.assertEqual(accepted, deadline > now)
                    if accepted:
                        self.assertEqual(message.msg_content, 'Edit')
                    else:
                        self.assertEqual(vars(message), retained)

    def test_window_edit_publishes_replacement_with_original_timestamp_and_revisions(self) -> None:
        """Skip notices and unrelated rows, updating one retained message and its GUI tuple."""
        queue: Queue[ReceiverGUIMessageQueueData] = Queue()
        window = self.make_window(WindowUID.for_contact(self.alice), gui_message_queue=queue)

        message_id = BytesMessageID(b'a' * FieldLength.MESSAGE_ID)
        whisper    = BoolIsWhisperedMessage(False)
        original   = Message(self.timestamp, self.alice, Origin.CONTACT, 'Original', whisper, False,
                             message_id=message_id)
        notice    = SystemMessage(self.timestamp - timedelta(seconds=2), 'Notice')
        unrelated = self.message(content='Other message')

        window.message_log = {notice.timestamp: notice, self.timestamp - timedelta(seconds=1): unrelated,
                              self.timestamp: original}
        edited_at = self.timestamp + timedelta(seconds=1)

        with patch.object(window, 'mark_read') as read:
            self.assertTrue(window.edit_message(self.alice, Origin.CONTACT, message_id, 'Edit', whisper, 0,
                                                timestamp=edited_at))
            read.assert_not_called()

        self.assertEqual(list(window.message_log.values()), [notice, unrelated, original])
        self.assertEqual(unrelated.msg_content, 'Other message')
        self.assertEqual(queue.get_nowait(),
                         (window.window_uid.raw_bytes, self.timestamp, 'Alice', 'Edit', False, False, False, False,
                          None, None, None, 0, message_id,
                          (MessageRevision(self.timestamp, 'Original'), MessageRevision(edited_at, 'Edit'))))
        self.assertTrue(queue.empty())

    def test_window_edit_marks_read_only_after_a_matching_message(self) -> None:
        """Leave unmatched rows intact and update read state only after an edit."""
        message_id = BytesMessageID(b'a' * FieldLength.MESSAGE_ID)
        whisper    = BoolIsWhisperedMessage(False)
        original   = Message(self.timestamp, self.alice, Origin.CONTACT, 'Original', whisper, False,
                             message_id=message_id)
        self.window.message_log[self.timestamp] = original
        edited_at = self.timestamp + timedelta(seconds=1)
        with (patch.object(self.window, 'mark_read') as read,
              patch.object(self.window, 'queue_gui_message', wraps=self.window.queue_gui_message) as publish):
            self.assertFalse(self.window.edit_message(self.alice, Origin.CONTACT, BytesMessageID(b'b' * FieldLength.MESSAGE_ID),
                                                      'Wrong message', whisper, 0, timestamp=edited_at))
            self.assertEqual(original.msg_content, 'Original')
            self.assertEqual(original.revisions, ())
            read.assert_not_called()
            publish.assert_not_called()

            self.assertTrue(self.window.edit_message(self.alice, Origin.CONTACT, message_id, 'Edit', whisper, 0,
                                                     timestamp=edited_at))
            publish.assert_called_once_with(original)
            read.assert_called_once_with()
            self.assertEqual(original.msg_content, 'Edit')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_selection_properties_identify_contact_group_and_system_logs(self) -> None:
        """Alice's two profiles cannot select each other's log even with the same remote public key."""
        for contact in (self.alice, self.bob, self.family):
            window = self.make_window(WindowUID.for_contact(contact))
            with self.subTest(contact=contact.nick.value, profile=contact.profile_pub_key):
                self.assertEqual(window.window_contacts, [contact])
                self.assertTrue(window.is_contact_window)
                self.assertFalse(window.is_group_window)
                self.assertTrue(window.is_chat_window)
                self.assertEqual(window.window_type, WindowType.CONTACT)
                self.assertEqual(window.window_type_hr, WindowType.CONTACT)
                self.assertEqual(window.window_name.value, contact.nick.value)
                self.assertEqual(window.message_log_selection, MessageLogSelection.for_contact(contact))
                self.assertEqual(window.log_messages, contact.log_messages)
        group = self.make_window(WindowUID.for_group(self.group))
        self.assertEqual(group.window_contacts, [self.alice, self.bob])
        self.assertFalse(group.is_contact_window)
        self.assertTrue(group.is_group_window)
        self.assertTrue(group.is_chat_window)
        self.assertEqual(group.window_type, WindowType.GROUP)
        self.assertEqual(group.window_name.value, 'Friends')
        self.assertEqual(group.message_log_selection, MessageLogSelection.for_group(self.group))
        self.assertFalse(group.log_messages)
        system = self.make_window(WindowUID.system_messages())
        self.assertEqual(system.window_contacts, [])
        self.assertFalse(system.is_chat_window)
        self.assertEqual(system.window_type, WindowType.SYSTEM_MESSAGES)
        self.assertEqual(system.message_log_selection, MessageLogSelection.for_system_messages())
        self.assertEqual(system.window_name.value, WindowType.SYSTEM_MESSAGES.capitalize())

    def test_selection_refresh_discards_deleted_objects_and_rejects_unscoped_group_ids(self) -> None:
        """Database replacement/deletion must replace the cached target rather than keep a stale contact."""
        self.window.refresh_window_selection()
        self.assertIs(self.window.contact, self.alice)
        self.contact_by_uid.clear()
        self.window.refresh_window_selection()
        self.assertIsNone(self.window.contact)
        self.assertIsNone(self.window.group)
        self.assertEqual(self.window.window_contacts, [])
        for attribute in ('window_type', 'window_name', 'message_log_selection', 'log_messages'):
            with self.subTest(attribute=attribute), patch('src.common.exceptions.graceful_exit', side_effect=SystemExit):
                with self.assertRaises(SystemExit):
                    getattr(self.window, attribute)
        unscoped = self.make_window(WindowUID(self.group.group_id.raw_bytes))
        self.assertIsNone(unscoped.group)
        self.assertEqual(unscoped.window_contacts, [])
        self.groups.get_group_by_window_uid.side_effect = StopIteration
        unscoped.refresh_window_selection()
        self.assertIsNone(unscoped.group)
        self.make_window(WindowUID(b'unknown')).refresh_window_selection()
        self.contacts.get_contact_by_window_uid.side_effect = StopIteration
        self.window.refresh_window_selection()
        self.assertIsNone(self.window.contact)

    def test_message_log_iteration_and_explicit_clear(self) -> None:
        """Read state advances over retained timestamps without mixing another window's messages."""
        self.window.add_new_message(self.timestamp, self.alice, Origin.CONTACT, 'one')
        self.window.add_new_system_message(self.timestamp + timedelta(seconds=1), 'two')
        self.assertEqual(len(self.window), 2)
        self.assertEqual([m.msg_content for m in self.window], ['one', 'two'])
        self.assertEqual(self.window.ts_most_recent_message, self.timestamp + timedelta(seconds=1))
        self.window.clear_message_log()
        self.assertEqual(list(self.window), [])

    def test_confirmation_code_clear_removes_only_system_codes_from_the_selected_window(self) -> None:
        """Keep chat text and ordinary system notices when confirmed codes are removed."""
        code = 'Confirmation code (to Transmitter): AB'
        self.window.clear_confirmation_code()
        self.window.add_new_system_message(self.timestamp, code)
        self.window.add_new_system_message(self.timestamp + timedelta(seconds=1), 'Keys imported\n' + code)
        self.window.add_new_system_message(self.timestamp + timedelta(seconds=2), 'Other system notice')
        self.window.add_new_message(self.timestamp + timedelta(seconds=3), self.alice, Origin.CONTACT, code)
        other = self.make_window(WindowUID.for_contact(self.family))
        other.add_new_system_message(self.timestamp, code)
        read_timestamp = self.window.last_read_msg_timestamp

        self.window.clear_confirmation_code()

        self.assertEqual([message.msg_content for message in self.window], ['Other system notice', code])
        self.assertEqual(list(self.window.message_log),
                         [self.timestamp + timedelta(seconds=2), self.timestamp + timedelta(seconds=3)])
        self.assertEqual(self.window.last_read_msg_timestamp, read_timestamp)
        self.assertEqual([message.msg_content for message in other], [code])
        self.window.clear_confirmation_code()
        self.assertEqual(len(self.window), 2)

    def test_gui_queue_serializes_exact_uid_author_flags_and_file_metadata(self) -> None:
        """Keep all fourteen fields associated with the authenticated message variant."""
        queue = Queue()
        window = self.make_window(WindowUID.for_contact(self.family), gui_message_queue=queue)
        cases = [(self.message(self.bob), 'Bob', False),
                 (self.message(origin=Origin.USER, whisper=True), 'You (whisper)', True),
                 (self.message(whisper=True), 'Alice (whisper)', False),
                 (self.message(event=True, whisper=True), 'Event', False),
                 (Message(self.timestamp, self.bob, Origin.CONTACT, 'Stored file', BoolIsWhisperedMessage(False),
                          True, 'report.txt', '2 KB', '/safe/report.txt'), 'Bob', False),
                 (SystemMessage(self.timestamp, 'code'), 'System', False)]
        for message, sender, outgoing in cases:
            with self.subTest(sender=sender):
                window.queue_gui_message(message)
                self.assertEqual(queue.get_nowait(), (window.window_uid.raw_bytes, self.timestamp, sender, message.msg_content,
                    bool(message.is_whispered), message.is_system_message, message.is_event_msg, outgoing,
                    getattr(message, 'file_name', None), getattr(message, 'file_size', None), getattr(message, 'file_path', None), 0, b'', ()))
        window.add_new_message(self.timestamp, self.bob, Origin.CONTACT, 'live')
        self.assertEqual(queue.get_nowait()[3], 'live')
        window.add_new_system_message(self.timestamp, 'confirmation')
        self.assertEqual(queue.get_nowait()[3], 'confirmation')
        self.assertTrue(queue.empty())

    def test_expired_delivery_has_no_effect_and_live_delivery_keeps_deadline(self) -> None:
        """Reject due messages before storing or queuing their plaintext."""
        now = int(self.timestamp.timestamp())
        for origin in (Origin.USER, Origin.CONTACT):
            for whisper in (False, True):
                with self.subTest(origin=origin, whisper=whisper):
                    queue: Queue[ReceiverGUIMessageQueueData] = Queue()
                    window = self.make_window(WindowUID.for_contact(self.alice), gui_message_queue=queue)
                    with patch('src.gui.receiver.backend_and_state.window_state.time.time', return_value=now):
                        for deadline in (now - 1, now):
                            window.add_new_message(self.timestamp, self.alice, origin, 'expired',
                                                   whisper=BoolIsWhisperedMessage(whisper),
                                                   delete_at=deadline)
                        self.assertEqual(window.message_log, {})
                        self.assertTrue(queue.empty())

                        for index, deadline in enumerate((now + 60, 0)):
                            timestamp = self.timestamp + timedelta(seconds=index)
                            window.add_new_message(timestamp, self.alice, origin, 'retained',
                                                   whisper=BoolIsWhisperedMessage(whisper),
                                                   delete_at=deadline)
                            message = window.message_log[timestamp]
                            assert isinstance(message, Message)
                            self.assertEqual(message.delete_at, deadline)
                            self.assertEqual(message.is_from_user, origin == Origin.USER)
                            self.assertEqual(message.is_whispered, whisper)
                            record = queue.get_nowait()
                            self.assertEqual(record[0], window.window_uid.raw_bytes)
                            self.assertEqual(record[3], 'retained')
                            self.assertEqual(record[-3], deadline)
                        self.assertEqual(len(window.message_log), 2)
                        self.assertTrue(queue.empty())

    def test_pruning_expires_active_and_inactive_windows_but_keeps_system_notices(self) -> None:
        """Prune every profile and group at the deadline without removing untimed rows."""
        now = int(self.timestamp.timestamp())
        windows = WindowList(self.settings, self.contacts, self.groups, self.payloads)
        targets = [windows.get_or_create_window(uid) for uid in
                   (WindowUID.for_contact(self.alice), WindowUID.for_contact(self.family), WindowUID.for_group(self.group))]
        windows.set_active_rx_window(targets[0].window_uid)
        with patch('src.gui.receiver.backend_and_state.window_state.time.time', return_value=now):
            for window in targets:
                for index, deadline in enumerate((now + 30, 0, now + 60)):
                    window.add_new_message(self.timestamp + timedelta(seconds=index), self.alice, Origin.CONTACT,
                                           f'message {index}', delete_at=deadline)
                window.add_new_system_message(self.timestamp + timedelta(seconds=3), 'Keep notice')
            windows.sys_msg_win.add_new_system_message(self.timestamp, 'Keep system log')

        windows.prune_expired_messages(now + 29)
        self.assertTrue(all(len(window.message_log) == 4 for window in targets))
        windows.prune_expired_messages(now + 30)
        for window in targets:
            self.assertEqual([message.msg_content for message in window], ['message 1', 'message 2', 'Keep notice'])
        self.assertTrue(targets[0].is_active)
        self.assertFalse(targets[1].is_active)
        windows.prune_expired_messages(now + 60)
        windows.prune_expired_messages(now + 60)
        for window in targets:
            self.assertEqual([message.msg_content for message in window], ['message 1', 'Keep notice'])
        self.assertEqual([message.msg_content for message in windows.sys_msg_win], ['Keep system log'])

    def test_system_messages_use_only_the_system_queue(self) -> None:
        """System-window rows cannot enter a conversation queue; contact-window system notices can."""
        system_queue, gui_queue = Queue(), Queue()
        system = self.make_window(WindowUID.system_messages(), system_message_queue=system_queue, gui_message_queue=gui_queue)
        system.add_new_system_message(self.timestamp, 'security warning')
        self.assertEqual(system_queue.get_nowait(), (self.timestamp, 'security warning'))
        self.assertTrue(gui_queue.empty())
        system.system_message_queue = None
        system.add_new_system_message(self.timestamp, 'local only')
        self.assertTrue(gui_queue.empty())

    def test_full_system_queue_retains_local_message_without_console_output(self) -> None:
        """Keep a full diagnostic queue from blocking reception or leaking into the GUI queue."""
        system_queue : Queue[tuple[datetime, str]]        = Queue(maxsize=1)
        gui_queue    : Queue[ReceiverGUIMessageQueueData] = Queue()
        system_queue.put_nowait((self.timestamp, 'Earlier diagnostic'))
        system = self.make_window(WindowUID.system_messages(), system_message_queue=system_queue,
                                  gui_message_queue=gui_queue)

        with patch('builtins.print') as output:
            system.add_new_system_message(self.timestamp, 'New diagnostic')

        output.assert_not_called()
        self.assertEqual(system_queue.get_nowait(), (self.timestamp, 'Earlier diagnostic'))
        self.assertTrue(system_queue.empty())
        self.assertTrue(gui_queue.empty())
        self.assertEqual([message.msg_content for message in system], ['New diagnostic'])

    def test_mark_read_advances_without_stdout(self) -> None:
        """Keep read progress explicit without rendering retained plaintext."""
        self.window.mark_read()
        self.window.add_new_message(self.timestamp, self.alice, Origin.CONTACT, 'one')
        self.window.add_new_message(self.timestamp + timedelta(seconds=1), self.bob, Origin.CONTACT, 'two')
        self.window.last_read_msg_timestamp = self.timestamp
        with patch('sys.stdout', new_callable=StringIO) as stdout:
            self.window.mark_read()
            self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(self.window.last_read_msg_timestamp, self.timestamp + timedelta(seconds=1))

    def test_window_collection_selects_exact_target_without_duplicate_creation_or_initial_notification(self) -> None:
        """Changing active windows deactivates the previous target and queues only the newly selected UID."""
        gui       = cast('ProcessQueue[ReceiverGUIMessageQueueData]', cast(object, Queue()))
        selection = cast('ProcessQueue[bytes]', cast(object, Queue()))
        windows = WindowList(self.settings, self.contacts, self.groups, self.payloads,
                             gui_message_queue=gui, window_selection_queue=selection)
        self.assertEqual(len(windows), 5)
        self.assertTrue(selection.empty())
        self.assertIs(windows.active_win, windows.sys_msg_win)
        alice = windows.get_or_create_window(WindowUID.for_contact(self.alice))
        self.assertIn(alice, list(windows))
        windows.set_active_rx_window(alice.window_uid)
        self.assertIs(windows.active_win, alice)
        self.assertTrue(alice.is_active)
        self.assertFalse(windows.sys_msg_win.is_active)
        self.assertEqual(selection.get_nowait(), alice.window_uid.raw_bytes)
        windows.set_active_rx_window(WindowUID.for_contact(self.family), notify_gui=False)
        self.assertFalse(alice.is_active)
        self.assertTrue(selection.empty())
        windows.remove_window(alice.window_uid)
        self.assertFalse(windows.has_window(alice.window_uid))
        windows.remove_window(alice.window_uid)
        recreated = windows.get_or_create_window(alice.window_uid)
        self.assertIsNot(recreated, alice)
        self.assertIs(windows.get_or_create_window(alice.window_uid), recreated)
        windows.window_selection_queue = None
        windows.set_active_rx_window(alice.window_uid)
        terminal = WindowList(self.settings, self.contacts, self.groups, self.payloads)
        terminal.set_active_rx_window(alice.window_uid)
        self.assertIsInstance(terminal.active_win, RxWindow)
        self.assertEqual(terminal.active_win.window_uid, alice.window_uid)

    def test_file_transfer_snapshot_uses_profile_scoped_sender_and_ignores_missing_metadata_or_deleted_contacts(self) -> None:
        """Transfers from Alice in different profiles receive distinct conversation UIDs."""
        def key(contact):
            """Retain both authenticated identity components from the payload key."""
            return SimpleNamespace(contact_pub_key=contact.onion_pub_key, profile_pub_key=contact.profile_pub_key)
        payload = Mock()
        payload.__len__ = Mock(return_value=3)
        payload.transfer_metadata = ('report.txt', '4 KB', 12)
        missing = Mock(transfer_metadata=None)
        self.payloads.iter_contact_file_payloads.return_value = [(key(self.alice), missing), (key(self.alice), payload),
                                                               (key(self.family), payload), (key(self.bob), payload)]
        def lookup(pub_key, profile):
            """Resolve surviving profile contacts; Bob has been removed during reception."""
            if pub_key == self.bob.onion_pub_key:
                raise KeyError(pub_key)
            return self.alice if profile == self.alice.profile_pub_key else self.family
        self.contacts.get_contact_by_pub_key.side_effect = lookup
        windows = WindowList(self.settings, self.contacts, self.groups, self.payloads)
        rows = windows.file_transfer_snapshot()
        self.assertEqual(rows, [('report.txt', '4 KB', 'Alice', ' 25.00%', .25, str(WindowUID.for_contact(contact)))
                                for contact in (self.alice, self.family)])
        first, second = rows
        assert isinstance(first, tuple) and isinstance(second, tuple)
        self.assertNotEqual(first[-1], second[-1])
