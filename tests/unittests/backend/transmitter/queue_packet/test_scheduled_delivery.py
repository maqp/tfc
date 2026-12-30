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

from dataclasses import replace
from queue import Queue
from unittest.mock import Mock, patch
from uuid import UUID

from src.backend.transmitter.queue_packet.scheduled_delivery import ScheduledDeliveryBackend
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.payload import MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import TxQueue
from src.common.statics import FieldLength, KexStatus, MessageHeader, PayloadType
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolLogMessages,
    BoolShowNotifications,
    BoolTrafficMasking,
    IntMaxNumberOfGroupMembers,
    IntSelfDestructMsgTimer,
)
from src.common.utils.encoding import int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_local_key import LocalKeyDB
from src.database.db_onion import OnionService
from src.database.db_scheduled_messages import ScheduledMessage, ScheduledMessages
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact, nick_to_profile_pub_key


class TestScheduledDeliveryBackend(unittest.TestCase):
    """Test schedule operations and queue delivery under the active sending profile."""

    def setUp(self) -> None:
        """Install deterministic queues, real conversations, and isolated stores."""
        self.alice     = create_contact()
        self.window    = WindowUID.for_contact(self.alice)
        self.message   = ScheduledMessage(UUID(int=1), 200, self.alice.profile_pub_key,
                                          self.window, 'Hyvää päivää')

        self.schedules = Mock(spec=ScheduledMessages)
        self.contacts  = Mock(spec=ContactList)
        self.groups    = Mock(spec=GroupList)
        self.onion     = Mock(spec=OnionService)
        self.local_key = Mock(spec=LocalKeyDB)
        self.settings  = Settings.__new__(Settings)
        self.backend   = ScheduledDeliveryBackend()

        self.schedules.get.return_value = self.message
        self.schedules.next_send_at.return_value = None
        self.contacts.get_contact_by_window_uid.return_value = self.alice
        self.groups.get_group_by_window_uid.side_effect = KeyError
        self.onion.profiles.active_profile_pub_key = self.alice.profile_pub_key
        self.onion.is_delivered = True
        self.local_key.has_keyset = True
        self.settings.traffic_masking = BoolTrafficMasking(False)
        self.settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(10)

        self.backend.scheduled_messages = self.schedules
        self.backend.contact_list       = self.contacts
        self.backend.group_list         = self.groups
        self.backend.onion_service      = self.onion
        self.backend.local_key_db       = self.local_key
        self.backend.settings           = self.settings
        self.backend.window             = TxWindow(self.contacts, self.groups)

        self.backend._scheduled_delivery_paused = False
        self.backend._history_awaiting_schedule_removal = {}
        with patch('src.common.queues.Queue', Queue):
            self.backend.queues = TxQueue()

    def test_lookup_checks_contact_and_group_under_active_profile(self) -> None:
        """Return a profile-scoped window only when its recipient exists."""
        group_id = GroupID(b'GRP1')
        profile  = self.alice.profile_pub_key
        address  = self.alice.onion_pub_key.onion_address

        self.contacts.has_onion_pub_key.side_effect = [True, False]
        self.groups.has_group_id.side_effect = [True, False]

        self.assertEqual(self.backend.scheduled_window(address), self.window)
        self.assertIsNone(self.backend.scheduled_window(address))
        self.assertEqual(self.backend.scheduled_window(group_id), WindowUID.for_profile_group(profile, group_id))
        self.assertIsNone(self.backend.scheduled_window(group_id))

        self.contacts.has_onion_pub_key.assert_called_with(self.alice.onion_pub_key, profile)
        self.groups.has_group_id.assert_called_with(group_id, profile)

    def test_schedule_reschedule_and_delete_publish_the_earliest_deadline(self) -> None:
        """Save exact text and update the scheduler after each committed change."""
        self.schedules.next_send_at.side_effect    = [200, 250, None]
        self.schedules.for_window.return_value     = (self.message,)
        self.schedules.has_for_window.return_value = True

        with patch('src.database.db_scheduled_messages.time', return_value=100), \
                patch('src.backend.transmitter.queue_packet.scheduled_delivery.uuid4',
                      return_value=self.message.schedule_id):
            self.backend.schedule_message(self.window, self.message.text, 200)
            self.schedules.save.assert_called_once_with(self.message)
            self.assertEqual(self.backend.queues.scheduled_message_deadline.get_nowait(), 200)

            self.assertTrue(self.backend.has_scheduled_messages(self.window))
            self.assertEqual(self.backend.scheduled_messages_for(self.window), (self.message,))
            self.schedules.has_for_window.assert_called_once_with(self.window)
            self.schedules.for_window.assert_called_once_with(self.window)

            self.backend.reschedule_message(self.window, self.message.schedule_id, 250)
            self.schedules.save.assert_called_with(replace(self.message, send_at=250))
            self.assertEqual(self.backend.queues.scheduled_message_deadline.get_nowait(), 250)

        self.backend.delete_scheduled_message(self.window, self.message.schedule_id)
        self.schedules.delete.assert_called_once_with(self.message.schedule_id)
        self.assertIsNone(self.backend.queues.scheduled_message_deadline.get_nowait())

    def test_schedule_rejects_invalid_drafts_and_unavailable_conversations(self) -> None:
        """Reject invalid text, a deleted conversation, and an inactive sending profile."""
        with patch('src.database.db_scheduled_messages.time', return_value=100):
            for text in ('  ', 'x' * (FieldLength.MESSAGE_MAX_LEN + 1)):
                with self.assertRaisesRegex(ValidationError, 'Enter a message'):
                    self.backend.schedule_message(self.window, text, 200)

            self.contacts.get_contact_by_window_uid.side_effect = KeyError
            with self.assertRaisesRegex(ValidationError, 'conversation is no longer available'):
                self.backend.schedule_message(self.window, self.message.text, 200)

            self.contacts.get_contact_by_window_uid.side_effect = None
            self.onion.profiles.active_profile_pub_key = nick_to_profile_pub_key('Personal')
            with self.assertRaisesRegex(ValidationError, 'sending profile changed'):
                self.backend.schedule_message(self.window, self.message.text, 200)

        self.schedules.save.assert_not_called()
        self.assertTrue(self.backend.queues.scheduled_message_deadline.empty())

    def test_mutation_rejects_a_record_from_another_window_or_profile(self) -> None:
        """Authorize the schedule against both its conversation and its sending profile."""
        other_window = WindowUID.for_contact(create_contact('Bob'))
        schedule_id  = self.message.schedule_id

        with self.assertRaisesRegex(ValidationError, 'different conversation'):
            self.backend.delete_scheduled_message(other_window, schedule_id)

        self.onion.profiles.active_profile_pub_key = nick_to_profile_pub_key('Personal')
        with self.assertRaisesRegex(ValidationError, 'different conversation'):
            self.backend.send_scheduled_message(self.window, schedule_id)

        self.schedules.delete.assert_not_called()
        self.assertTrue(self.backend.queues.message_packet.empty())

    def test_immediate_send_returns_the_transcript_row_for_the_queued_packet(self) -> None:
        """Use the stored conversation and retain the normal message's identity and expiry."""
        self.alice.self_destruct_msg_timer = IntSelfDestructMsgTimer(60)

        row = self.backend.send_scheduled_message(self.window, self.message.schedule_id)

        packet, profile, contact, _, _, uid, _, _, _, _ = self.backend.queues.message_packet.get_nowait()
        payload = MessagePayload([packet]).assemble_message_packet()
        self.assertEqual((profile, contact, bytes(uid)), (self.alice.profile_pub_key, self.alice.onion_pub_key,
                                                          self.window.raw_bytes))
        self.assertEqual(payload, b'\x00' + row.message_id + bytes(MessageHeader.PRIVATE_MESSAGE)
                         + int_to_bytes(row.delete_at) + self.message.text.encode())
        self.assertEqual(row.delete_at, int(row.timestamp.timestamp()) + 60)
        self.assertEqual((row.sender, row.content, row.whisper), ('You', self.message.text, False))
        self.assertTrue(row.is_from_user)
        self.assertEqual(row.cancel_kind, PayloadType.MESSAGE)
        self.schedules.delete.assert_called_once_with(self.message.schedule_id)

    def test_poll_waits_for_a_wakeup_and_preserves_other_profiles_schedules(self) -> None:
        """Publish only due rows queued under the active profile after delivery resumes."""
        queues = self.backend.queues
        self.assertEqual(list(self.backend.poll_scheduled_messages()), [])
        self.schedules.due.assert_not_called()

        queues.scheduled_messages_due.put(True)
        self.backend._scheduled_delivery_paused = True
        self.assertEqual(list(self.backend.poll_scheduled_messages()), [])
        self.schedules.due.assert_not_called()

        inactive = replace(self.message, schedule_id=UUID(int=2), profile=nick_to_profile_pub_key('Personal'))
        self.schedules.due.return_value = [inactive, self.message]
        self.backend._scheduled_delivery_paused = False
        with patch('src.backend.transmitter.queue_packet.scheduled_delivery.time', return_value=200):
            rows = list(self.backend.poll_scheduled_messages())
        self.assertEqual([(uid, row.content) for uid, row in rows], [(self.window, self.message.text)])
        self.schedules.due.assert_called_once_with(200)
        self.schedules.delete.assert_called_once_with(self.message.schedule_id)
        self.assertTrue(queues.scheduled_messages_due.empty())

    def test_removal_retry_never_queues_the_same_message_twice(self) -> None:
        """Keep the queued history row across a failed removal and reject rescheduling."""
        self.schedules.delete.side_effect = [OSError('write failed'), None]
        schedule_id = self.message.schedule_id
        with self.assertRaisesRegex(OSError, 'write failed'):
            self.backend.send_scheduled_message(self.window, schedule_id)
        self.backend.queues.message_packet.get_nowait()
        self.assertTrue(self.backend.queues.scheduled_message_deadline.empty())

        with patch('src.database.db_scheduled_messages.time', return_value=100):
            with self.assertRaisesRegex(ValidationError, 'already been queued'):
                self.backend.reschedule_message(self.window, schedule_id, 250)
        self.schedules.save.assert_not_called()

        row = self.backend.send_scheduled_message(self.window, schedule_id)
        self.assertEqual(row.content, self.message.text)
        self.assertEqual(self.schedules.delete.call_count, 2)
        self.assertTrue(self.backend.queues.message_packet.empty())
        self.assertIsNone(self.backend.queues.scheduled_message_deadline.get_nowait())

    def test_immediate_send_defers_while_delivery_requirements_are_unmet(self) -> None:
        """Retain drafts while keys, recipient state, or the masking lock prevent delivery."""
        schedule_id = self.message.schedule_id

        self.local_key.has_keyset = False
        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(self.window, schedule_id)
        self.local_key.has_keyset = True

        self.onion.is_delivered = False
        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(self.window, schedule_id)
        self.onion.is_delivered = True

        self.contacts.get_contact_by_window_uid.side_effect = KeyError
        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(self.window, schedule_id)
        self.contacts.get_contact_by_window_uid.side_effect = None

        self.contacts.get_contact_by_window_uid.return_value = create_contact(profile_name='Personal')
        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(self.window, schedule_id)
        self.contacts.get_contact_by_window_uid.return_value = self.alice

        self.settings.traffic_masking = BoolTrafficMasking(True)
        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(self.window, schedule_id)

        self.schedules.delete.assert_not_called()
        self.assertTrue(self.backend.queues.message_packet.empty())
        self.assertTrue(self.backend.queues.tm_message_packet.empty())

    def test_group_delivery_requires_all_members_to_be_eligible(self) -> None:
        """Defer empty or ineligible groups, then route to every eligible member."""
        members: list[Contact] = []
        group = Group(group_name      = GroupName('Friends'),
                      group_id        = GroupID(b'GRP1'),
                      log_messages    = BoolLogMessages(True),
                      notifications   = BoolShowNotifications(True),
                      members         = members,
                      settings        = self.settings,
                      store_groups    = Mock(),
                      profile_pub_key = self.alice.profile_pub_key)

        group_window = WindowUID.for_group(group)
        message      = replace(self.message, window_uid=group_window)
        bob          = create_contact('Bob')

        self.contacts.get_contact_by_window_uid.side_effect = KeyError
        self.groups.get_group_by_window_uid.side_effect = None
        self.groups.get_group_by_window_uid.return_value = group
        self.schedules.get.return_value = message

        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(group_window, message.schedule_id)
        members.extend([self.alice, bob])

        bob.is_blocked = BoolContactIsBlocked(True)
        with self.assertRaisesRegex(SoftError, 'cannot receive'):
            self.backend.send_scheduled_message(group_window, message.schedule_id)
        bob.is_blocked = BoolContactIsBlocked(False)

        for status in (KexStatus.PUB_KEY_PENDING, KexStatus.PSK_NO_RX_PSK):
            with self.subTest(status=status):
                bob.kex_status = status
                with self.assertRaisesRegex(SoftError, 'cannot receive'):
                    self.backend.send_scheduled_message(group_window, message.schedule_id)
        self.schedules.delete.assert_not_called()
        self.assertTrue(self.backend.queues.message_packet.empty())

        bob.kex_status = KexStatus.NONE
        row = self.backend.send_scheduled_message(group_window, message.schedule_id)

        queues  = self.backend.queues
        packets = [queues.message_packet.get_nowait(), queues.message_packet.get_nowait()]
        self.assertEqual([packet[2] for packet in packets], [self.alice.onion_pub_key, bob.onion_pub_key])
        self.assertEqual([bytes(packet[5]) for packet in packets], [group_window.raw_bytes] * 2)
        self.assertEqual(row.content, message.text)
        self.schedules.delete.assert_called_once_with(message.schedule_id)
