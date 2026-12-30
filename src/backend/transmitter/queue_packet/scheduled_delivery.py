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

from dataclasses import replace
from datetime import datetime
from queue import Empty
from time import time
from typing import Optional as O, TYPE_CHECKING
from uuid import UUID, uuid4

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.backend.transmitter.queue_packet.outbound_delivery import queue_text_message
from src.backend.transmitter.queue_packet.queue_packet import GeneratedMessageWindow
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, KexStatus, PayloadType
from src.database.db_scheduled_messages import ScheduledMessage, validate_send_time

if TYPE_CHECKING:
    from collections.abc import Iterator

    from src.backend.transmitter.queue_packet.queue_packet import PacketWindow
    from src.common.entities.contact import Contact
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_onion import OnionService
    from src.database.db_scheduled_messages import ScheduledMessages
    from src.database.db_settings import Settings


class ScheduledDeliveryBackend:
    """Queue scheduled text through the current sender without selecting a conversation."""

    scheduled_messages : 'ScheduledMessages'
    queues             : 'TxQueue'
    settings           : 'Settings'
    contact_list       : 'ContactList'
    group_list         : 'GroupList'
    onion_service      : 'OnionService'
    local_key_db       : 'LocalKeyDB'
    window             : 'PacketWindow'

    _history_awaiting_schedule_removal : dict[UUID, MessageHistoryDisplay]
    _scheduled_delivery_paused         : bool

    def scheduled_window(self, recipient: str | GroupID) -> O[WindowUID]:
        """Resolve a contact or group conversation under the active profile."""
        profile = self.onion_service.profiles.active_profile_pub_key
        if isinstance(recipient, GroupID):
            if self.group_list.has_group_id(recipient, profile):
                return WindowUID.for_profile_group(profile, recipient)
            return None

        contact = OnionPublicKeyContact.from_onion_address(recipient)
        if self.contact_list.has_onion_pub_key(contact, profile):
            return WindowUID.for_profile_contact(profile, contact)
        return None

    def has_scheduled_messages(self, window_uid: WindowUID) -> bool:
        """Expose schedule existence for the clock button."""
        return self.scheduled_messages.has_for_window(window_uid)

    def scheduled_messages_for(self, window_uid: WindowUID) -> tuple[ScheduledMessage, ...]:
        """Read a conversation's scheduled messages for the authorized view."""
        return self.scheduled_messages.for_window(window_uid)

    def schedule_message(self,
                         window_uid : WindowUID,
                         text       : str,
                         send_at    : int,
                         ) -> None:
        """Persist an authorized draft for a conversation under its original profile."""
        validate_send_time(send_at)
        if not text.strip() or len(text) > FieldLength.MESSAGE_MAX_LEN:
            raise ValidationError(f'Enter a message of at most {FieldLength.MESSAGE_MAX_LEN:,} characters.')

        try:
            recipient = self._scheduled_recipient(window_uid)
        except KeyError as error:
            raise ValidationError('The conversation is no longer available.') from error
        if recipient.profile_pub_key != self.onion_service.profiles.active_profile_pub_key:
            raise ValidationError('The sending profile changed.')

        message = ScheduledMessage(schedule_id = uuid4(),
                                   send_at     = send_at,
                                   profile     = recipient.profile_pub_key,
                                   window_uid  = window_uid,
                                   text        = text)
        self.scheduled_messages.save(message)
        self._publish_next_send_time()

    def reschedule_message(self,
                           window_uid  : WindowUID,
                           schedule_id : UUID,
                           send_at     : int,
                           ) -> None:
        """Change the deadline of an authorized, still-pending message."""
        validate_send_time(send_at)
        message = self._scheduled_message(window_uid, schedule_id)
        if schedule_id in self._history_awaiting_schedule_removal:
            raise ValidationError('This message has already been queued.')

        rescheduled = replace(message, send_at=send_at)
        self.scheduled_messages.save(rescheduled)
        self._publish_next_send_time()

    def delete_scheduled_message(self,
                                 window_uid  : WindowUID,
                                 schedule_id : UUID,
                                 ) -> None:
        """Remove a scheduled message from its original conversation."""
        self._scheduled_message(window_uid, schedule_id)
        self._remove_scheduled_message(schedule_id)

    def send_scheduled_message(self,
                               window_uid  : WindowUID,
                               schedule_id : UUID,
                               ) -> MessageHistoryDisplay:
        """Queue a scheduled message immediately when delivery is possible."""
        message     = self._scheduled_message(window_uid, schedule_id)
        history_row = self._queue_scheduled_message(message)
        if history_row is None:
            raise SoftError('This conversation cannot receive the scheduled message right now.', output=False)
        return history_row

    def poll_scheduled_messages(self) -> 'Iterator[tuple[WindowUID, MessageHistoryDisplay]]':
        """Queue eligible messages when the scheduler wakes the backend."""
        if self._scheduled_delivery_paused:
            return

        try:
            self.queues.scheduled_messages_due.get_nowait()
        except Empty:
            return

        due_messages = self.scheduled_messages.due(time())
        for message in due_messages:
            history_row = self._queue_scheduled_message(message)
            if history_row is not None:
                yield message.window_uid, history_row

    def _scheduled_recipient(self, window_uid: WindowUID) -> 'Contact | Group':
        """Look up the profile's conversation in the contact or group store."""
        try:
            return self.contact_list.get_contact_by_window_uid(window_uid)
        except KeyError:
            return self.group_list.get_group_by_window_uid(window_uid)

    def _scheduled_message(self,
                           window_uid  : WindowUID,
                           schedule_id : UUID,
                           ) -> ScheduledMessage:
        """Check that the requested record belongs to the open scheduled view."""
        message        = self.scheduled_messages.get(schedule_id)
        active_profile = self.onion_service.profiles.active_profile_pub_key
        if message.window_uid != window_uid or message.profile != active_profile:
            raise ValidationError('The scheduled message belongs to a different conversation.')
        return message

    def _queue_scheduled_message(self, message: ScheduledMessage) -> O[MessageHistoryDisplay]:
        """Queue the message and persist its removal, even after a failed removal retry."""
        if message.profile != self.onion_service.profiles.active_profile_pub_key:
            return None

        # Retry a failed database removal without queueing the message again.
        history_row = self._history_awaiting_schedule_removal.get(message.schedule_id)
        if history_row is None:
            delivery_window = self._scheduled_delivery_window(message)
            if delivery_window is None:
                return None
            history_row = self._queue_scheduled_text(delivery_window, message)
            self._history_awaiting_schedule_removal[message.schedule_id] = history_row

        self._remove_scheduled_message(message.schedule_id)
        return history_row

    def _queue_scheduled_text(self,
                              delivery_window : GeneratedMessageWindow,
                              message         : ScheduledMessage,
                              ) -> MessageHistoryDisplay:
        """Queue text and build the transcript row from the accepted request."""
        timestamp = datetime.now()
        queued    = queue_text_message(self.settings, self.queues, delivery_window, message.text, timestamp)
        return MessageHistoryDisplay(timestamp       = timestamp,
                                     sender          = 'You',
                                     content         = message.text,
                                     whisper         = False,
                                     cancel_batch_id = queued.cancel_batch_id,
                                     cancel_kind     = PayloadType.MESSAGE,
                                     is_from_user    = True,
                                     delete_at       = queued.delete_at,
                                     message_id      = queued.message_id)

    def _scheduled_delivery_window(self, message: ScheduledMessage) -> O[GeneratedMessageWindow]:
        """Resolve the conversation and check its current recipients and masking lock."""
        if not self.local_key_db.has_keyset or not self.onion_service.is_delivered:
            return None

        try:
            recipient = self._scheduled_recipient(message.window_uid)
        except KeyError:
            return None
        if recipient.profile_pub_key != message.profile:
            return None

        masking_uid = self.window.traffic_masking_uid
        if self.settings.traffic_masking and masking_uid != message.window_uid.raw_bytes:
            return None

        group      = recipient if isinstance(recipient, Group) else None
        recipients = list(recipient) if isinstance(recipient, Group) else [recipient]
        if not recipients:
            return None
        for contact in recipients:
            if contact.is_blocked or contact.kex_status in (KexStatus.PUB_KEY_PENDING, KexStatus.PSK_NO_RX_PSK):
                return None

        return GeneratedMessageWindow(message.window_uid, recipients, group=group, traffic_masking_uid=masking_uid)

    def _remove_scheduled_message(self, schedule_id: UUID) -> None:
        """Commit removal before forgetting that the normal queue accepted the message."""
        self.scheduled_messages.delete(schedule_id)
        self._history_awaiting_schedule_removal.pop(schedule_id, None)
        self._publish_next_send_time()

    def _publish_next_send_time(self) -> None:
        """Tell the scheduler when it next needs to wake the backend."""
        next_send_at = self.scheduled_messages.next_send_at()
        self.queues.scheduled_message_deadline.put(next_send_at)
