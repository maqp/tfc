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

import os
import time

from collections.abc import Iterable, Iterator
from datetime import datetime
from queue import Full
from typing import Optional as O, TYPE_CHECKING, TypeAlias

from src.backend.receiver.files.contact_file_reception import PendingContactFiles
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.message_revision import MessageRevision
from src.common.entities.window_name import WindowName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError
from src.common.statics import CryptoVarLength, FieldLength, Origin, WindowType, WinSelectHeader
from src.common.types_custom import BoolIsWhisperedMessage, BytesMessageID

if TYPE_CHECKING:
    from multiprocessing.queues import Queue

    from src.backend.receiver.messages.ratchet_catchup import RatchetCatchup
    from src.backend.receiver.payload_buffer import PayloadBuffer
    from src.common.entities.confirm_code import ConfirmationCode
    from src.common.entities.contact import Contact
    from src.common.entities.group import Group
    from src.common.types_compound import FileTransferStatusQueueData
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_settings import Settings


class Message:
    """One contact or group message retained in a Receiver window."""

    def __init__(self,
                 timestamp    : datetime,
                 contact      : 'Contact',
                 msg_origin   : Origin,
                 msg_content  : str,
                 is_whispered : BoolIsWhisperedMessage,
                 is_event_msg : bool,
                 file_name    : O[str]         = None,
                 file_size    : O[str]         = None,
                 file_path    : O[str]         = None,
                 delete_at    : int            = 0,
                 message_id   : BytesMessageID = BytesMessageID(b''),
                 ) -> None:
        """Create one contact or group message."""
        self.contact      = contact
        self.msg_origin   = msg_origin
        self.timestamp    = timestamp
        self.msg_content  = msg_content
        self.is_whispered = is_whispered
        self.is_event_msg = is_event_msg
        self.file_name    = file_name
        self.file_size    = file_size
        self.file_path    = file_path
        self.delete_at    = delete_at
        self.message_id   = message_id

        self.revisions : tuple[MessageRevision, ...] = ()

    def apply_edit(self,
                   contact    : 'Contact',
                   origin     : Origin,
                   message_id : BytesMessageID,
                   content    : str,
                   whisper    : BoolIsWhisperedMessage,
                   delete_at  : int,
                   *,
                   timestamp  : datetime,
                   ) -> bool:
        """Replace text only when the edit matches its authenticated author."""
        if (self.message_id != message_id or self.msg_origin != origin
                or self.contact.profile_pub_key != contact.profile_pub_key
                or self.is_event_msg or self.file_name is not None
                or self.is_whispered != whisper or self.delete_at != delete_at):
            return False
        # Outgoing group copies can arrive through different members' keys.
        if origin == Origin.CONTACT and self.contact.onion_pub_key != contact.onion_pub_key:
            return False
        if self.delete_at and self.delete_at <= int(time.time()):
            return False
        revisions = self.revisions or (MessageRevision(self.timestamp, self.msg_content),)

        self.revisions   = (*revisions, MessageRevision(timestamp, content))
        self.msg_content = content
        return True

    @property
    def is_system_message(self) -> bool:
        """Return whether this is a system message."""
        return False

    @property
    def is_from_user(self) -> bool:
        """Return True if the message is from the user."""
        return self.msg_origin == Origin.USER


class SystemMessage:
    """One system message retained in the Receiver system window."""

    def __init__(self,
                 timestamp   : datetime,
                 msg_content : str,
                 ) -> None:
        """Create one Receiver system message."""
        self.timestamp    = timestamp
        self.msg_content  = msg_content
        self.is_whispered = False
        self.is_event_msg = False

    @property
    def is_system_message(self) -> bool:
        """Return whether this is a system message."""
        return True


ReceiverWindowMessage       : TypeAlias = Message | SystemMessage
ReceiverGUIMessageQueueData : TypeAlias = tuple[bytes, datetime, str, str, bool, bool, bool, bool,
                                                O[str], O[str], O[str], int, BytesMessageID,
                                                tuple[MessageRevision, ...]]


class RxWindow:
    """Retain the ephemeral message log and publish Receiver GUI events.

    System messages use their own dedicated window.
    """

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 settings             : 'Settings',
                 contact_list         : 'ContactList',
                 group_list           : 'GroupList',
                 payload_buffer       : 'PayloadBuffer',
                 window_uid           : WindowUID,
                 system_message_queue : O['Queue[tuple[datetime, str]]']        = None,
                 gui_message_queue    : O['Queue[ReceiverGUIMessageQueueData]'] = None,
                 ) -> None:
        """Create a new RxWindow object."""
        self.contact_list   = contact_list
        self.group_list     = group_list
        self.settings       = settings
        self.payload_buffer = payload_buffer
        self.window_uid     = window_uid

        self.system_message_queue = system_message_queue
        self.gui_message_queue    = gui_message_queue

        self.contact : O['Contact'] = None
        self.group   : O['Group']   = None

        self.is_active    = False
        self.group_msg_id = os.urandom(FieldLength.GROUP_MSG_ID)

        self.message_log : dict[datetime, ReceiverWindowMessage] = {}

        self.last_read_msg_timestamp = datetime.now()

        self.pending_psk_confirmation : O[tuple[bytes, 'ConfirmationCode']] = None

    def refresh_window_selection(self) -> None:
        """Resolve the window UID to the current contact or group object."""
        self.contact = None
        self.group   = None

        raw_uid = self.window_uid.raw_bytes

        if raw_uid == WinSelectHeader.SYSTEM_MESSAGES:
            return

        if len(raw_uid) == CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:
            try:
                self.contact = self.contact_list.get_contact_by_window_uid(self.window_uid)
                return
            except (KeyError, StopIteration):
                pass
            try:
                self.group = self.group_list.get_group_by_window_uid(self.window_uid)
            except (KeyError, StopIteration):
                pass

    def __len__(self) -> int:
        """Return number of message tuples in the message log."""
        return len(self.message_log)

    @property
    def ts_most_recent_message(self) -> datetime:
        """Get the timestamp of the most recent message."""
        return max(self.message_log)

    def __iter__(self) -> Iterator[ReceiverWindowMessage]:
        """Iterate over window's message log."""
        yield from self.message_log.values()

    @property
    def window_contacts(self) -> list['Contact']:
        """Get the window contacts as a list."""
        self.refresh_window_selection()
        if self.contact is not None:
            return [self.contact]
        if self.group is not None:
            return list(self.group)
        return []

    @property
    def is_contact_window(self) -> bool:
        """Return True if the window is a contact window."""
        self.refresh_window_selection()
        return self.contact is not None

    @property
    def is_group_window(self) -> bool:
        """Return True if the window is a group window."""
        self.refresh_window_selection()
        return self.group is not None

    @property
    def is_chat_window(self) -> bool:
        """Return True if the window is a chat window."""
        return self.is_contact_window or self.is_group_window

    @property
    def is_system_msg_window(self) -> bool:
        """Return True if the window is for system messages."""
        return self.window_uid == WindowUID.system_messages()

    @property
    def window_type(self) -> WindowType:
        """Return the window type."""
        if   self.is_system_msg_window: return WindowType.SYSTEM_MESSAGES
        elif self.is_contact_window:    return WindowType.CONTACT
        elif self.is_group_window:      return WindowType.GROUP
        else: raise CriticalError('Unable to determine window type.')

    @property
    def window_type_hr(self) -> str:
        """Return printable string for the window type."""
        return self.window_type

    @property
    def message_log_selection(self) -> MessageLogSelection:
        """Capture the selected message-log target and display name."""
        self.refresh_window_selection()
        if self.is_system_msg_window: return MessageLogSelection.for_system_messages()
        if self.contact is not None:  return MessageLogSelection.for_contact(self.contact)
        if self.group   is not None:  return MessageLogSelection.for_group(self.group)
        raise CriticalError('Unable to determine message log selection.')

    @property
    def window_name(self) -> WindowName:
        """Get window name."""
        self.refresh_window_selection()
        if   self.is_system_msg_window: return WindowName(WindowType.SYSTEM_MESSAGES.capitalize())
        elif self.contact is not None:  return WindowName(self.contact.nick.value)
        elif self.group   is not None:  return WindowName(self.group.group_name.value)
        else: raise CriticalError('Unable to determine window name.')

    @property
    def log_messages(self) -> bool:
        """Return True if logging of messages is enabled for the window."""
        self.refresh_window_selection()
        if   self.group   is not None: return self.group.log_messages
        elif self.contact is not None: return self.contact.log_messages
        else: raise CriticalError('Invalid window to fetch message logging setting value.')

    def clear_message_log(self) -> None:
        """Clear the window's ephemeral message log."""
        self.message_log.clear()

    def clear_confirmation_code(self) -> None:
        """Remove key-exchange confirmation codes and retain other messages."""
        for timestamp, message in tuple(self.message_log.items()):
            if isinstance(message, SystemMessage) and 'Confirmation code (to Transmitter):' in message.msg_content:
                del self.message_log[timestamp]

    def add_new_message(self,
                        timestamp   : 'datetime',
                        contact     : 'Contact',
                        origin      : Origin,
                        msg_content : str,
                        whisper     : BoolIsWhisperedMessage = BoolIsWhisperedMessage(False),
                        event_msg   : bool                   = False,
                        file_name   : O[str]                 = None,
                        file_size   : O[str]                 = None,
                        file_path   : O[str]                 = None,
                        delete_at   : int                    = 0,
                        message_id  : BytesMessageID         = BytesMessageID(b''),
                        ) -> None:
        """Retain a message and publish it to the Receiver GUI."""
        if delete_at and delete_at <= int(time.time()):
            return
        message = Message(timestamp,
                          contact,
                          origin,
                          msg_content,
                          whisper,
                          event_msg,
                          file_name,
                          file_size,
                          file_path,
                          delete_at,
                          message_id)
        self.message_log[timestamp] = message
        self.queue_gui_message(message)

    def edit_message(self,
                     contact    : 'Contact',
                     origin     : Origin,
                     message_id : BytesMessageID,
                     content    : str,
                     whisper    : BoolIsWhisperedMessage,
                     delete_at  : int,
                     *,
                     timestamp  : datetime,
                     ) -> bool:
        """Replace a retained message and publish its original timestamp."""
        for message in self.message_log.values():
            if not isinstance(message, Message):
                continue
            edited = message.apply_edit(contact, origin, message_id, content, whisper, delete_at, timestamp=timestamp)
            if not edited:
                continue
            self.queue_gui_message(message)
            if self.gui_message_queue is None:
                self.mark_read()
            return True
        return False

    def add_new_system_message(self,
                               timestamp   : 'datetime',
                               msg_content : str,
                               ) -> None:
        """Retain a system message and publish it to the appropriate GUI queue."""
        message = SystemMessage(timestamp, msg_content)
        self.message_log[timestamp] = message

        if self.is_system_msg_window and self.system_message_queue is not None:
            # Keep output responsive to master-key management while the GUI is paused.
            try:
                self.system_message_queue.put_nowait((timestamp, msg_content))
            except Full:
                pass
        else:
            self.queue_gui_message(message)

    def queue_gui_message(self, message: ReceiverWindowMessage) -> None:
        """Queue a Receiver message for the GUI ephemeral message log."""
        if self.gui_message_queue is None:
            return

        # Resolve the sender and file metadata from the concrete message variant.
        if isinstance(message, SystemMessage):
            if self.is_system_msg_window:
                return
            sender       = 'System'
            is_from_user = False
            file_name    = None
            file_size    = None
            file_path    = None
        elif message.is_event_msg:
            sender       = message.contact.nick.value if message.file_name is not None else 'Event'
            is_from_user = False
            file_name    = message.file_name
            file_size    = message.file_size
            file_path    = message.file_path
        else:
            sender       = 'You' if message.is_from_user else message.contact.nick.value
            is_from_user = message.is_from_user
            file_name    = message.file_name
            file_size    = message.file_size
            file_path    = message.file_path

        # Mark whispered contact messages without changing their authenticated content.
        if message.is_whispered and not message.is_event_msg:
            sender = f'{sender} (whisper)'

        self.gui_message_queue.put((self.window_uid.raw_bytes,
                                    message.timestamp,
                                    sender,
                                    message.msg_content,
                                    bool(message.is_whispered),
                                    bool(message.is_system_message),
                                    bool(message.is_event_msg),
                                    is_from_user,
                                    file_name,
                                    file_size,
                                    file_path,
                                    0 if isinstance(message, SystemMessage) else message.delete_at,
                                    BytesMessageID(b'') if isinstance(message, SystemMessage) else message.message_id,
                                    () if isinstance(message, SystemMessage) else message.revisions))

    def mark_read(self) -> None:
        """Mark every retained message as read without rendering its contents."""
        if self.message_log:
            self.last_read_msg_timestamp = self.ts_most_recent_message


class WindowList(Iterable[RxWindow]):
    """Own the Receiver windows and the currently active conversation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 settings               : 'Settings',
                 contact_list           : 'ContactList',
                 group_list             : 'GroupList',
                 payload_buffer         : 'PayloadBuffer',
                 system_message_queue   : O['Queue[tuple[datetime, str]]']        = None,
                 gui_message_queue      : O['Queue[ReceiverGUIMessageQueueData]'] = None,
                 window_selection_queue : O['Queue[bytes]']                       = None,
                 message_history_queue  : O['Queue[tuple[bytes, int, O[int]]]']   = None,
                 ratchet_catchup        : O['RatchetCatchup']                     = None,
                 ) -> None:
        """Create a new WindowList object."""
        self.settings       = settings
        self.contact_list   = contact_list
        self.group_list     = group_list
        self.payload_buffer = payload_buffer

        self.system_message_queue   = system_message_queue
        self.gui_message_queue      = gui_message_queue
        self.window_selection_queue = window_selection_queue
        self.message_history_queue  = message_history_queue
        self.ratchet_catchup        = ratchet_catchup
        self.pending_contact_files  = PendingContactFiles()

        self.windows: list[RxWindow] = [RxWindow(settings,
                                                 contact_list,
                                                 group_list,
                                                 payload_buffer,
                                                 uid,
                                                 self.system_message_queue,
                                                 self.gui_message_queue)
                                        for uid in self.window_selectors]

        self.active_win : O[RxWindow] = None

        self.set_active_rx_window(WindowUID(WinSelectHeader.SYSTEM_MESSAGES), notify_gui=False)

    def __iter__(self) -> Iterator[RxWindow]:
        """Iterate over window list."""
        yield from self.windows

    def __len__(self) -> int:
        """Return number of windows in the window list."""
        return len(self.windows)

    def prune_expired_messages(self, now: int) -> None:
        """Remove expired plaintext from every Receiver window, including inactive ones."""
        for window in self.windows:
            for timestamp, message in tuple(window.message_log.items()):
                if isinstance(message, Message) and message.delete_at and message.delete_at <= now:
                    del window.message_log[timestamp]

    @property
    def sys_msg_win(self) -> RxWindow:
        """Return the system message window."""
        return self.get_or_create_window(WindowUID.system_messages())

    @property
    def window_selectors(self) -> list[WindowUID]:
        """Return list of WindowSelector objects."""
        return ([WindowUID.system_messages()]
                + self.contact_list.get_list_of_win_uids()
                + self.group_list.get_list_of_win_uids()
                )

    def has_window(self, window_uid: WindowUID) -> bool:
        """Return True if a window with matching UID exists, else False."""
        return any(w.window_uid == window_uid for w in self.windows)

    def remove_window(self, window_uid: WindowUID) -> None:
        """Remove window based on its UID."""
        for i, w in enumerate(self.windows):
            if window_uid == w.window_uid:
                del self.windows[i]
                break

    def get_or_create_window(self, window_uid: WindowUID) -> 'RxWindow':
        """Return window that matches the specified UID.

        Create window if it does not exist.
        """
        window = next((window for window in self.windows if window.window_uid == window_uid), None)
        if window is not None:
            return window

        window = RxWindow(self.settings,
                          self.contact_list,
                          self.group_list,
                          self.payload_buffer,
                          window_uid,
                          self.system_message_queue,
                          self.gui_message_queue)
        self.windows.append(window)
        return window

    def file_transfer_snapshot(self) -> 'FileTransferStatusQueueData':
        """Return pending approvals and active traffic-masked file receptions."""
        rows: 'FileTransferStatusQueueData' = []
        for payload_key, payload in self.payload_buffer.iter_contact_file_payloads():
            metadata = payload.transfer_metadata
            if metadata is None:
                continue

            # Attribute authenticated transfer progress to the matching contact window.
            file_name, file_size, packet_total = metadata
            try:
                contact = self.contact_list.get_contact_by_pub_key(payload_key.contact_pub_key,
                                                                   payload_key.profile_pub_key)
            except KeyError:
                continue
            percent = len(payload) / packet_total
            rows.append((file_name,
                         file_size,
                         contact.nick.value,
                         f'{percent * 100:6.2f}%',
                         percent,
                         str(WindowUID.for_contact(contact))))
        rows.extend(self.pending_contact_files.notices())
        return rows

    def set_active_rx_window(self,
                             window_uid : WindowUID,
                             notify_gui : bool = True,
                             ) -> None:
        """Select new active window."""
        if self.active_win is not None:
            self.active_win.is_active = False

        active_window = self.get_or_create_window(window_uid)
        self.active_win = active_window
        active_window.is_active = True

        # Notify the GUI only when Receiver output is running in GUI mode.
        if notify_gui and self.gui_message_queue is not None and self.window_selection_queue is not None:
            self.window_selection_queue.put(window_uid.raw_bytes)

        # Preserve read tracking for callers without GUI queues.
        if self.gui_message_queue is not None:
            return

        active_window.mark_read()
