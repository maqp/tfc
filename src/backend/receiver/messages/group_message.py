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

from datetime import datetime, timedelta
from typing import Optional as O, TYPE_CHECKING

from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import FieldLength, MessageHeader, Origin
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogMessages, BytesAssembledMessage, BytesMessageID
from src.common.utils.strings import separate_header
from src.gui.receiver.backend_and_state.window_state import Message

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.database.db_groups import GroupList
    from src.database.db_logs import MessageLog
    from src.gui.receiver.backend_and_state.window_state import RxWindow, WindowList


def process_group_message(ts            : datetime,
                          assembled_msg : BytesAssembledMessage,
                          contact       : 'Contact',
                          origin        : Origin,
                          whisper       : BoolIsWhisperedMessage,
                          group_list    : 'GroupList',
                          window_list   : 'WindowList',
                          *,
                          delete_at     : int             = 0,
                          message_id    : BytesMessageID  = BytesMessageID(b''),
                          edit_log      : O['MessageLog'] = None,
                          delete_log    : O['MessageLog'] = None,
                          ) -> BoolLogMessages:
    """Process a group message."""
    if len(assembled_msg) < FieldLength.GROUP_ID + FieldLength.GROUP_MSG_ID:
        raise SoftError('Error: Received an invalid group message.')

    group_id_bytes, assembled = separate_header(assembled_msg, FieldLength.GROUP_ID)
    group_id                  = GroupID(group_id_bytes)
    profile_pub_key           = contact.profile_pub_key

    if not group_list.has_group_id(group_id, profile_pub_key):
        raise SoftError('Error: Received message to an unknown group.', output=False)

    group = group_list.get_group_by_id(group_id, profile_pub_key)
    if not group.has_member(contact.onion_pub_key):
        raise SoftError('Error: Address is not a member of the group.', output=False)

    group_msg_id, group_message = separate_header(assembled, FieldLength.GROUP_MSG_ID)

    try:
        group_message_str = group_message.decode()
    except UnicodeError:
        raise SoftError('Error: Received an invalid group message.')

    if len(group_message_str) > FieldLength.MESSAGE_MAX_LEN:
        raise SoftError(f'Error: Received message exceeds {FieldLength.MESSAGE_MAX_LEN:,} characters.')

    window = window_list.get_or_create_window(WindowUID.for_group(group))

    if delete_log is not None:
        if group_message_str:
            raise SoftError('Error: Message deletion had unexpected content.')
        apply_received_delete(window, delete_log, contact, origin, message_id)
        return group.log_messages

    if edit_log is not None:
        if origin == Origin.USER and window.group_msg_id == group_msg_id:
            return group.log_messages
        if origin == Origin.USER:
            window.group_msg_id = group_msg_id
        apply_received_edit(window, edit_log, contact, origin, message_id,
                            group_message_str, whisper, delete_at, timestamp=ts)
        return group.log_messages

    # All copies of group messages the user sends to members contain
    # the same message ID. This allows the Receiver Program to ignore
    # duplicates of outgoing messages sent by the user to each member.
    if origin == Origin.USER:
        if window.group_msg_id != group_msg_id:
            window.group_msg_id = group_msg_id
            window.add_new_message(ts, contact, origin, group_message_str,
                                   whisper    = whisper,
                                   delete_at  = delete_at,
                                   message_id = message_id)

    elif origin == Origin.CONTACT:
        window.add_new_message(ts, contact, origin, group_message_str,
                               whisper    = whisper,
                               delete_at  = delete_at,
                               message_id = message_id)

    # Return the group's logging setting because it might be different
    # from the logging setting of the contact who sent group message.
    return group.log_messages


def apply_received_edit(window      : 'RxWindow',
                        message_log : 'MessageLog',
                        contact     : 'Contact',
                        origin      : Origin,
                        message_id  : BytesMessageID,
                        content     : str,
                        whisper     : BoolIsWhisperedMessage,
                        delete_at   : int,
                        *,
                        timestamp   : datetime,
                        ) -> None:
    """Apply an authenticated edit to a live or previously logged message."""
    if window.edit_message(contact, origin, message_id, content, whisper, delete_at, timestamp=timestamp):
        return

    # After a restart the original may exist only in the sequential log.
    try:
        stored_messages, _ = message_log.collect_logs(window.contact_list, window.message_log_selection)
    except SoftError:
        return
    for entry_timestamp, message in stored_messages.items():
        if not isinstance(message, Message):
            continue
        edited = message.apply_edit(contact, origin, message_id, content, whisper, delete_at, timestamp=timestamp)
        if not edited:
            continue
        # Several logged originals can share a second-precision timestamp.
        while entry_timestamp in window.message_log:
            entry_timestamp += timedelta(microseconds=1)
        window.message_log[entry_timestamp] = message
        window.queue_gui_message(message)
        if window.gui_message_queue is None:
            window.mark_read()
        return


def apply_received_delete(window      : 'RxWindow',
                          message_log : 'MessageLog',
                          contact     : 'Contact',
                          origin      : Origin,
                          message_id  : BytesMessageID,
                          ) -> None:
    """Remove an authenticated author's message from memory, GUI, and storage."""
    if origin == Origin.CONTACT and not contact.respect_msg_del_req:
        return

    candidates = list(window.message_log.values())
    try:
        stored, _ = message_log.collect_logs(window.contact_list, window.message_log_selection)
        candidates.extend(stored.values())
    except SoftError:
        pass

    selection = window.message_log_selection
    message_log.remove_message_logs(contact.profile_pub_key, contact.onion_pub_key, origin, message_id,
                                    MessageHeader.GROUP_MESSAGE if selection.group_id is not None
                                    else MessageHeader.PRIVATE_MESSAGE,
                                    selection.group_id.raw_bytes if selection.group_id is not None else b'')

    for message in candidates:
        if (not isinstance(message, Message) or message.message_id != message_id
                or message.msg_origin != origin or message.is_event_msg or message.file_name is not None
                or message.contact.profile_pub_key != contact.profile_pub_key):
            continue

        if origin == Origin.CONTACT and message.contact.onion_pub_key != contact.onion_pub_key:
            continue

        for timestamp, retained in tuple(window.message_log.items()):
            if retained is message:
                del window.message_log[timestamp]

        # Publish the authenticated original's identity with an elapsed deadline
        # so the GUI discards its live row and refreshes loaded history as well.
        message.msg_content = ''
        message.revisions   = ()
        message.delete_at   = 1
        window.queue_gui_message(message)
    if window.gui_message_queue is None:
        window.mark_read()
