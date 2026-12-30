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

import contextlib
import io

from dataclasses import dataclass
from datetime import datetime
from typing import Callable, cast, Optional as O, Protocol, TYPE_CHECKING

from src.backend.commands.message_search import MessageSearchCommand
from src.backend.transmitter.commands.management.contact_backend import resolve_contact_selector
from src.backend.transmitter.commands.security.change_master_key import wait_for_log_writer_halt
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.message_revision import MessageRevision
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import raise_if_traffic_masking, SoftError
from src.common.statics import LogWriterMgmt, RxCommand
from src.common.types_custom import BoolExportLog, BytesMessageID, IntMsgToLoad
from src.common.utils.encoding import int_to_bytes
from src.database.db_logs import MessageLog

if TYPE_CHECKING:
    from multiprocessing import Process

    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import OnionService
    from src.database.db_settings import Settings
    from src.gui.transmitter.backend_and_state.window_state import TxWindow


class LogNick(Protocol):
    """Nickname value stored with a contact log entry."""

    @property
    def value(self) -> str:
        """Return the unformatted nickname."""
        ...


class LogContact(Protocol):
    """Contact label associated with one stored message."""
    nick: LogNick


class LoggedMessage(Protocol):
    """Common stored-message fields required for transcript conversion."""
    timestamp         : datetime
    msg_content       : str
    is_system_message : bool
    is_whispered      : bool


class ContactLoggedMessage(LoggedMessage, Protocol):
    """Contact-message fields required for transcript conversion."""
    contact      : LogContact
    is_event_msg : bool
    is_from_user : bool
    delete_at    : int
    message_id   : BytesMessageID
    revisions    : tuple[MessageRevision, ...]


@dataclass(frozen=True, slots=True)
class MessageHistoryDisplay:
    """A message-log row made available to the GUI."""
    timestamp       : datetime
    sender          : str
    content         : str
    whisper         : bool
    system          : bool           = False
    event           : bool           = False
    cancel_batch_id : str            = ''
    cancel_kind     : str            = ''
    canceled        : bool           = False
    is_from_user    : bool           = False
    file_name       : O[str]         = None
    file_size       : O[str]         = None
    delete_at       : int            = 0
    message_id      : BytesMessageID = BytesMessageID(b'')

    revisions : tuple[MessageRevision, ...] = ()


@dataclass(frozen=True, slots=True)
class LogAccessDisplay:
    """Result of a local and Receiver message-log access request."""
    output         : str
    message        : str
    messages       : tuple[MessageHistoryDisplay, ...] = ()
    messages_found : bool = True


class MessageLogBackend:
    """Own Transmitter log access, removal, and typed transcript conversion."""
    settings      : 'Settings'
    queues        : 'TxQueue'
    contact_list  : 'ContactList'
    group_list    : 'GroupList'
    master_key    : 'MasterKey'
    window        : 'TxWindow'
    process_list  : list['Process']
    onion_service : 'OnionService'

    _resolve_group_selector: Callable[[str], O[Group]]

    def search_messages(self,
                        recipient       : str | GroupID,
                        query           : str,
                        *,
                        include_history : bool,
                        ) -> None:
        """Queue a full Receiver search through the existing encrypted command path."""
        if not self._window_matches_recipient(recipient):
            self._select_recipient(recipient)
        command = MessageSearchCommand(self.window.message_log_selection.window_uid, query, include_history)
        queue_command(self.settings, self.queues, command.to_serialized_command())

    def access_message_log(self,
                           recipient   : str | GroupID,
                           msg_to_load : int,
                           export      : bool,
                           *,
                           since       : O[int] = None,
                           ) -> LogAccessDisplay:
        """Queue Receiver access and read the matching Transmitter log."""
        if since is not None and (export or msg_to_load or not 0 <= since < 2**64):
            raise SoftError('Invalid start time for message history.')
        if not self._window_matches_recipient(recipient):
            self._select_recipient(recipient)

        selection = self.window.message_log_selection
        if since is None:
            header  = RxCommand.LOG_EXPORT if export else RxCommand.LOG_DISPLAY
            payload = int_to_bytes(msg_to_load)
        else:
            header  = RxCommand.LOG_DISPLAY_SINCE
            payload = int_to_bytes(since)

        command = SerializedCommand(header, payload + selection.window_uid.raw_bytes)
        queue_command(self.settings, self.queues, command)

        messages       : tuple[MessageHistoryDisplay, ...] = ()
        output         : str                               = ''
        messages_found : bool                              = True

        if export:
            try:
                output = self._access_local_message_log(selection, msg_to_load, export)
            except RuntimeError as error:
                if not str(error).startswith('No logged messages for '):
                    raise
                messages_found = False
        else:
            messages       = self._load_local_message_history(selection, msg_to_load, since=since)
            messages_found = bool(messages)

        if not messages_found:
            message = 'No message logs were found.'
        else:
            message = (f"Exported log file of {selection.window_type} '{selection.window_name}'."
                       if export else 'Message history loaded')

        return LogAccessDisplay(output         = output,
                                message        = message,
                                messages       = messages,
                                messages_found = messages_found)

    def remove_message_log(self, selector: str | GroupID) -> str:
        """Queue Receiver removal and remove matching Transmitter log rows."""
        raise_if_traffic_masking(self.settings)
        selector_bytes = self._resolve_log_remove_selector(selector)
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.LOG_REMOVE, selector_bytes))

        writer  = next((process for process in self.process_list if process.name == 'log_writer'), None)
        running = writer is not None and writer.is_alive()
        if running:
            self.queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))
            wait_for_log_writer_halt(self.queues)

        try:
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    MessageLog(self.master_key, self.settings).remove_logs(self.contact_list,
                                                                           self.group_list,
                                                                           selector_bytes)
                except SoftError as error:
                    return error.message
        finally:
            if running:
                self.queues.log_writer_mgmt.put((LogWriterMgmt.RELEASE_WAIT,))
        return 'Log entries removed.'

    def _access_local_message_log(self,
                                  selection   : MessageLogSelection,
                                  msg_to_load : int,
                                  export      : bool,
                                  ) -> str:
        """Access local logs and return the exported file path when requested."""
        try:
            output = MessageLog(self.master_key, self.settings).export_logs(
                self.contact_list,
                selection,
                IntMsgToLoad(msg_to_load),
                export=BoolExportLog(export))
        except SoftError as error:
            raise RuntimeError(error.message) from error
        return output or ''

    def _load_local_message_history(self,
                                    selection   : MessageLogSelection,
                                    msg_to_load : int,
                                    *,
                                    since       : O[int] = None,
                                    ) -> tuple[MessageHistoryDisplay, ...]:
        """Load local message logs as typed transcript rows."""
        return self.load_local_message_history_from(
            MessageLog(self.master_key, self.settings),
            selection,
            msg_to_load,
            since=since)

    def load_local_message_history_from(self,
                                        message_log : MessageLog,
                                        selection   : MessageLogSelection,
                                        msg_to_load : int,
                                        *,
                                        since       : O[int] = None,
                                        ) -> tuple[MessageHistoryDisplay, ...]:
        """Convert rows read through an explicitly supplied log database."""
        try:
            stored_messages, _conversation_start = message_log.collect_logs(
                self.contact_list,
                selection,
                IntMsgToLoad(msg_to_load),
                since=since)
        except SoftError as error:
            raise RuntimeError(error.message) from error

        return tuple(self._message_history_display(cast(LoggedMessage, cast(object, message)))
                     for message in stored_messages.values())

    @staticmethod
    def _message_history_display(message: LoggedMessage) -> MessageHistoryDisplay:
        """Convert one stored message into a presentation-neutral transcript row."""
        revisions: tuple[MessageRevision, ...]
        if message.is_system_message:
            is_system_message = True
            is_event_message  = False
            is_from_user      = False
            sender            = 'System'
            delete_at         = 0
            message_id        = BytesMessageID(b'')
            revisions         = ()
        else:
            contact_message   = cast(ContactLoggedMessage, message)
            is_system_message = False
            is_event_message  = contact_message.is_event_msg
            is_from_user      = contact_message.is_from_user
            delete_at         = contact_message.delete_at
            message_id        = contact_message.message_id
            revisions         = contact_message.revisions

            if is_event_message: sender = 'Event'
            elif is_from_user:   sender = 'You'
            else:                sender = contact_message.contact.nick.value

        whisper = bool(message.is_whispered)
        if whisper and not is_system_message and not is_event_message:
            sender = f'{sender} (whisper)'

        return MessageHistoryDisplay(timestamp    = message.timestamp,
                                     sender       = sender,
                                     content      = message.msg_content,
                                     whisper      = whisper,
                                     system       = is_system_message,
                                     event        = is_event_message,
                                     is_from_user = is_from_user,
                                     delete_at    = delete_at,
                                     message_id   = message_id,
                                     revisions    = revisions)

    def _window_matches_recipient(self, recipient: str | GroupID) -> bool:
        """Return whether the selected window matches a recipient selector."""
        raise NotImplementedError

    def _select_recipient(self, recipient: str | GroupID, *, queue_receiver: O[bool] = None) -> None:
        """Select a recipient through the composed backend."""
        raise NotImplementedError

    def _resolve_log_remove_selector(self, selector: str | GroupID) -> bytes:
        """Resolve a contact or group selector to profile-scoped log bytes."""
        if isinstance(selector, GroupID):
            selected_group = self.group_list.get_group_by_id(selector)
            return selected_group.profile_pub_key.public_bytes_raw + selected_group.group_id.raw_bytes

        trimmed_selector = selector.strip()
        if trimmed_selector == '':
            raise RuntimeError('Error: No contact or group specified.')

        try:
            contact = resolve_contact_selector(self.contact_list, trimmed_selector,
                                               self.onion_service.profiles.active_profile_pub_key)
            return contact.profile_pub_key.public_bytes_raw + contact.onion_pub_key.public_bytes_raw

        except RuntimeError as contact_error:
            group = self._resolve_group_selector(trimmed_selector)
            if group is not None:
                return group.profile_pub_key.public_bytes_raw + group.group_id.raw_bytes

            if str(contact_error).startswith("Error: Address prefix '"):
                raise

        raise RuntimeError('Error: Invalid contact or group selection.')
