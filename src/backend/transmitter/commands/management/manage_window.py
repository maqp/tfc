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

from collections.abc import Iterator
from typing import Callable, Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import group_display_from_group, GroupDisplay
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, ValidationError
from src.common.statics import KexStatus, RxCommand, WindowType, WinSelectHeader

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_settings import Settings


class TransmitterWindow(Protocol):
    """Mutable recipient selection required by Transmitter commands."""

    contact : O[Contact]
    group   : O[Group]

    @property
    def window_type(self) -> WindowType:
        """Return the selected window type."""
        ...

    @property
    def uid_bytes(self) -> bytes:
        """Return the profile-scoped selected-window identifier."""
        ...

    @property
    def is_selected(self) -> bool:
        """Return whether a contact or group is selected."""
        ...

    @property
    def window_contacts(self) -> list[Contact]:
        """Return contacts in the selected recipient window."""
        ...

    def __iter__(self) -> Iterator[Contact]:
        """Iterate through contacts in the selected recipient window."""
        ...

    def deselect(self) -> None:
        """Clear the current recipient selection."""
        ...

    def update_window(self, group_list: 'GroupList') -> None:
        """Refresh selected contacts and groups from their databases."""
        ...


class WindowManagementBackend:
    """Own recipient selection and selector resolution for Transmitter workflows."""

    settings     : 'Settings'
    queues       : 'TxQueue'
    contact_list : 'ContactList'
    group_list   : 'GroupList'
    window       : TransmitterWindow

    _traffic_masking_window_uid: Callable[[str | GroupID], bytes]

    def select_contact(self,
                       address        : str,
                       *,
                       queue_receiver : O[bool] = None,
                       ) -> ContactDisplay:
        """Select a contact and optionally synchronize Receiver's active window."""
        self.window.update_window(self.group_list)
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        if contact.kex_status == KexStatus.PUB_KEY_PENDING:
            raise RuntimeError('Complete key exchange before messaging this contact.')

        self.window.contact = contact
        self.window.group   = None
        if self._queue_receiver_selection(queue_receiver):
            queue_command(self.settings,
                          self.queues,
                          SerializedCommand(RxCommand.WIN_SELECT, self.window.uid_bytes))
        return contact_display_from_contact(contact)

    def select_receiver_contact_window(self,
                                       address        : str,
                                       *,
                                       queue_receiver : O[bool] = None,
                                       ) -> None:
        """Select Receiver's contact window without changing the sending recipient."""
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        if self._queue_receiver_selection(queue_receiver):
            queue_command(self.settings,
                          self.queues,
                          SerializedCommand(RxCommand.WIN_SELECT, WindowUID.for_contact(contact).raw_bytes))

    def select_group(self,
                     group_id       : str | GroupID,
                     *,
                     queue_receiver : O[bool] = None,
                     ) -> GroupDisplay:
        """Select a group and optionally synchronize Receiver's active window."""
        self.window.update_window(self.group_list)
        if isinstance(group_id, str):
            group_id = GroupID.from_string(group_id)
        group = self.group_list.get_group_by_id(group_id)
        self.window.contact = None
        self.window.group = group
        if self._queue_receiver_selection(queue_receiver):
            queue_command(self.settings,
                          self.queues,
                          SerializedCommand(RxCommand.WIN_SELECT, self.window.uid_bytes))
        return group_display_from_group(group)

    def select_system_log(self, *, queue_receiver: O[bool] = None) -> None:
        """Optionally select Receiver's system-message window."""
        if self._queue_receiver_selection(queue_receiver):
            queue_command(self.settings,
                          self.queues,
                          SerializedCommand(RxCommand.WIN_SELECT, WinSelectHeader.SYSTEM_MESSAGES))

    def clear_conversation(self) -> None:
        """Clear Receiver's screen and deselect the local conversation."""
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.CLEAR_SCREEN))
        self.window.deselect()

    def reset_conversation(self, recipient: str | GroupID) -> None:
        """Clear Receiver's screen and ephemeral log for one recipient."""
        raise_if_traffic_masking(self.settings)
        if not self._window_matches_recipient(recipient):
            self._select_recipient(recipient)
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.RESET_SCREEN, self.window.uid_bytes))

    def reset_system_log(self) -> None:
        """Clear Receiver's system-message screen and ephemeral log."""
        raise_if_traffic_masking(self.settings)
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.RESET_SCREEN, WinSelectHeader.SYSTEM_MESSAGES))

    @staticmethod
    def _queue_receiver_selection(queue_receiver: O[bool]) -> bool:
        """Return whether selection should be synchronized with Receiver."""
        return True if queue_receiver is None else queue_receiver

    def _resolve_group_selector(self, selector: str) -> O[Group]:
        """Resolve a group name or human-readable group identifier."""
        group_name = GroupName(selector)
        if self.group_list.has_group(group_name):
            return self.group_list.get_group(group_name)

        try:
            group_id = GroupID.from_string(selector)
        except (ValidationError, ValueError):
            return None

        if self.group_list.has_group_id(group_id):
            return self.group_list.get_group_by_id(group_id)
        return None

    def _select_recipient(self,
                          recipient      : str | GroupID,
                          *,
                          queue_receiver : O[bool] = None,
                          ) -> None:
        """Select the group directly when the recipient carries an explicit group ID."""
        if isinstance(recipient, GroupID):
            self.select_group(recipient, queue_receiver=queue_receiver)
            return

        try:
            self.select_contact(recipient, queue_receiver=queue_receiver)
        except KeyError:
            self.select_group(recipient, queue_receiver=queue_receiver)

    def _window_matches_recipient(self, recipient: str | GroupID) -> bool:
        """Return whether the selected window matches a recipient selector."""
        if not self.window.is_selected:
            return False
        try:
            return self.window.uid_bytes == self._traffic_masking_window_uid(recipient)
        except (KeyError, ValueError, ValidationError):
            return False
