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
from typing import cast, Optional as O, TYPE_CHECKING

from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.window_name import WindowName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, SoftError
from src.common.statics import WindowType
from src.common.types_custom import BoolLogMessages, BytesWindowUID

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.group import Group
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList


class TxWindow:
    """Retain the active Transmitter contact or group and masking destination."""

    def __init__(self,
                 contact_list : 'ContactList',
                 group_list   : 'GroupList',
                 ) -> None:
        """Create an empty selection backed by the contact and group stores."""
        self.contact_list : ContactList = contact_list
        self.group_list   : GroupList   = group_list

        self.contact : O['Contact'] = None
        self.group   : O['Group']   = None

        # Traffic masking is global. Keep its profile-scoped destination
        # separate from the currently browsed window so Clear/profile/window
        # selection cannot silently retarget the sender.
        self.traffic_masking_uid      : O[bytes]              = None
        self.traffic_masking_name     : str                   = ''
        self.traffic_masking_contacts : tuple['Contact', ...] = ()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Selected Recipient Status                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __len__(self) -> int:
        """Return the number of recipients in the selected window."""
        if self.contact is None     and self.group is None:     return 0
        if self.contact is not None and self.group is None:     return 1
        if self.contact is None     and self.group is not None: return len(self.group)
        raise CriticalError('Contact and Group can not be selected at the same time.')

    @property
    def is_selected(self) -> bool:
        """Return True if a contact or group is currently selected."""
        return self.contact is not None or self.group is not None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Selected Recipient Iteration                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __iter__(self) -> Iterator['Contact']:
        """Iterate over contact or group members."""
        if self.contact is not None:
            return iter((self.contact,))
        if self.group is not None:
            return iter(self.group)
        return iter(())

    @property
    def window_contacts(self) -> list['Contact']:
        """Return the selected contact or group members as a list."""
        return list(self)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Selected Recipient Type                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def is_contact_window(self) -> bool:
        """Return True if the window is a contact window."""
        return self.contact is not None and self.group is None

    @property
    def is_group_window(self) -> bool:
        """Return True if the window is a group window."""
        return self.contact is None and self.group is not None

    @property
    def window_type(self) -> WindowType:
        """Return the window type."""
        return WindowType.GROUP if self.is_group_window else WindowType.CONTACT

    @property
    def window_type_hr(self) -> str:
        """Return printable string for the window type."""
        return self.window_type

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Selected Recipient Identity                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def message_log_selection(self) -> MessageLogSelection:
        """Capture the selected message-log target and display name."""
        if self.contact is not None: return MessageLogSelection.for_contact(self.contact)
        if self.group   is not None: return MessageLogSelection.for_group(self.group)
        raise CriticalError('Unable to determine message log selection.')

    @property
    def window_uid(self) -> WindowUID:
        """Return the identity bound to the selected contact or group."""
        if self.contact is not None: return WindowUID.for_contact(self.contact)
        if self.group   is not None: return WindowUID.for_group(self.group)
        raise CriticalError('Unable to determine WindowUID.')

    @property
    def uid_bytes(self) -> bytes:
        """Return the WindowUID in its bytes form."""
        return self.window_uid.raw_bytes

    @property
    def uid_tbytes(self) -> BytesWindowUID:
        """Return the type-safe UID bytes for the window."""
        return BytesWindowUID(self.uid_bytes)

    @property
    def group_id(self) -> O[GroupID]:
        """Get the group ID for the window."""
        return None if self.group is None else self.group.group_id

    @property
    def window_name(self) -> WindowName:
        """Return the name bound to the selected contact or group."""
        if self.contact is not None: return WindowName(self.contact.nick.value)
        if self.group is not None:   return WindowName(self.group.group_name.value)
        raise CriticalError('Unable to determine WindowName.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Selected Recipient Logging Policy                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def log_messages(self) -> bool:
        """Return True if logging of messages is enabled for the window."""
        if self.contact is not None: return self.contact.log_messages
        if self.group   is not None: return self.group.log_messages
        raise CriticalError('Unable to determine message logging setting.')

    @property
    def log_messages_tbytes(self) -> BoolLogMessages:
        """Return type-safe boolean for message logging."""
        return BoolLogMessages(self.log_messages)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Conversation and Masking State                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def deselect(self) -> None:
        """Clear the active conversation without changing the masking lock."""
        self.contact = None
        self.group   = None

    def bind_traffic_masking(self) -> None:
        """Bind masking to the selected profile-scoped conversation once."""
        uid = self.uid_bytes
        if self.traffic_masking_uid is not None and self.traffic_masking_uid != uid:
            raise SoftError('Error: Traffic masking is already bound to another conversation.')

        self.traffic_masking_uid      = uid
        self.traffic_masking_name     = self.window_name.value
        self.traffic_masking_contacts = tuple(self)

    def clear_traffic_masking_lock(self) -> None:
        """Clear the global masking destination only when masking is disabled."""
        self.traffic_masking_uid      = None
        self.traffic_masking_name     = ''
        self.traffic_masking_contacts = ()

    def update_window(self, group_list: 'GroupList') -> None:
        """Reload the selected identity after renaming, rekeying or membership changes."""

        # Refresh by immutable identity so renamed or re-keyed objects replace stale references.
        if self.is_group_window:
            group_id = cast(GroupID, self.group_id)
            if group_list.has_group_id(group_id):
                self.group = group_list.get_group_by_id(group_id)
            else:
                self.deselect()
        else:
            if self.contact is not None and self.contact_list.has_onion_pub_key(self.contact.onion_pub_key):
                self.contact = self.contact_list.get_contact_by_pub_key(self.contact.onion_pub_key)
            else:
                self.deselect()
