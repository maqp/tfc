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

from dataclasses import dataclass
from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.window_name import WindowName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import WindowType

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.group import Group


@dataclass(frozen=True, slots=True)
class MessageLogSelection:
    """Target and display name for a system, contact, or group message log."""

    profile_pub_key : O[OnionPublicKeyProfile]
    contact_pub_key : O[OnionPublicKeyContact]
    group_id        : O[GroupID]
    window_name     : WindowName

    def __post_init__(self) -> None:
        """Reject malformed log selections at the domain boundary."""
        if not isinstance(self.window_name, WindowName):
            raise ValidationError('Message log selection had an invalid window name.')
        if self.profile_pub_key is not None and not isinstance(self.profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Message log selection had an invalid profile key.')
        if self.contact_pub_key is not None and not isinstance(self.contact_pub_key, OnionPublicKeyContact):
            raise ValidationError('Message log selection had an invalid contact key.')
        if self.group_id is not None and not isinstance(self.group_id, GroupID):
            raise ValidationError('Message log selection had an invalid group ID.')

        target_count = int(self.contact_pub_key is not None) + int(self.group_id is not None)
        if target_count == 0:
            if self.profile_pub_key is not None or self.window_name != self._system_window_name():
                raise ValidationError('The system message log requires the system window name and no profile.')
        elif target_count != 1 or self.profile_pub_key is None:
            raise ValidationError('Message log selection must identify exactly one profile-scoped target.')

    @classmethod
    def for_contact(cls, contact: 'Contact') -> 'MessageLogSelection':
        """Create a log selection bound to one profile contact."""
        return cls(contact.profile_pub_key,
                   contact.onion_pub_key,
                   None,
                   WindowName(contact.nick.value))

    @classmethod
    def for_group(cls, group: 'Group') -> 'MessageLogSelection':
        """Create a log selection bound to one profile group."""
        return cls(group.profile_pub_key, None, group.group_id, WindowName(group.group_name.value))

    @classmethod
    def for_system_messages(cls) -> 'MessageLogSelection':
        """Create the Receiver system-message log selection."""
        return cls(None, None, None, cls._system_window_name())

    @staticmethod
    def _system_window_name() -> WindowName:
        """Return the fixed window name for the Receiver system message log."""
        return WindowName(WindowType.SYSTEM_MESSAGES.capitalize())

    @property
    def window_uid(self) -> WindowUID:
        """Derive the stable window identifier for the selected log."""
        if self.profile_pub_key is not None and self.contact_pub_key is not None:
            return WindowUID.for_profile_contact(self.profile_pub_key, self.contact_pub_key)
        if self.profile_pub_key is not None and self.group_id is not None:
            return WindowUID.for_profile_group(self.profile_pub_key, self.group_id)
        return WindowUID.system_messages()

    @property
    def window_type(self) -> WindowType:
        """Return the selected log's recipient kind."""
        if self.contact_pub_key is not None:
            return WindowType.CONTACT
        if self.group_id is not None:
            return WindowType.GROUP
        return WindowType.SYSTEM_MESSAGES
