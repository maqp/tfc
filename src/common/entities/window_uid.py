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

from typing import TYPE_CHECKING

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.statics import DomainSeparator, WinSelectHeader

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.group import Group
    from src.common.entities.group_id import GroupID


class WindowUID:
    """WindowUID is a type-safe immutable wrapper for unique window identifiers."""

    def __init__(self, window_uid_bytes: bytes) -> None:
        """Create new WindowUID Object"""
        self.__window_uid_bytes = window_uid_bytes

    def __str__(self) -> str:
        """Get the print-friendly version of the WindowUID Object."""
        return self.__window_uid_bytes.hex()

    def __eq__(self, other: object) -> bool:
        """Return True if two WindowUID objects are equal."""
        if not isinstance(other, WindowUID):
            return False
        return self.__window_uid_bytes == other.raw_bytes

    def __ne__(self, other: object) -> bool:
        """Return True if two WindowUID objects are not equal."""
        return not (self == other)

    def __hash__(self) -> int:
        """Hash by raw bytes for Receiver UID-to-domain-object mappings."""
        return hash(self.__window_uid_bytes)

    @property
    def raw_bytes(self) -> bytes:
        """Get the bytes for the WindowUID object."""
        return self.__window_uid_bytes

    @staticmethod
    def system_messages() -> 'WindowUID':
        """Return the WindowUID object for system messages."""
        return WindowUID(WinSelectHeader.SYSTEM_MESSAGES)

    @staticmethod
    def for_group(group: 'Group') -> 'WindowUID':
        """Return the profile-scoped UID for a group."""
        return WindowUID.for_profile_group(group.profile_pub_key, group.group_id)

    @staticmethod
    def for_contact(contact: 'Contact') -> 'WindowUID':
        """Return the profile-scoped UID for a contact."""
        return WindowUID.for_profile_contact(contact.profile_pub_key, contact.onion_pub_key)

    @staticmethod
    def for_profile_contact(profile_pub_key : OnionPublicKeyProfile,
                            contact_pub_key : OnionPublicKeyContact,
                            ) -> 'WindowUID':
        """Derive a stable UID for one profile's conversation with a contact."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise TypeError('Expected OnionPublicKeyProfile.')
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise TypeError('Expected OnionPublicKeyContact.')

        return WindowUID(blake2b(profile_pub_key.public_bytes_raw + contact_pub_key.public_bytes_raw,
                                 person = DomainSeparator.PROFILE_WINDOW_UID))

    @staticmethod
    def for_profile_group(profile_pub_key : OnionPublicKeyProfile,
                          group_id        : 'GroupID',
                          ) -> 'WindowUID':
        """Derive a stable UID for one profile's group conversation."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise TypeError('Expected OnionPublicKeyProfile.')
        from src.common.entities.group_id import GroupID
        if not isinstance(group_id, GroupID):
            raise TypeError('Expected GroupID.')

        return WindowUID(blake2b(profile_pub_key.public_bytes_raw + group_id.raw_bytes,
                                 person = DomainSeparator.PROFILE_GROUP_WINDOW_UID))
