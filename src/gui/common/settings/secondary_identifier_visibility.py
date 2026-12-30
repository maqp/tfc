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

---

Define GUI settings for where optional address and group identifiers appear in
lists and conversation headers.
"""

from enum import StrEnum


# ┌───────────────────────────────────────────────────────────────────────────┐
# │              Styling / presentation: identifier visibility                │
# └───────────────────────────────────────────────────────────────────────────┘

class SecondaryIdentifierVisibility(StrEnum):
    """Choose where TFC shows truncated contact addresses and group IDs."""

    HIDDEN       = 'nowhere'
    CONTACT_LIST = 'contact_list'
    HEADER       = 'conversation_window'
    BOTH_VIEWS   = 'both'

    def shows_contact_list(self) -> bool:
        """Check whether the contact list shows the identifier."""
        return self in (self.CONTACT_LIST, self.BOTH_VIEWS)

    def shows_conversation_header(self) -> bool:
        """Check whether the conversation header shows the identifier."""
        return self in (self.HEADER, self.BOTH_VIEWS)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │              Backend connection: stored contact/group scope               │
    # └───────────────────────────────────────────────────────────────────────────┘

    @classmethod
    def is_valid(cls, value: object) -> bool:
        """Check whether a value names a supported identifier visibility."""
        if not isinstance(value, str):
            return False

        try:
            cls(value)
        except ValueError:
            return False

        return True


SECONDARY_IDENTIFIER_VISIBILITY_OPTIONS = (
    ('Nowhere',             SecondaryIdentifierVisibility.HIDDEN),
    ('Contact list',        SecondaryIdentifierVisibility.CONTACT_LIST),
    ('Conversation window', SecondaryIdentifierVisibility.HEADER),
    ('Both',                SecondaryIdentifierVisibility.BOTH_VIEWS),
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                Styling / presentation: profile identifiers                │
# └───────────────────────────────────────────────────────────────────────────┘

class ProfileAddressVisibility(StrEnum):
    """Choose whether TFC shows truncated addresses in the profile list."""

    HIDDEN       = 'nowhere'
    PROFILE_LIST = 'profile_list'

    def shows_profile_list(self) -> bool:
        """Check whether the profile list shows the address."""
        return self is self.PROFILE_LIST

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                 Backend connection: stored profile scope                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    @classmethod
    def is_valid(cls, value: object) -> bool:
        """Check whether a value names a supported profile-account visibility."""
        if not isinstance(value, str):
            return False

        try:
            cls(value)
        except ValueError:
            return False

        return True


PROFILE_ACCOUNT_VISIBILITY_OPTIONS = (
    ('Nowhere',      ProfileAddressVisibility.HIDDEN),
    ('Profile list', ProfileAddressVisibility.PROFILE_LIST),
)
