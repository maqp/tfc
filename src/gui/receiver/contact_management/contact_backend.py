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

from src.common.entities.window_uid import WindowUID

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.database.db_contacts import ContactList


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverContactBackend:
    """Resolve and validate contacts selected by Receiver GUI workflows."""

    contact_list: 'ContactList'

    def _contact_from_uid(self, contact_uid: str) -> 'Contact':
        """Resolve one GUI WindowUID to its unambiguous contact."""
        try:
            window_uid = WindowUID(bytes.fromhex(contact_uid))
        except ValueError as exc:
            raise RuntimeError('Invalid contact selection.') from exc

        try:
            return self.contact_list.get_contact_by_window_uid(window_uid)
        except KeyError as exc:
            raise RuntimeError('Selected conversation is not a contact.') from exc
