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

from collections.abc import Iterable
from typing import Optional as O, TYPE_CHECKING

from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.group import Group
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_profiles import ProfileDirectory


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverConversationCatalog:
    """Contact/group conversation list loading."""
    contact_list : 'ContactList'
    group_list   : 'GroupList'
    key_store    : 'KeyStore'
    profiles     : 'ProfileDirectory'

    def list_conversations(self) -> list[ConversationDisplay]:
        """Return Receiver contacts and groups for GUI display."""
        active_profile_pub_key = self.profiles.active_profile_pub_key
        if active_profile_pub_key is None:
            return []

        # Limit navigation rows to the active profile.
        contacts = [contact for contact in self.contact_list.get_list_of_contacts()
                    if contact.profile_pub_key == active_profile_pub_key]
        groups = self.group_list.get_groups_for_profile(active_profile_pub_key)
        return self._conversation_displays(contacts, groups)

    def list_all_conversations(self) -> list[ConversationDisplay]:
        """Return every profiled conversation for background unread attribution."""
        if self.profiles.active_profile_pub_key is None:
            return []
        return self._conversation_displays(self.contact_list.get_list_of_contacts(), self.group_list)

    def conversation_by_uid(self, uid: str) -> O[ConversationDisplay]:
        """Resolve one visible or background conversation by composite WindowUID."""
        return next((conversation for conversation in self.list_all_conversations()
                     if conversation.uid == uid), None)

    def conversation_profile_ids(self) -> dict[str, str]:
        """Return WindowUID-to-profile mapping used only for trusted unread aggregation."""
        return {conversation.uid: conversation.profile_pub_key
                for conversation in self.list_all_conversations()}

    def _conversation_displays(self,
                               contacts : Iterable['Contact'],
                               groups   : Iterable['Group'],
                               ) -> list[ConversationDisplay]:
        """Place pinned conversations first using their independent persisted order."""
        contact_displays = sorted((self._contact_display(contact) for contact in contacts), key=lambda conversation: conversation.name.casefold())
        group_displays   = sorted((self._group_display(group)     for group   in groups),   key=lambda conversation: conversation.name.casefold())

        return sorted(contact_displays + group_displays,
                      key=lambda conversation: (conversation.order_no_pinned == 0,
                                                 conversation.order_no_pinned or conversation.order_no))

    def _contact_display(self, contact: 'Contact') -> ConversationDisplay:
        """Build one Receiver contact navigation row."""
        profile_pub_key = contact.profile_pub_key.public_bytes_raw.hex()

        return ConversationDisplay(uid                  = WindowUID.for_contact(contact).raw_bytes.hex(),
                                   name                 = contact.nick.value,
                                   kind                 = 'contact',
                                   detail               = contact.onion_address,
                                   show_unread_counter  = bool(contact.notifications),
                                   show_message_preview = bool(contact.show_message_preview),
                                   identifier           = contact.onion_address,
                                   profile_pub_key      = profile_pub_key,
                                   order_no             = contact.order_no,
                                   order_no_pinned      = contact.order_no_pinned,
                                   uses_psk             = contact.uses_psk(),
                                   kex_type             = contact.kex_type,
                                   psk_available        = self._contact_psk_available(contact),
                                   is_blocked           = bool(contact.is_blocked))

    @staticmethod
    def _group_display(group: 'Group') -> ConversationDisplay:
        """Build one Receiver group navigation row."""
        return ConversationDisplay(uid                  = WindowUID.for_group(group).raw_bytes.hex(),
                                   name                 = group.group_name.value,
                                   kind                 = 'group',
                                   detail               = f'{group.group_id.hr_value} \u00b7 {len(group)} member(s)',
                                   show_unread_counter  = bool(group.notifications),
                                   show_message_preview = bool(group.show_message_preview),
                                   identifier           = group.group_id.hr_value,
                                   profile_pub_key      = group.profile_pub_key.public_bytes_raw.hex(),
                                   order_no             = group.order_no,
                                   order_no_pinned      = group.order_no_pinned)

    def _contact_psk_available(self, contact: 'Contact') -> bool:
        """Return True when the Receiver has imported the contact-side PSK."""
        try:
            return self.key_store.has_rx_mk(contact.onion_pub_key, contact.profile_pub_key)
        except (KeyError, ValidationError):
            return False
