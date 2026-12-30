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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.types_custom import IntOrderNo, IntOrderNoPinned


class ConversationOrder:
    """Keep contact and group positions in one collection indexed by UID.

    Retain the objects themselves so database fields and runtime order cannot
    disagree. Database stores refresh their own entries after successful writes.
    """

    def __init__(self) -> None:
        """Create an empty collection shared by the contact and group stores."""
        self._conversations: dict[WindowUID, Contact | Group] = {}

    def update_contacts(self, contacts: Iterable[Contact]) -> None:
        """Replace contact entries while retaining the group entries."""
        conversations: dict[WindowUID, Contact | Group] = {}
        for uid, conversation in self._conversations.items():
            if isinstance(conversation, Group):
                conversations[uid] = conversation
        conversations.update((WindowUID.for_contact(contact), contact) for contact in contacts)
        self._conversations = conversations

    def update_groups(self, groups: Iterable[Group]) -> None:
        """Replace group entries while retaining the contact entries."""
        conversations: dict[WindowUID, Contact | Group] = {}
        for uid, conversation in self._conversations.items():
            if isinstance(conversation, Contact):
                conversations[uid] = conversation
        conversations.update((WindowUID.for_group(group), group) for group in groups)
        self._conversations = conversations

    def next_order_numbers(self, profile_pub_key: OnionPublicKeyProfile) -> tuple[IntOrderNo, IntOrderNoPinned]:
        """Return the next normal position and zero for a new unpinned conversation."""
        conversations = [conversation for conversation in self._conversations.values()
                         if conversation.profile_pub_key == profile_pub_key]
        order_no = max((conversation.order_no for conversation in conversations), default=-1) + 1
        return IntOrderNo(order_no), IntOrderNoPinned(0)

    def ordered_window_uids(self,
                            profile_pub_key : OnionPublicKeyProfile,
                            *,
                            pinned          : bool = False,
                            ) -> list[WindowUID]:
        """Return all conversations in normal order, or only pinned conversations."""
        uids = [uid for uid, conversation in self._conversations.items()
                if conversation.profile_pub_key == profile_pub_key and (not pinned or conversation.order_no_pinned > 0)]
        return sorted(uids, key=lambda uid: (self._conversations[uid].order_no_pinned if pinned
                                             else self._conversations[uid].order_no))

    def move_conversation_to_index(self,
                                    window_uid : WindowUID,
                                    index      : int,
                                    *,
                                    pinned     : bool = False,
                                    ) -> None:
        """Move a conversation and renumber its profile's selected order field."""
        conversation = self._conversations[window_uid]
        full_order   = self.ordered_window_uids(conversation.profile_pub_key)
        uids         = (self.ordered_window_uids(conversation.profile_pub_key, pinned=True) if pinned
                        else [uid for uid in full_order if self._conversations[uid].order_no_pinned == 0])
        if window_uid not in uids:
            raise ValidationError('Conversation does not belong to the selected order section.')
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(uids):
            raise ValidationError('Conversation index is outside the profile.')

        uids.remove(window_uid)
        uids.insert(index, window_uid)
        if not pinned:
            # Preserve pinned conversations' normal positions for when they are unpinned.
            unpinned = iter(uids)
            uids     = [uid if self._conversations[uid].order_no_pinned > 0 else next(unpinned) for uid in full_order]
        self.reassign_order_numbers(conversation.profile_pub_key, uids, pinned=pinned)

    def set_conversation_pinned(self,
                                window_uid : WindowUID,
                                *,
                                pinned     : bool,
                                ) -> None:
        """Append a newly pinned conversation, or remove it from the pinned order."""
        conversation = self._conversations[window_uid]
        uids         = self.ordered_window_uids(conversation.profile_pub_key, pinned=True)
        if pinned and window_uid not in uids:
            uids.append(window_uid)
        elif not pinned and window_uid in uids:
            uids.remove(window_uid)
        self.reassign_order_numbers(conversation.profile_pub_key, uids, pinned=True)

    def reassign_order_numbers(self,
                               profile_pub_key : OnionPublicKeyProfile,
                               window_uids     : list[WindowUID],
                               *,
                               pinned          : bool = False,
                               ) -> None:
        """Assign consecutive positions, using zero for conversations omitted from pinning."""
        expected = set(self.ordered_window_uids(profile_pub_key))
        supplied = set(window_uids)
        if len(supplied) != len(window_uids) or not supplied <= expected or (not pinned and supplied != expected):
            raise ValidationError('Conversation order has missing, duplicate, or unknown profile conversations.')

        if pinned:
            for uid in expected - supplied:
                self._conversations[uid].order_no_pinned = IntOrderNoPinned(0)

        for index, uid in enumerate(window_uids, start=1 if pinned else 0):
            conversation = self._conversations[uid]
            if pinned:
                conversation.order_no_pinned = IntOrderNoPinned(index)
            else:
                conversation.order_no = IntOrderNo(index)
