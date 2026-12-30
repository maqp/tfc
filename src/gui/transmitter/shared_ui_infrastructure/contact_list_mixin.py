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

from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast, Optional as O, Self, TYPE_CHECKING

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import QListWidgetItem

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.entities.group_id import GroupID
from src.common.statics import FieldLength
from src.gui.common.widgets.chrome import truncate_name
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.statics import (
    ADD_CONTACT_PLACEHOLDER_ACCOUNT,
    ADD_CONTACT_PLACEHOLDER_TITLE,
    GROUP_SELECTOR_PREFIX,
    SYSTEM_LOG_ACCOUNT,
)

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


def _as_transmitter_window(mixin: 'ContactListMixin') -> 'TransmitterMainWindow':
    """Narrow the contact-list mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


@dataclass(frozen=True, slots=True)
class DraftRecipientPlaceholder:
    """Temporary contact-list row shown while add/contact/group workflows run."""
    title   : str = ADD_CONTACT_PLACEHOLDER_TITLE
    address : str = ''
    meta    : str = 'Draft address'

    @classmethod
    def from_input(cls,
                   title   : str,
                   address : str,
                   meta    : str = 'Draft address',
                   ) -> Self:
        """Trim the title and use lowercase address text without whitespace."""
        return cls(title.strip(),
                   ''.join(address.split()).lower(),
                   meta)


class ContactListMixin:
    """Contact-list row display, pseudo-accounts, and recipient selectors."""

    def __init__(self) -> None:
        """Create the contact/group caches and GUI-only draft row state."""
        super().__init__()

        self._contacts_by_address             : dict[str, ContactDisplay] = {}
        self._groups_by_id                    : dict[str, GroupDisplay]   = {}
        self._add_contact_placeholder         : DraftRecipientPlaceholder = DraftRecipientPlaceholder()
        self._add_contact_placeholder_item    : O[QListWidgetItem]        = None
        self._add_contact_placeholder_visible : bool                      = False

    @property
    def contacts_by_address(self) -> Mapping[str, ContactDisplay]:
        """Return the current contact displays indexed by address."""
        return self._contacts_by_address

    @property
    def groups_by_id(self) -> Mapping[str, GroupDisplay]:
        """Return the current group displays indexed by group ID."""
        return self._groups_by_id

    @property
    def add_contact_placeholder(self) -> DraftRecipientPlaceholder:
        """Return the current GUI-only add-contact identity."""
        return self._add_contact_placeholder

    @property
    def add_contact_placeholder_visible(self) -> bool:
        """Return True while an embedded workflow owns the draft-recipient row."""
        return self._add_contact_placeholder_visible

    def contact_for_address(self, address: str) -> O[ContactDisplay]:
        """Return the backend-confirmed contact display for an address."""
        return self._contacts_by_address.get(address)

    def group_for_id(self, group_id: str) -> O[GroupDisplay]:
        """Return the backend-confirmed group display for an identifier."""
        return self._groups_by_id.get(group_id)

    def apply_group_display(self, group: GroupDisplay) -> None:
        """Replace the cached display for a backend-confirmed group selection."""
        self._groups_by_id[group.group_id] = group

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_contact_item_display(self, item: QListWidgetItem, contact: ContactDisplay) -> None:
        """Attach contact row data consumed by RecipientListDelegate."""
        window = _as_transmitter_window(self)
        meta   = (self.truncated_address(contact)
                  if window.display_settings.show_truncated_address_in.shows_contact_list()
                  else '')

        name  = truncate_name(contact.nick)
        title = f'🛇 {name}' if contact.is_blocked else name
        item.setToolTip(contact.nick)
        item.setData(RecipientListDelegate.TITLE_ROLE, title)
        item.setData(RecipientListDelegate.META_ROLE, meta)

    def set_group_item_display(self, item: QListWidgetItem, group: GroupDisplay) -> None:
        """Attach group row data consumed by RecipientListDelegate."""
        window = _as_transmitter_window(self)
        meta   = (group.group_id
                  if window.display_settings.show_group_id_in.shows_contact_list()
                  else '')
        item.setToolTip(group.name)
        item.setData(RecipientListDelegate.TITLE_ROLE, truncate_name(group.name))
        item.setData(RecipientListDelegate.META_ROLE, meta)

    def set_add_contact_placeholder_item_display(self, item: QListWidgetItem) -> None:
        """Attach draft add-contact row data consumed by RecipientListDelegate."""
        placeholder  = self._add_contact_placeholder
        title        = placeholder.title
        address      = placeholder.address
        show_address = _as_transmitter_window(self).display_settings.show_truncated_address_in.shows_contact_list()

        if address and show_address:
            meta = address[:FieldLength.ONION_ADDRESS_TRUNC]
        else:
            meta = placeholder.meta

        item.setData(RecipientListDelegate.TITLE_ROLE, title)
        item.setData(RecipientListDelegate.META_ROLE, meta)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def show_add_contact_placeholder(self,
                                     title   : str,
                                     address : str,
                                     meta    : str = 'Draft address',
                                     ) -> None:
        """Create or refresh the GUI-only draft contact row."""
        window = _as_transmitter_window(self)
        self._add_contact_placeholder_visible = True
        self._add_contact_placeholder = DraftRecipientPlaceholder.from_input(title, address, meta)

        # Form edits may arrive while another profile is selected. Keep the
        # draft values, but show its row only under the profile that owns it.
        if not self.add_contact_placeholder_in_active_profile():
            return

        # Create the pseudo-row once; subsequent form edits only refresh its delegate data.
        if self._add_contact_placeholder_item is None:
            item = QListWidgetItem()
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsDragEnabled)
            item.setData(Qt.ItemDataRole.UserRole, ADD_CONTACT_PLACEHOLDER_ACCOUNT)
            self.set_add_contact_placeholder_item_display(item)
            window.contacts_widget.addItem(item)
            self._add_contact_placeholder_item = item
            return

        self.set_add_contact_placeholder_item_display(self._add_contact_placeholder_item)

    def update_add_contact_placeholder(self, title: str, address: str) -> None:
        """Update the draft add-contact row from form input."""
        window = _as_transmitter_window(self)
        if not self._add_contact_placeholder_visible:
            return

        self.show_add_contact_placeholder(title, address)
        if self.is_add_contact_placeholder_address(window.selected_address):
            window.render_add_contact_header()

    def select_add_contact_placeholder(self) -> None:
        """Select the GUI-only draft contact row."""
        window = _as_transmitter_window(self)
        if not self.add_contact_placeholder_in_active_profile():
            return
        if self._add_contact_placeholder_item is None:
            self.show_add_contact_placeholder(self._add_contact_placeholder.title,
                                              self._add_contact_placeholder.address,
                                              self._add_contact_placeholder.meta)

        item = cast(QListWidgetItem, self._add_contact_placeholder_item)

        # Reinvoke selection explicitly when Qt cannot emit currentItemChanged for the same row.
        if window.contacts_widget.currentItem() is item:
            window.select_contact(item, None)
            return

        window.contacts_widget.setCurrentItem(item)

    def remove_add_contact_placeholder(self) -> None:
        """Remove the GUI-only draft contact row."""
        window = _as_transmitter_window(self)

        self._add_contact_placeholder_visible = False
        self._add_contact_placeholder         = DraftRecipientPlaceholder()

        item = self._add_contact_placeholder_item
        self._add_contact_placeholder_item = None
        if item is None:
            return

        contacts    = window.contacts_widget
        row         = contacts.row(item)
        was_current = contacts.currentItem() is item

        # Suppress a transient selection callback while removing the GUI-only pseudo-row.
        with QSignalBlocker(contacts):
            contacts.takeItem(row)
            if was_current:
                contacts.setCurrentRow(-1)

        # Clear logical selection state when the removed row owned the active workflow.
        if self.is_add_contact_placeholder_address(window.selected_address):
            window.set_selected_recipient(None)

    @staticmethod
    def truncated_address(contact: ContactDisplay) -> str:
        """Return the visible contact-account prefix."""
        return contact.address[:FieldLength.ONION_ADDRESS_TRUNC]

    @staticmethod
    def is_system_log_address(address: O[str]) -> bool:
        """Return True when address is the GUI system-log pseudo-contact."""
        return address == SYSTEM_LOG_ACCOUNT

    @staticmethod
    def is_add_contact_placeholder_address(address: O[str]) -> bool:
        """Return True when address is the GUI add-contact draft row."""
        return address == ADD_CONTACT_PLACEHOLDER_ACCOUNT

    def add_contact_placeholder_in_active_profile(self) -> bool:
        """Keep an address-form draft in its selected profile's conversation list."""
        window = _as_transmitter_window(self)
        choice = window.contact_profile_choice
        if choice is None or choice.existing_profile_id is None:
            return True
        backend = window.backend
        return (backend is not None
                and any(profile.active and profile.profile_pub_key == choice.existing_profile_id
                        for profile in backend.list_profiles()))

    @classmethod
    def is_special_window_address(cls, address: O[str]) -> bool:
        """Return True when address is a GUI special-window pseudo-contact."""
        return (cls.is_system_log_address(address)
                or cls.is_add_contact_placeholder_address(address))

    @staticmethod
    def group_selector(group_id: str) -> str:
        """Return an internal list selector for a group."""
        return f'{GROUP_SELECTOR_PREFIX}{group_id}'

    @staticmethod
    def is_group_selector(selector: O[str]) -> bool:
        """Return True when a recipient selector identifies a group row."""
        return bool(selector and selector.startswith(GROUP_SELECTOR_PREFIX))

    @staticmethod
    def group_id_from_selector(selector: str) -> str:
        """Return the human-readable group ID from an internal selector."""
        return selector[len(GROUP_SELECTOR_PREFIX):]

    @classmethod
    def backend_recipient(cls, selector: str) -> str | GroupID:
        """Return the contact address or the explicitly identified group."""
        if cls.is_group_selector(selector):
            return GroupID.from_string(cls.group_id_from_selector(selector))
        return selector

    def selected_backend_recipient(self) -> O[str | GroupID]:
        """Return the backend recipient for the active conversation, if any."""
        selected_address = _as_transmitter_window(self).selected_address
        if selected_address is None or self.is_special_window_address(selected_address):
            return None

        # Reject targets removed since selection.
        if self.is_group_selector(selected_address):
            group_id = self.group_id_from_selector(selected_address)
            return self.backend_recipient(selected_address) if group_id in self._groups_by_id else None

        return selected_address if selected_address in self._contacts_by_address else None

    def selected_recipient_name(self) -> str:
        """Return the visible name for the active contact or group."""
        selected_address = _as_transmitter_window(self).selected_address
        if selected_address is None:
            return ''

        if self.is_group_selector(selected_address):
            group = self._groups_by_id.get(self.group_id_from_selector(selected_address))
            return group.name if group is not None else ''

        contact = self._contacts_by_address.get(selected_address)
        return contact.nick if contact is not None else ''

    def remember_special_window_return_target(self) -> None:
        """Remember the active contact or group before opening a special window."""
        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if selected_address is None or self.is_special_window_address(selected_address):
            return

        window.set_special_window_return_target(selected_address)

    def special_window_return_available(self) -> bool:
        """Return True when the saved special-window return target still exists."""
        address = _as_transmitter_window(self).special_window_return_address
        if address is None or self.is_special_window_address(address):
            return False

        if self.is_group_selector(address):
            return self.group_id_from_selector(address) in self._groups_by_id

        return address in self._contacts_by_address

    def selected_group_is_empty(self) -> bool:
        """Return True when the selected recipient is a group without members."""
        selected_address = _as_transmitter_window(self).selected_address
        if selected_address is None or not self.is_group_selector(selected_address):
            return False

        group_id = self.group_id_from_selector(selected_address)
        group    = self._groups_by_id.get(group_id)
        return group is not None and not group.member_addresses

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def refresh_contacts(self,
                         select_address   : O[str] = None,
                         emit_selection   : bool   = True,
                         *,
                         refresh_profiles : bool   = True,
                         ) -> None:
        """Reload recipients and optionally refresh the profile rows."""
        window = _as_transmitter_window(self)
        if refresh_profiles:
            window.refresh_profiles()
        address_to_select = select_address if select_address is not None else window.selected_address
        contacts          = window.contacts_widget

        backend          = window.backend
        contact_displays = backend.list_contacts() if backend is not None else []
        group_displays   = backend.list_groups()   if backend is not None else []

        # Take one backend snapshot before replacing rows; preserve the caller's signal state.
        with QSignalBlocker(contacts):
            self._contacts_by_address.clear()
            self._groups_by_id.clear()
            self._add_contact_placeholder_item = None
            contacts.clear()
            selected_row = self._populate_recipient_rows(contact_displays, group_displays, address_to_select)
            if backend is not None:
                selected_row = self._restore_add_contact_placeholder(address_to_select, selected_row)

        window.refresh_traffic_masking_indicators()

        if backend is None:
            window.refresh_message_completions()
            return

        window.refresh_message_completions()
        window.set_status(
            f'{len(self._contacts_by_address)} contact(s), {len(self._groups_by_id)} group(s)')

        # Apply one stable selection only after caches, rows, and completion data agree.
        self._restore_recipient_selection(address_to_select, selected_row, emit_selection)

    def _populate_recipient_rows(self,
                                 contact_displays  : list[ContactDisplay],
                                 group_displays    : list[GroupDisplay],
                                 address_to_select : O[str],
                                 ) -> int:
        """Append backend contacts and groups and return the matching row index."""
        window   = _as_transmitter_window(self)
        contacts = window.contacts_widget

        selected_row = -1

        # Pinning has its own order; unpinning restores the normal conversation position.
        recipients: list[ContactDisplay | GroupDisplay] = [*contact_displays, *group_displays]
        ordered = sorted(recipients, key=lambda display: (display.order_no_pinned == 0,
                                                          display.order_no_pinned or display.order_no))
        for recipient in ordered:
            row  = contacts.count()
            item = QListWidgetItem()
            item.setData(RecipientListDelegate.PINNED_ROLE, recipient.order_no_pinned > 0)
            if isinstance(recipient, ContactDisplay):
                selector = recipient.address
                self.set_contact_item_display(item, recipient)
                self._contacts_by_address[selector] = recipient
            else:
                selector = self.group_selector(recipient.group_id)
                self.set_group_item_display(item, recipient)
                self._groups_by_id[recipient.group_id] = recipient

            item.setData(Qt.ItemDataRole.UserRole, selector)
            contacts.addItem(item)
            if selector == address_to_select:
                selected_row = row

        return selected_row

    def _restore_add_contact_placeholder(self,
                                         address_to_select : O[str],
                                         selected_row      : int,
                                         ) -> int:
        """Append the active draft-contact row and update the matching row index."""
        window   = _as_transmitter_window(self)
        contacts = window.contacts_widget
        if not self._add_contact_placeholder_visible or not self.add_contact_placeholder_in_active_profile():
            return selected_row

        # Keep the GUI-only draft after backend-owned contacts and groups.
        row  = contacts.count()
        item = QListWidgetItem()
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsDragEnabled)
        item.setData(Qt.ItemDataRole.UserRole, ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.set_add_contact_placeholder_item_display(item)
        contacts.addItem(item)
        self._add_contact_placeholder_item = item
        return row if address_to_select == ADD_CONTACT_PLACEHOLDER_ACCOUNT else selected_row

    def _restore_recipient_selection(self,
                                     address_to_select : O[str],
                                     selected_row      : int,
                                     emit_selection    : bool,
                                     ) -> None:
        """Restore the requested conversation or clear stale selection state."""
        window   = _as_transmitter_window(self)
        contacts = window.contacts_widget
        # The system log is not a physical list row, so restore it through its own view.
        if address_to_select == SYSTEM_LOG_ACCOUNT:
            window.select_system_log()
            return

        if selected_row >= 0:
            if emit_selection:
                contacts.setCurrentRow(selected_row)
            else:
                with QSignalBlocker(contacts):
                    contacts.setCurrentRow(selected_row)
            return

        # Drop selections whose contact or group disappeared during the refresh.
        window.set_selected_recipient(None)
        window.update_conversation_state()

    def apply_contact_display(self, contact: ContactDisplay) -> None:
        """Update cached contact display data and visible widgets."""
        window   = _as_transmitter_window(self)
        previous = self._contacts_by_address.get(contact.address)

        self._contacts_by_address[contact.address] = contact
        current = cast(O[QListWidgetItem], window.contacts_widget.currentItem())
        if current is not None and str(current.data(Qt.ItemDataRole.UserRole)) == contact.address:
            self.set_contact_item_display(current, contact)
            window.render_selected_contact(contact)

        if (window.selected_address == contact.address and previous is not None
                and previous.is_blocked != contact.is_blocked):
            window.update_conversation_state()

        window.refresh_message_completions()

    def apply_contact_displays(self, contacts: list[ContactDisplay]) -> None:
        """Update cached contact display data and visible contact rows."""
        window         = _as_transmitter_window(self)
        recipient_list = window.contacts_widget
        previous       = self._contacts_by_address.get(window.selected_address or '')
        # Update the complete cache first so every visible row sees a consistent batch.
        for contact in contacts:
            self._contacts_by_address[contact.address] = contact

        # Ignore pseudo-accounts while refreshing only rows present in the incoming batch.
        for row in range(recipient_list.count()):
            item    = recipient_list.item(row)
            address = str(item.data(Qt.ItemDataRole.UserRole))
            if self.is_special_window_address(address):
                continue
            if address in self._contacts_by_address:
                self.set_contact_item_display(item, self._contacts_by_address[address])

        # Rerender the active contact header after its row and cache have both been updated.
        selected_address = window.selected_address
        if (selected_address is not None
                and not self.is_special_window_address(selected_address)
                and not self.is_group_selector(selected_address)):
            selected_contact = self._contacts_by_address.get(selected_address)
            if selected_contact is not None:
                window.render_selected_contact(selected_contact)
                if previous is not None and previous.is_blocked != selected_contact.is_blocked:
                    window.update_conversation_state()

        window.refresh_message_completions()
