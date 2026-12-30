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

from functools import partial
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtWidgets import QMenu

from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.gui.common.widgets.buttons import add_menu_button_action, ButtonStyle
from src.gui.transmitter.contact_management.contact_sharing.share_contact_dialog import ShareContactDialog

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


CONTACT_SHARING_ERRORS = (KeyError, OSError, RuntimeError, SoftError, ValidationError)


def _as_transmitter_window(mixin: 'ContactSharingMixin') -> 'TransmitterMainWindow':
    """Narrow the contact-sharing mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', mixin)


class ContactSharingMixin:
    """Contact-card recipient selection and sharing workflows."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Initialize contact-sharing menus and popover state."""
        super().__init__()
        self._contact_context_menu  : O[QMenu]              = None
        self._share_contact_popover : O[ShareContactDialog] = None

    @property
    def contact_context_menu(self) -> O[QMenu]:
        """Return the currently open contact context menu."""
        return self._contact_context_menu

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def open_contact_context_menu(self, position: QPoint) -> None:
        """Offer actions for the contact or group in the clicked conversation row."""
        window   = _as_transmitter_window(self)
        contacts = window.contacts_widget
        item     = contacts.itemAt(position)
        if item is None:
            return

        address = str(item.data(Qt.ItemDataRole.UserRole))
        group   = (window.groups_by_id.get(window.group_id_from_selector(address))
                   if window.is_group_selector(address) else None)
        contact = window.contacts_by_address.get(address)

        conversation = contact if contact is not None else group
        if conversation is None:
            return

        contacts.setCurrentItem(item)
        menu = QMenu(window)

        self._contact_context_menu = menu

        masking_active = window.traffic_masking_enabled()
        if contact is not None:
            share_button = add_menu_button_action(menu,
                                                  'Share this contact to...',
                                                  partial(self._open_share_contact_dialog, contact.address),
                                                  minimum_width=190)
            if masking_active:
                share_button.setEnabled(False)
                share_button.setToolTip('Disabled during Traffic Masking')

        pinned = conversation.order_no_pinned > 0

        pin_action = menu.addAction('Unpin Conversation' if pinned else 'Pin Conversation')
        pin_action.triggered.connect(partial(self._set_conversation_pinned, address, not pinned))
        if masking_active:
            pin_action.setEnabled(False)
            pin_action.setToolTip('Disabled during Traffic Masking')

        if contact is not None:
            block_action = menu.addAction('Unblock Contact' if contact.is_blocked else 'Block Contact')
            block_action.triggered.connect(partial(window.block_contact_requested.emit,
                                                   contact.address,
                                                   not contact.is_blocked))

            open_details_action = menu.addAction('Open Contact Settings')
            open_details_action.triggered.connect(window.open_contact_details)

        delete_button = add_menu_button_action(menu,
                                               'Delete Contact' if contact is not None else 'Delete Group',
                                               partial(window.request_recipient_removal, address),
                                               style=ButtonStyle.DESTRUCTIVE)
        if masking_active:
            delete_button.setEnabled(False)
            delete_button.setToolTip('Disabled during Traffic Masking')

        window.apply_popup_menu_theme(menu)
        menu.aboutToHide.connect(partial(self._clear_contact_context_menu, menu))
        menu.popup(contacts.viewport().mapToGlobal(position))

    def _set_conversation_pinned(self,
                                 selector : str,
                                 pinned   : bool,
                                 ) -> None:
        """Pin the conversation that was clicked and refresh the rows without reselecting it."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            try:
                if window.is_group_selector(selector):
                    group_id = GroupID.from_string(window.group_id_from_selector(selector))
                    group    = backend.group_list.get_group_by_id(group_id)
                    uid      = WindowUID.for_group(group)
                else:
                    contact = backend.contact_list.get_contact_by_address_or_nick(selector)
                    uid     = WindowUID.for_contact(contact)
                backend.set_conversation_pinned(uid, pinned=pinned)
            finally:
                window.refresh_contacts(emit_selection=False)
        except (*CONTACT_SHARING_ERRORS, ValueError) as error:
            window.set_status(str(error))

    def _clear_contact_context_menu(self, menu: QMenu) -> None:
        """Release the contact context menu once Qt closes it."""
        if self._contact_context_menu is menu:
            self._contact_context_menu = None

    def _open_share_contact_dialog(self, shared_address: str) -> None:
        """Open the recipient popover for the contact on the card."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.traffic_masking_enabled():
            window.set_status('Sharing contacts is disabled during Traffic Masking.')
            return

        shared = window.contacts_by_address.get(shared_address)
        if shared is None:
            window.set_status('Contact no longer exists.')
            return

        if self._contact_context_menu is not None:
            self._contact_context_menu.close()

        if window.selected_address != shared.address and not window.select_contact_address(shared.address):
            return

        window.close_contact_settings_card()
        self.close_share_contact_popover()

        popover = ShareContactDialog(window,
                                     shared,
                                     list(window.contacts_by_address.values()),
                                     list(window.groups_by_id.values()),
                                     accent_color=window.accent_color)
        self._share_contact_popover = popover
        popover.accepted.connect(partial(self._share_contact_via_dialog, shared.address, popover))
        popover.finished.connect(partial(self._clear_share_contact_popover, popover))

        self.position_share_contact_popover()
        popover.focus_search()
        QTimer.singleShot(0, self.position_share_contact_popover)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def position_share_contact_popover(self) -> None:
        """Place the recipient picker below the active contact name."""
        window  = _as_transmitter_window(self)
        popover = self._share_contact_popover
        if popover is None:
            return

        anchor_tip = window.contact_settings_anchor_tip()
        margin     = 8
        width      = min(popover.PREFERRED_WIDTH, max(1, window.width() - (2 * margin)))
        x          = anchor_tip.x() - popover.ARROW_MARGIN
        x          = max(margin, min(x, window.width() - width - margin))
        y          = max(margin, anchor_tip.y())
        height     = min(popover.PREFERRED_HEIGHT, max(1, window.height() - y - margin))

        popover.setGeometry(x, y, width, height)
        popover.set_arrow_tip_x(anchor_tip.x() - x)
        popover.show()
        popover.raise_()

    def close_share_contact_popover(self) -> None:
        """Close the contact-sharing popover when the conversation changes."""
        if self._share_contact_popover is not None:
            self._share_contact_popover.close()

    def _clear_share_contact_popover(self,
                                     popover : ShareContactDialog,
                                     _result : int = 0,
                                     ) -> None:
        """Release the contact-sharing popover reference after it closes."""
        if self._share_contact_popover is popover:
            self._share_contact_popover = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _share_contact_via_dialog(self, shared_address: str, dialog: ShareContactDialog) -> None:
        """Authenticate sharing the contact with the captured recipient addresses."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        shared = window.contacts_by_address.get(shared_address)
        if shared is None:
            window.set_status('Contact no longer exists.')
            return

        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key
        target          = dialog.selected_target_title

        share_contact = partial(self._queue_contact_share, profile_pub_key, shared_address,
                                dialog.recipient_addresses, target)
        if backend.settings.auth_share_contact:
            window.open_action_authentication(
                owner            = window,
                anchor           = window.conversation_title,
                on_authenticated = share_contact,
                arrow_edge       = 'top',
                arrow_alignment  = 'left',
                description      = f'Share {shared.nick} with {target}.',
                on_rejected      = partial(window.set_status, 'Contact sharing canceled.'),
            )
            return

        share_contact()

    def _queue_contact_share(self,
                             profile_pub_key : 'OnionPublicKeyProfile',
                             shared_address  : str,
                             recipients      : tuple[str, ...],
                             target          : str,
                             ) -> None:
        """Share the authorized contact card only from its captured profile."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('Contact sharing aborted: the active profile changed.')
            return

        shared = window.contacts_by_address.get(shared_address)
        if shared is None:
            window.set_status('Contact no longer exists.')
            return

        try:
            recipient_count = backend.share_contact_card(shared.address, list(recipients))
        except CONTACT_SHARING_ERRORS as error:
            window.set_status(str(error))
            return

        recipient_suffix = '' if recipient_count == 1 else 's'
        window.set_status(
            f'Shared {shared.nick} with {target} ({recipient_count} recipient{recipient_suffix}).')
