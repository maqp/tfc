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
from typing import Optional as O

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QHideEvent, QResizeEvent
from PySide6.QtWidgets import QLabel, QScrollArea, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayMigrationRequest, RelayPartialTFCAddress
from src.common.statics import FieldLength
from src.gui.common.theme.colors import ACCENT
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.relay.main_window.tabs.contact_requests_tab import (
    ContactRequestCard,
    ContactRequestDeletePopover,
    ContactRequestListArea,
)


class MigrationRequestsPage(QWidget):
    """Show received migration addresses under the profile that received them."""

    requests_available = Signal(bool)
    close_requested    = Signal(str, str)

    def __init__(self,
                 accent_color     : str  = ACCENT,
                 *,
                 show_copy_button : bool = False,
                 ) -> None:
        """Create the scrolling request list and its close-confirmation handle."""
        super().__init__()
        self._cards : dict[tuple[str, str], ContactRequestCard] = {}

        self._selected_request           : O[tuple[str, str]] = None
        self._partial_address_by_profile : dict[str, str]     = {}

        self._profile_address : str = ''
        self._accent_color    : str = accent_color

        self._show_copy_button = show_copy_button

        self._delete_handle = AnchoredPopoverHandle(self)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._scroll.verticalScrollBar().valueChanged.connect(self._scroll_moved)

        container = ContactRequestListArea()
        container.background_clicked.connect(self.clear_selection)
        self._card_layout = QVBoxLayout(container)
        self._card_layout.setContentsMargins(10, 10, 10, 10)
        self._card_layout.setSpacing(10)

        self._placeholder = QLabel('Migration requests will appear here.')
        self._placeholder.setObjectName('mutedLabel')
        self._placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._card_layout.addWidget(self._placeholder, stretch=1)
        self._card_layout.addStretch(0)
        self._scroll.setWidget(container)
        layout.addWidget(self._scroll)

    def apply_requests(self, requests: list[RelayMigrationRequest]) -> None:
        """Create address cards from backend notices tied to the profile."""
        for request in requests:
            identity = (request.profile_address, request.existing_address)
            old_card = self._cards.get(identity)
            if old_card is not None:
                if old_card.address == request.new_address:
                    if request.confirmation_code is not None:
                        old_card.set_confirmation_code(request.confirmation_code)
                    continue
                self.remove_request(identity)

            sender = request.existing_address[:FieldLength.ONION_ADDRESS_TRUNC]
            title  = (f'Received {request.timestamp:%Y-%m-%d %H:%M:%S}\n'
                      f'Contact {sender} is migrating their TFC address. New address is:')

            card = ContactRequestCard(request.new_address,
                                      show_copy_button  = self._show_copy_button,
                                      title_text        = title,
                                      accent_color      = self._accent_color,
                                      profile_address   = request.profile_address,
                                      confirmation_code = request.confirmation_code)
            card.clicked.connect(partial(self.select_request, identity))
            card.delete_button.setToolTip('Close migration request')
            card.delete_requested.connect(partial(self._confirm_close, identity))
            self._cards[identity] = card
            self._card_layout.insertWidget(self._card_layout.count() - 1, card)
        self._filter_cards()

    def set_profile(self, address: str) -> None:
        """Show only requests belonging to the selected local profile."""
        self._delete_handle.close()
        if self._profile_address != address:
            self.clear_selection()
        self._profile_address = address
        self._filter_cards()

    def prune_profiles(self, addresses: set[str]) -> None:
        """Remove notices belonging to deleted local profiles."""
        for identity in tuple(self._cards):
            if identity[0] not in addresses:
                self.remove_request(identity)
        self._partial_address_by_profile = {profile: address
                                            for profile, address in self._partial_address_by_profile.items()
                                            if profile in addresses}
        self._filter_cards()

    def apply_address_input(self, inputs: list[RelayPartialTFCAddress]) -> None:
        """Render input only on the selected migration card of its owning profile."""
        for address_input in inputs:
            profile = address_input.profile_address
            self._partial_address_by_profile[profile] = address_input.partial_address
            selected = self._selected_request
            if selected is not None and selected[0] == profile:
                self._cards[selected].render_feedback(address_input.partial_address)

    def select_request(self, identity: tuple[str, str]) -> None:
        """Select a visible migration card using the Contact Requests outline style."""
        if identity not in self._cards or identity[0] != self._profile_address:
            return
        self.clear_selection()
        self._selected_request = identity

        card = self._cards[identity]
        card.set_selected(True)
        card.render_feedback(self._partial_address_by_profile.get(identity[0], ''))

    def clear_selection(self) -> None:
        """Remove the selected outline and typing feedback from the migration card."""
        selected = self._selected_request
        if selected is not None:
            card = self._cards[selected]
            card.set_selected(False)
            card.render_feedback('')
        self._selected_request = None

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the current Relay accent to every address card."""
        self._accent_color = accent_color
        for card in self._cards.values():
            card.set_accent_color(accent_color)

    def _filter_cards(self) -> None:
        """Refresh card visibility and the empty-profile placeholder."""
        has_requests = False
        for (profile_address, _sender), card in self._cards.items():
            visible = bool(self._profile_address and profile_address == self._profile_address)
            card.setVisible(visible)
            has_requests = has_requests or visible
        self._placeholder.setVisible(not has_requests)
        self._card_layout.setStretch(0, 0 if has_requests else 1)
        self._card_layout.setStretch(self._card_layout.count() - 1, 1 if has_requests else 0)
        self.requests_available.emit(has_requests)

    def _confirm_close(self, identity: tuple[str, str]) -> None:
        """Ask for confirmation before dismissing a migration notice."""
        card = self._cards[identity]
        if self._delete_handle.is_open_for(card.delete_button):
            self._delete_handle.close()
            return
        popover = ContactRequestDeletePopover(self,
                                              'Close Migration Request',
                                              'Close this migration request card?')
        popover.deletion_confirmed.connect(partial(self.close_requested.emit, *identity))
        self._delete_handle.open(popover, card.delete_button)

    def remove_request(self, identity: tuple[str, str]) -> None:
        """Dismiss a request if it has not already been closed."""
        if self._selected_request == identity:
            self.clear_selection()

        card = self._cards.pop(identity, None)
        if card is None:
            return

        if self._delete_handle.is_open_for(card.delete_button):
            self._delete_handle.close()

        self._card_layout.removeWidget(card)
        card.deleteLater()
        self._filter_cards()

    def _scroll_moved(self, _value: int) -> None:
        """Keep an open confirmation anchored as the request list scrolls."""
        self._delete_handle.position()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the confirmation anchored while the page resizes."""
        super().resizeEvent(event)
        self._delete_handle.position()

    def hideEvent(self, event: QHideEvent) -> None:
        """Close the confirmation when the user leaves the migration tab."""
        self._delete_handle.close()
        super().hideEvent(event)
