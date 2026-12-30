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

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QHideEvent, QResizeEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayMigrationResponse
from src.common.statics import FieldLength
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.buttons import IconButton
from src.gui.common.widgets.chrome import Panel
from src.gui.common.widgets.confirmation import ConfirmationCodeLabel
from src.gui.relay.main_window.tabs.contact_requests_tab import ContactRequestDeletePopover


class MigrationResponseCard(Panel):
    """Display a contact's address-change response and its close action."""

    def __init__(self, response: RelayMigrationResponse) -> None:
        """Create the notice using addresses supplied by the backend."""
        super().__init__()
        self.response = response

        contact = response.contact_address[:FieldLength.ONION_ADDRESS_TRUNC]
        profile = response.new_address[:FieldLength.ONION_ADDRESS_TRUNC]

        received = QLabel(f'Received {response.timestamp:%Y-%m-%d %H:%M:%S}')
        received.setTextFormat(Qt.TextFormat.PlainText)
        received.setObjectName('mutedLabel')
        received.setProperty('role', 'panelFill')
        received.setWordWrap(True)

        title = QLabel(f'Contact {contact} now uses your new profile U:{profile}')
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setProperty('role', 'panelFill')
        title.setWordWrap(True)

        self.close_button = IconButton('X', 'Close migration response')
        self.close_button.setProperty('variant', 'danger')
        self.close_button.setFixedSize(self.close_button.sizeHint())
        self.close_button.setStyleSheet('QPushButton[role="icon"][variant="danger"] { font-size: 18px; }')

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(8)
        contents = QVBoxLayout()
        contents.addWidget(received)
        contents.addWidget(title)
        self._code_title = QLabel('Confirmation Code')
        self._code_title.setObjectName('mutedLabel')
        self._code_title.setProperty('role', 'panelFill')
        self._code_title.setAlignment(Qt.AlignmentFlag.AlignCenter)

        code = '' if response.confirmation_code is None else response.confirmation_code.hr_code

        self._code_value = ConfirmationCodeLabel(code)
        contents.addWidget(self._code_title)
        contents.addWidget(self._code_value)
        if response.confirmation_code is None:
            self.hide_confirmation_code()
        layout.addLayout(contents, stretch=1)
        layout.addWidget(self.close_button, alignment=Qt.AlignmentFlag.AlignTop)

    def hide_confirmation_code(self) -> None:
        """Hide the code block while keeping this response card in place."""
        self._code_title.hide()
        self._code_value.hide()


class MigrationResponsesPage(QWidget):
    """Show responses under the local profile that received each notice."""

    responses_available = Signal(bool)
    close_requested     = Signal(str, str)

    def __init__(self) -> None:
        """Create the scrolling response list and close-confirmation handle."""
        super().__init__()
        self._cards : dict[tuple[str, str], MigrationResponseCard] = {}

        self._profile_address = ''
        self._close_handle    = AnchoredPopoverHandle(self)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._scroll.verticalScrollBar().valueChanged.connect(self._scroll_moved)

        container = QWidget()
        self._card_layout = QVBoxLayout(container)
        self._card_layout.setContentsMargins(10, 10, 10, 10)
        self._card_layout.setSpacing(10)

        self._placeholder = QLabel('Migration responses will appear here.')
        self._placeholder.setObjectName('mutedLabel')
        self._placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._card_layout.addWidget(self._placeholder, stretch=1)
        self._card_layout.addStretch(0)
        self._scroll.setWidget(container)
        layout.addWidget(self._scroll)

    def apply_responses(self, responses: list[RelayMigrationResponse]) -> list[RelayMigrationResponse]:
        """Create response cards and return notices that changed the displayed list."""
        changed_responses: list[RelayMigrationResponse] = []
        for response in responses:
            identity = (response.profile_address, response.contact_address)
            old_card = self._cards.get(identity)
            if old_card is not None:
                if (old_card.response.new_address == response.new_address
                        and old_card.response.confirmation_code == response.confirmation_code):
                    continue
                if old_card.response.new_address == response.new_address and response.confirmation_code is None:
                    old_card.response = response
                    old_card.hide_confirmation_code()
                    continue
                self.remove_response(identity)

            card = MigrationResponseCard(response)
            card.close_button.clicked.connect(partial(self._confirm_close, identity))
            self._cards[identity] = card
            self._card_layout.insertWidget(self._card_layout.count() - 1, card)
            changed_responses.append(response)
        self._filter_cards()
        return changed_responses

    def set_profile(self, address: str) -> None:
        """Show only responses received by the selected local profile."""
        self._close_handle.close()
        self._profile_address = address
        self._filter_cards()

    def prune_profiles(self, addresses: set[str]) -> None:
        """Remove responses belonging to deleted local profiles."""
        for identity in tuple(self._cards):
            if identity[0] not in addresses:
                self.remove_response(identity)

    def _filter_cards(self) -> None:
        """Refresh cards and expose the tab only when this profile has responses."""
        has_responses = False
        for (profile_address, _contact), card in self._cards.items():
            visible = bool(self._profile_address and profile_address == self._profile_address)
            card.setVisible(visible)
            has_responses = has_responses or visible
        self._placeholder.setVisible(not has_responses)
        self._card_layout.setStretch(0, 0 if has_responses else 1)
        self._card_layout.setStretch(self._card_layout.count() - 1, 1 if has_responses else 0)
        self.responses_available.emit(has_responses)

    def _confirm_close(self, identity: tuple[str, str]) -> None:
        """Ask for confirmation before removing a response card."""
        card = self._cards[identity]
        if self._close_handle.is_open_for(card.close_button):
            self._close_handle.close()
            return
        popover = ContactRequestDeletePopover(self,
                                              'Close Migration Response',
                                              'Close this migration response card?')
        popover.deletion_confirmed.connect(partial(self.close_requested.emit, *identity))
        self._close_handle.open(popover, card.close_button)

    def remove_response(self, identity: tuple[str, str]) -> None:
        """Remove a response if it has not already been dismissed."""
        card = self._cards.pop(identity, None)
        if card is None:
            return
        if self._close_handle.is_open_for(card.close_button):
            self._close_handle.close()
        self._card_layout.removeWidget(card)
        card.deleteLater()
        self._filter_cards()

    def _scroll_moved(self, _value: int) -> None:
        """Keep an open confirmation anchored while the response list scrolls."""
        self._close_handle.position()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the confirmation anchored while the page resizes."""
        super().resizeEvent(event)
        self._close_handle.position()

    def hideEvent(self, event: QHideEvent) -> None:
        """Close the confirmation when the user leaves the response tab."""
        self._close_handle.close()
        super().hideEvent(event)
