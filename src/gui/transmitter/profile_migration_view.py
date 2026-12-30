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

from collections.abc import Callable
from typing import Optional as O, TYPE_CHECKING

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QAbstractItemView, QHBoxLayout, QLabel, QListWidgetItem, QPushButton, QSizePolicy, QStackedWidget, QVBoxLayout

from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Panel
from src.gui.transmitter.common import configure_round_help_button
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice, SelectProfileDialog
from src.gui.transmitter.main_window.navigation_pane.contact_list import ContactList, RecipientListDelegate

if TYPE_CHECKING:
    from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.entities.contact import Contact


class ProfileMigrationView(Panel):
    """Select contacts and a destination profile for a migration request."""

    contacts_selected = Signal()
    profile_selected  = Signal()

    def __init__(self,
                 cancel           : Callable[[], None],
                 open_help        : Callable[[], None],
                 contacts         : list['Contact'],
                 existing_profile : 'OnionPublicKeyProfile',
                 accent_color     : str,
                 ) -> None:
        """Create a scrollable contact list with single-click selection toggles."""
        super().__init__()
        self._accent_color = accent_color
        self._contact_keys = {c.onion_address: c.onion_pub_key for c in contacts}

        self._profile_selection : O[SelectProfileDialog]            = None
        self.existing_profile   : OnionPublicKeyProfile             = existing_profile
        self.selected_contacts  : tuple[OnionPublicKeyContact, ...] = ()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        self._title = QLabel('Select Contacts to Migrate')
        self._title.setObjectName('pageTitle')
        self._title.setProperty('role', 'panelFill')

        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(cancel)

        self.ok_button = QPushButton('OK')
        self.ok_button.setProperty('role', 'send')
        self.ok_button.setProperty('readyToSend', 'false')
        self.ok_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ok_button.setEnabled(False)
        self.ok_button.clicked.connect(self.submit)

        self.help_button = QPushButton('?')
        self.help_button.clicked.connect(open_help)

        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(8)
        header.addWidget(self._title)
        header.addStretch(1)
        header.addWidget(self.cancel_button)
        header.addWidget(self.ok_button)
        header.addWidget(self.help_button)
        layout.addLayout(header)

        self.contact_list = ContactList(lambda: self._accent_color)
        self.contact_list.setSelectionMode(QAbstractItemView.SelectionMode.MultiSelection)
        for contact in contacts:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, contact.onion_address)
            item.setData(RecipientListDelegate.TITLE_ROLE, contact.nick.value)
            item.setData(RecipientListDelegate.META_ROLE, contact.onion_pub_key.short_address)
            self.contact_list.addItem(item)
        self.contact_list.itemSelectionChanged.connect(self._update_ok_button)
        self._content = QStackedWidget()
        self._content.addWidget(self.contact_list)
        layout.addWidget(self._content, stretch=1)
        self.set_accent_color(accent_color)

    def show_profile_selection(self, profiles: list['ProfileDisplay']) -> None:
        """Show the existing profile chooser with migration's destination title."""
        dialog = SelectProfileDialog(self, profiles, self._accent_color)
        dialog.setWindowTitle('Select New Profile for Migration')
        dialog.setWindowFlags(Qt.WindowType.Widget)
        dialog.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        # Keep all names reserved while excluding the source as a destination.
        source_index = dialog.profile_combo.findData(self.existing_profile.public_bytes_raw.hex())
        dialog.profile_combo.removeItem(source_index)
        dialog.ok_enabled_changed.connect(self._update_ok_button)
        self._profile_selection = dialog
        self._title.setText(dialog.windowTitle())
        self._content.addWidget(dialog)
        self._content.setCurrentWidget(dialog)
        self._update_ok_button()

    @property
    def profile_choice(self) -> O[ContactProfileChoice]:
        """Return the chosen destination profile or new profile name."""
        if self._profile_selection is None:
            return None
        return self._profile_selection.choice

    def submit(self) -> None:
        """Store contacts or confirm the selected destination profile."""
        if self._profile_selection is None:
            self.store_selected_contacts()
            self.contacts_selected.emit()
        elif self._profile_selection.can_submit:
            self.profile_selected.emit()

    def dismiss_info(self) -> None:
        """Close the profile chooser's contextual information popover."""
        if self._profile_selection is not None:
            self._profile_selection.dismiss_info()

    def store_selected_contacts(self) -> None:
        """Keep the selected contacts' Onion public keys."""
        selected_items = self.contact_list.selectedItems()
        self.selected_contacts = tuple(self._contact_keys[str(item.data(Qt.ItemDataRole.UserRole))]
                                       for item in selected_items)

    def _update_ok_button(self, *_args: object) -> None:
        """Enable OK when the current selection can advance."""
        if self._profile_selection is None:
            enabled = bool(self.contact_list.selectedItems())
        else:
            enabled = self._profile_selection.can_submit
        self.ok_button.setEnabled(enabled)
        self.ok_button.setProperty('readyToSend', 'true' if enabled else 'false')
        self.ok_button.style().unpolish(self.ok_button)
        self.ok_button.style().polish(self.ok_button)
        self.ok_button.update()

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent to help and selected contact rows."""
        self._accent_color = accent_color
        configure_round_help_button(self.help_button, 'profileMigrationHelpButton', accent_color)
        self.contact_list.viewport().update()
        if self._profile_selection is not None:
            self._profile_selection.set_accent_color(accent_color)
