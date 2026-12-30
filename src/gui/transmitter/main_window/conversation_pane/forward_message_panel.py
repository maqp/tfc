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

import time

from collections.abc import Callable
from typing import cast, Optional as O

from PySide6.QtCore import QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QLabel, QListWidgetItem, QPushButton, QVBoxLayout

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, KexStatus
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import truncate_name
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.main_window.navigation_pane.navigation_pane import NavigationPane
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX


FORWARD_SELECTION_ERRORS = (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError)


class ForwardMessagePanel(NavigationPane):
    """Choose a forwarding destination without changing the active conversation."""
    canceled           = Signal()
    expired            = Signal()
    recipient_selected = Signal(str, str)

    def __init__(self,
                 backend               : TransmitterBackend,
                 display_settings      : GuiDisplaySettings,
                 accent_color_provider : Callable[[], str],
                 message_text          : str,
                 *,
                 delete_at             : int = 0,
                 ) -> None:
        """Reuse profile and conversation navigation with explicit Cancel and OK actions."""
        super().__init__(accent_color_provider)
        self._backend          = backend
        self._display_settings = display_settings
        self.message_text      = message_text
        self.delete_at         = delete_at

        # Replace the navigation header with forwarding controls.
        self.system_log_button.hide()
        self.add_button.hide()
        while self.header_layout.count():
            self.header_layout.takeAt(0)
        self.title = QLabel('Select Contact or Group to Forward The Message to')
        self.title.setObjectName('pageTitle')
        self.title.setProperty('role', 'panelFill')
        self.title.setWordWrap(True)
        self.header_layout.insertWidget(0, self.title, stretch=1)

        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(self.canceled.emit)
        self.ok_button = QPushButton('OK')
        self.ok_button.setProperty('role', 'send')
        self.ok_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ok_button.clicked.connect(self.submit)
        self.header_layout.addWidget(self.cancel_button, alignment=Qt.AlignmentFlag.AlignTop)
        self.header_layout.addWidget(self.ok_button, alignment=Qt.AlignmentFlag.AlignTop)

        self.notice = QLabel()
        self.notice.setObjectName('mutedLabel')
        self.notice.setProperty('role', 'panelFill')
        self.notice.setWordWrap(True)
        self.notice.hide()
        cast(QVBoxLayout, self.layout()).addWidget(self.notice)

        # Start with the active profile; browsing here leaves the main conversation unchanged.
        self.contacts.currentItemChanged.connect(self._update_ok_button)
        self.profiles.currentItemChanged.connect(self._select_profile)
        active_row   = -1
        show_address = display_settings.show_truncated_profile_address_in.shows_profile_list()

        with QSignalBlocker(self.profiles):
            for row, profile in enumerate(backend.list_profiles()):
                item = QListWidgetItem()
                item.setData(Qt.ItemDataRole.UserRole, profile.profile_pub_key)
                item.setData(RecipientListDelegate.TITLE_ROLE, profile.name)
                item.setData(RecipientListDelegate.META_ROLE, profile.truncated_address if show_address else '')
                item.setData(RecipientListDelegate.STATUS_ROLE, profile.desired_online)
                self.profiles.addItem(item)
                if profile.active:
                    active_row = row

        self.profiles.setCurrentRow(active_row if active_row >= 0 else 0)
        self._update_ok_button()

        # Keep the forwarding copy subject to the source message's expiry.
        self._expiry_timer = QTimer(self)
        self._expiry_timer.setInterval(250)
        self._expiry_timer.timeout.connect(self._check_expiry)
        if delete_at:
            self._expiry_timer.start()

    def _select_profile(self,
                        current   : O[QListWidgetItem],
                        _previous : O[QListWidgetItem],
                        ) -> None:
        """Display one profile's recipients using read-only backend summaries."""
        self.contacts.clear()
        self.show_notice('')
        if current is None:
            return
        profile_id = str(current.data(Qt.ItemDataRole.UserRole))
        try:
            profile  = self._backend.get_profile_public_key(profile_id)
            contacts = self._backend.list_contacts(profile)
            groups   = self._backend.list_groups(profile)
        except FORWARD_SELECTION_ERRORS as error:
            self.show_notice(str(error))
            return

        # Share the sidebar order and disable destinations that cannot receive messages.
        with QSignalBlocker(self.contacts):
            recipients: list[ContactDisplay | GroupDisplay] = [*contacts, *groups]
            for recipient in sorted(recipients, key=lambda display: display.order_no):
                item = QListWidgetItem()
                if isinstance(recipient, ContactDisplay):
                    item.setData(Qt.ItemDataRole.UserRole, recipient.address)
                    item.setToolTip(recipient.nick)
                    item.setData(RecipientListDelegate.TITLE_ROLE, truncate_name(recipient.nick))
                    meta = (recipient.address[:FieldLength.ONION_ADDRESS_TRUNC]
                            if self._display_settings.show_truncated_address_in.shows_contact_list() else '')

                    enabled = recipient.kex_status != KexStatus.PUB_KEY_PENDING
                else:
                    item.setData(Qt.ItemDataRole.UserRole, GROUP_SELECTOR_PREFIX + recipient.group_id)
                    item.setToolTip(recipient.name)
                    item.setData(RecipientListDelegate.TITLE_ROLE, truncate_name(recipient.name))
                    meta = recipient.group_id if self._display_settings.show_group_id_in.shows_contact_list() else ''

                    enabled = bool(recipient.member_addresses)

                item.setData(RecipientListDelegate.META_ROLE, meta)
                if not enabled:
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                self.contacts.addItem(item)

            # Require a fresh destination choice after switching profiles.
            self.contacts.setCurrentRow(-1)

        if not contacts and not groups:
            self.show_notice('No contacts or groups in this profile.')
        self._update_ok_button()

    def show_notice(self, text: str) -> None:
        """Show recipient availability feedback without reserving space for an empty notice."""
        self.notice.setText(text)
        self.notice.setVisible(bool(text))

    def _update_ok_button(self) -> None:
        """Require an explicit, available destination before confirming forwarding."""
        item    = self.contacts.currentItem()
        enabled = item is not None and Qt.ItemFlag.ItemIsEnabled in item.flags()
        self.ok_button.setEnabled(enabled)
        self.ok_button.setProperty('readyToSend', 'true' if enabled else 'false')
        self.ok_button.style().unpolish(self.ok_button)
        self.ok_button.style().polish(self.ok_button)

    def submit(self) -> None:
        """Emit the selected profile and recipient while the source message remains available."""
        if self.delete_at and self.delete_at <= int(time.time()):
            self.expired.emit()
            return
        profile = self.profiles.currentItem()
        contact = self.contacts.currentItem()
        if profile is None or contact is None or not self.ok_button.isEnabled():
            return
        self.recipient_selected.emit(str(profile.data(Qt.ItemDataRole.UserRole)),
                                      str(contact.data(Qt.ItemDataRole.UserRole)))

    def _check_expiry(self) -> None:
        """Close forwarding when the source message reaches its original expiry."""
        if self.delete_at and self.delete_at <= int(time.time()):
            self.expired.emit()

    def dismiss(self) -> None:
        """Release captured message text and stop expiry checks when leaving the panel."""
        self._expiry_timer.stop()
        self.message_text = ''

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Return to the conversation when Escape is pressed."""
        if event.key() == Qt.Key.Key_Escape:
            self.canceled.emit()
            event.accept()
            return
        super().keyPressEvent(event)
