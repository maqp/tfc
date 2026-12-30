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

from typing import Optional as O

from PySide6.QtCore import QSignalBlocker, QSize
from PySide6.QtGui import QHideEvent, QMoveEvent, QResizeEvent
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QLineEdit, QSizePolicy, QTabBar, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayProfile
from src.common.statics import FieldLength
from src.gui.common.status_icons import StatusIconFactory
from src.gui.common.theme.colors import CARD_OUTLINE, STATUS_OFFLINE_SOFT, STATUS_ONLINE_SOFT, TEXT_NORMAL
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle, show_anchored_popover
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle, PrimaryButton
from src.gui.common.widgets.popover import PopoverBase


class AddressRevealPopover(PopoverBase):
    """Confirm that the desktop is private before revealing the Relay address."""

    POPOVER_WIDTH   = 480
    BUBBLE_BORDER   = CARD_OUTLINE
    DRAW_ARROW_JOIN = True

    def __init__(self, parent: QWidget) -> None:
        """Create a warning with a neutral Cancel and a red Show action."""
        super().__init__(parent,
                         title       = 'Really show this address?',
                         object_name = 'addressRevealPopover',
                         arrow_tip_x = self.POPOVER_WIDTH - self.ARROW_MARGIN)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'''
            QWidget#addressRevealPopover {{ background: transparent; }}
            QWidget#addressRevealPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
                font-weight: 700;
            }}
            QWidget#addressRevealPopover QPushButton {{
                border: 0;
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 20, 22, 20)
        layout.setSpacing(12)

        title   = QLabel('Really show this address?')
        warning = QLabel("Make sure you're not streaming / sharing your desktop first.")
        title.setWordWrap(True)
        warning.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(warning)

        actions = QHBoxLayout()
        actions.setSpacing(10)
        actions.addStretch(1)

        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(self.reject)
        actions.addWidget(self.cancel_button)

        self.show_button = ActionButton('Show', ButtonStyle.DESTRUCTIVE)
        self.show_button.clicked.connect(self.accept)
        actions.addWidget(self.show_button)
        layout.addLayout(actions)
        self.cancel_button.setFocus()


class RelayProfileTabBar(QTabBar):
    """Global views followed by Relay-safe profile selectors without trusted names."""

    LOG_INDEX           = 0
    FINGERPRINTS_INDEX  = 1
    PROFILE_START_INDEX = 2
    ONLINE_COLOR        = STATUS_ONLINE_SOFT
    OFFLINE_COLOR       = STATUS_OFFLINE_SOFT

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the global and profile-scoped Relay tab rail."""
        super().__init__()
        self.setIconSize(QSize(14, 14))
        self.addTab('Log')
        self.addTab('Fingerprints')
        self.setTabVisible(self.FINGERPRINTS_INDEX, False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_profiles(self,
                     profiles          : tuple[RelayProfile, ...],
                     selected_address  : str,
                     unread_by_address : O[dict[str, int]] = None,
                     global_unread     : tuple[int, int]   = (0, 0),
                     ) -> None:
        """Replace profile tabs while preserving the two global selectors."""
        previous_index    = self.currentIndex()
        previous_global   = previous_index in (self.LOG_INDEX, self.FINGERPRINTS_INDEX)
        unread_by_address = {} if unread_by_address is None else unread_by_address
        with QSignalBlocker(self):
            self._remove_profile_tabs()
            selected_index = self._add_profile_tabs(profiles, selected_address, unread_by_address)
            self.set_global_unread(*global_unread)

            if previous_global:
                self.setCurrentIndex(previous_index)
            elif selected_index >= 0:
                self.setCurrentIndex(selected_index)
            else:
                self.setCurrentIndex(self.LOG_INDEX)

    def set_global_unread(self, log_unread: int, fingerprints_unread: int) -> None:
        """Render global unread counts on the fixed left-most selectors."""
        self.setTabText(self.LOG_INDEX, f'Log ({log_unread})' if log_unread else 'Log')
        self.setTabText(self.FINGERPRINTS_INDEX,
                        f'Fingerprints ({fingerprints_unread})' if fingerprints_unread else 'Fingerprints')

    def set_fingerprints_available(self, available: bool) -> None:
        """Show the global Fingerprints selector only while exports exist."""
        if not available and self.currentIndex() == self.FINGERPRINTS_INDEX:
            self.setCurrentIndex(self.LOG_INDEX)
        self.setTabVisible(self.FINGERPRINTS_INDEX, available)

    def profile_index(self, address: str) -> int:
        """Return the top-rail index for an address, or -1 when absent."""
        for index in range(self.PROFILE_START_INDEX, self.count()):
            if self.tabData(index) == address:
                return index
        return -1

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _remove_profile_tabs(self) -> None:
        """Remove every dynamic profile selector from the rail."""
        while self.count() > self.PROFILE_START_INDEX:
            self.removeTab(self.count() - 1)

    def _add_profile_tabs(self,
                          profiles          : tuple[RelayProfile, ...],
                          selected_address  : str,
                          unread_by_address : dict[str, int],
                          ) -> int:
        """Append profile selectors and return the selected address's index."""
        selected_index = -1
        truncation     = FieldLength.ONION_ADDRESS_TRUNC

        for profile in profiles:
            unread = unread_by_address.get(profile.address, 0)
            suffix = f' ({unread})' if unread else ''
            index  = self.addTab(f'U:{profile.address[:truncation]}{suffix}')
            color  = self.ONLINE_COLOR if profile.online else self.OFFLINE_COLOR
            state  = 'Online' if profile.online else 'Offline'

            self.setTabData(index, profile.address)
            self.setTabIcon(index, StatusIconFactory.status_icon(color))
            self.setTabToolTip(index, state)
            if profile.address == selected_address:
                selected_index = index

        return selected_index


class RelayAddressPanel(QWidget):
    """Masked Relay address presentation with reveal and clipboard actions."""

    ACCOUNT_MASK_TEXT = '⏺' * FieldLength.ONION_ADDRESS

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create an address panel in its initial waiting state."""
        super().__init__()

        self._address_value   : str  = ''
        self._address_visible : bool = False

        self._reveal_handle = AnchoredPopoverHandle(self, self._position_reveal_popover)

        self.setProperty('role', 'panelFill')
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        address_label = QLabel('Profile TFC address')
        address_label.setObjectName('mutedLabel')
        address_label.setProperty('role', 'panelFill')
        layout.addWidget(address_label)

        self._address: QLineEdit = QLineEdit()
        self._address.setReadOnly(True)
        self._address.setProperty('role', 'relayAddress')
        self._address.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout.addWidget(self._address, stretch=1)

        self._show_address_button: PrimaryButton = PrimaryButton('Show')
        self._show_address_button.setProperty('role', 'relayAddressAction')
        self._show_address_button.clicked.connect(self._toggle_address_visibility)
        layout.addWidget(self._show_address_button)

        self._copy_button: PrimaryButton = PrimaryButton('Copy')
        self._copy_button.setProperty('role', 'relayAddressAction')
        self._copy_button.clicked.connect(self._copy_address)
        layout.addWidget(self._copy_button)

        self.set_address('')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_address(self, address: str) -> None:
        """Render an available Relay address or the waiting state."""
        if address != self._address_value:
            self._reveal_handle.close()
            self._address_visible = False
        self._address_value = address
        has_address = bool(address)
        self._copy_button.setEnabled(has_address)
        self._show_address_button.setEnabled(has_address)
        self._render_address()

    def hide_address(self) -> None:
        """Mask the address after the active Relay profile changes."""
        self._reveal_handle.close()
        if not self._address_visible:
            return

        self._address_visible = False
        self._render_address()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _toggle_address_visibility(self) -> None:
        """Mask a visible address or request confirmation before revealing it."""
        if not self._address_value:
            return

        if self._address_visible:
            self.hide_address()
        elif self._reveal_handle.is_open():
            self._reveal_handle.close()
        else:
            popover = AddressRevealPopover(self.window())
            popover.accepted.connect(self._show_address)
            self._reveal_handle.open(popover, self._show_address_button)
            popover.cancel_button.setFocus()

    def _show_address(self) -> None:
        """Reveal the current address only while its confirmation is still open."""
        if self._address_value and self._reveal_handle.is_open():
            self._address_visible = True
            self._render_address()

    def _position_reveal_popover(self,
                                 popover : QWidget,
                                 anchor  : QWidget,
                                 ) -> QWidget:
        """Place the confirmation below Show with its arrow on the top right."""
        return show_anchored_popover(self.window(), popover, anchor)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep an open confirmation anchored when the panel changes size."""
        super().resizeEvent(event)
        self._reveal_handle.position()

    def moveEvent(self, event: QMoveEvent) -> None:
        """Keep an open confirmation anchored when the panel moves."""
        super().moveEvent(event)
        self._reveal_handle.position()

    def hideEvent(self, event: QHideEvent) -> None:
        """Dismiss confirmation when the address panel leaves the active view."""
        self._reveal_handle.close()
        super().hideEvent(event)

    def _render_address(self) -> None:
        """Render the current address value and visibility state."""
        if not self._address_value:
            self._set_waiting(True)
            self._address.setEchoMode(QLineEdit.EchoMode.Normal)
            self._address.setText('Waiting for Onion Service')
            self._show_address_button.setText('Show')
            return

        self._set_waiting(False)
        if self._address_visible:
            self._address.setEchoMode(QLineEdit.EchoMode.Normal)
            self._address.setText(self._address_value)
            self._show_address_button.setText('Hide')
            return

        self._address.setEchoMode(QLineEdit.EchoMode.Password)
        self._address.setText(self.ACCOUNT_MASK_TEXT)
        self._show_address_button.setText('Show')

    def _copy_address(self) -> None:
        """Copy the available Relay address to the clipboard."""
        if self._address_value:
            QApplication.clipboard().setText(self._address_value)

    def _set_waiting(self, waiting: bool) -> None:
        """Apply address-field styling for the waiting placeholder state."""
        value = 'true' if waiting else 'false'
        if self._address.property('waiting') == value:
            return

        self._address.setProperty('waiting', value)
        self._address.style().unpolish(self._address)
        self._address.style().polish(self._address)
        self._address.update()
