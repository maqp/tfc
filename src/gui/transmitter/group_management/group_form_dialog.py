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

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QDialog, QLabel, QLineEdit, QScrollArea, QSizePolicy, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import ACCENT, BG_1_PANEL, BG_2_RAISED, BG_DIALOG_INPUT, TEXT_CAUTION
from src.gui.common.widgets.chrome import Panel
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.group_member_selection import group_member_scroll_style, GroupMemberCard


class GroupFormDialog(QDialog):
    """Shared embedded form behavior for creating or joining groups."""
    placeholder_changed    = Signal(str)
    action_enabled_changed = Signal(bool)

    TITLE       = 'Group'
    ACTION_TEXT = 'Submit'

    HEADER_DESCRIPTION = ''

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 backend      : TransmitterBackend,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create a group form."""
        super().__init__(parent)
        self._backend            : TransmitterBackend    = backend
        self._selected_addresses : set[str]              = set()
        self._created_group      : O[GroupDisplay]       = None
        self._member_cards       : list[GroupMemberCard] = []
        self._action_enabled     : bool                  = False

        self._name          : QLineEdit
        self._status        : QLabel
        self._member_scroll : QScrollArea

        self._configure_dialog()
        self._create_content(accent_color)

        self._validate()
        self.placeholder_changed.emit(self.placeholder_title)

    def _configure_dialog(self) -> None:
        """Configure the embedded group form surface."""
        self.setObjectName('groupForm')
        self.setStyleSheet(f'''
            QDialog#groupForm {{ background: {BG_1_PANEL}; }}
            QDialog#groupForm QLineEdit {{ background: {BG_DIALOG_INPUT}; }}
        ''')
        self.setWindowTitle(self.TITLE)
        self.setModal(False)
        self.setMinimumWidth(560)

    def _create_content(self, accent_color: str) -> None:
        """Create identity, validation, and member-selection controls."""
        # Keep identity and member selection on a raised card, with feedback below it.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        card = Panel()
        card.setObjectName('groupFormCard')
        card.setStyleSheet(f'QFrame#groupFormCard {{ background: {BG_2_RAISED}; }}')
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 20, 20, 20)
        card_layout.setSpacing(12)

        # Let each specialization arrange its identity fields around the shared name input.
        self._name = QLineEdit()
        self._name.setPlaceholderText('Group name')
        self._name.textChanged.connect(self._form_changed)
        self._build_identity_fields(card_layout)

        self._member_scroll = self._build_member_scroll(accent_color)
        card_layout.addWidget(self._member_scroll, stretch=1)
        layout.addWidget(card, stretch=1)

        # Reserve a stable row for validation and backend feedback.
        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        layout.addWidget(self._status)

    @property
    def created_group(self) -> O[GroupDisplay]:
        """Return the group created or joined by this dialog."""
        return self._created_group

    @property
    def join_existing(self) -> bool:
        """Return True when this form joins an existing group."""
        return False

    @property
    def placeholder_title(self) -> str:
        """Return the draft contact-list title for this group form."""
        return self._name.text().strip() or self.windowTitle()

    @property
    def header_description(self) -> str:
        """Return the conversation-header description for this group form."""
        return self.HEADER_DESCRIPTION

    @property
    def action_text(self) -> str:
        """Return the submit button text for this group form."""
        return self.ACTION_TEXT

    @property
    def can_submit(self) -> bool:
        """Return True when the group form can be submitted."""
        return self._action_enabled

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to member selection UI."""
        self._member_scroll.setStyleSheet(group_member_scroll_style(accent_color))
        for card in self._member_cards:
            card.set_accent_color(accent_color)

    def _build_identity_fields(self, layout: QVBoxLayout) -> None:
        """Add name and optional group identifier controls."""
        raise NotImplementedError

    def _build_member_scroll(self, accent_color: str) -> QScrollArea:
        """Create the scrollable contact member selector."""
        # Keep the contact list vertically scrollable without allowing horizontal drift.
        scroll = QScrollArea()
        scroll.setObjectName('groupMemberScroll')
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        scroll.setMinimumHeight(220)
        scroll.setStyleSheet(group_member_scroll_style(accent_color))

        container = QWidget()
        cards     = QVBoxLayout(container)
        cards.setContentsMargins(0, 0, 0, 0)
        cards.setSpacing(8)

        # Bind every card to the backend-confirmed address identity it emits.
        for contact in self._backend.list_contacts():
            card = GroupMemberCard(contact, accent_color=accent_color)
            card.toggled.connect(self._set_member_selected)
            self._member_cards.append(card)
            cards.addWidget(card)

        cards.addStretch(1)
        scroll.setWidget(container)
        return scroll

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def focus_name(self) -> None:
        """Focus the group-name field."""
        self._name.setFocus()

    def _set_member_selected(self, address: str, selected: bool) -> None:
        """Track selected contact addresses."""
        if selected:
            self._selected_addresses.add(address)
        else:
            self._selected_addresses.discard(address)
        self._validate()

    def _form_changed(self, _text: str) -> None:
        """Refresh validation and draft row text after form edits."""
        self._validate()
        self.placeholder_changed.emit(self.placeholder_title)

    def _set_action_enabled(self, enabled: bool) -> None:
        """Notify the parent when the header action availability changes."""
        if self._action_enabled == enabled:
            return

        self._action_enabled = enabled
        self.action_enabled_changed.emit(enabled)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _validate_identity(self) -> None:
        """Validate the group name and optional group ID."""
        raise NotImplementedError

    def _submit_group(self) -> GroupDisplay:
        """Create or join the selected group through the backend."""
        raise NotImplementedError

    def submit(self) -> None:
        """Submit the group form when current details are valid."""
        if not self._action_enabled:
            self._validate()
            self._name.setFocus()
            return

        self._submit()

    def _validate(self) -> None:
        """Enable the action only while entered group details are valid."""
        try:
            self._validate_identity()
        except (KeyError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._status.setText(str(error))
            self._set_action_enabled(False)
            return

        self._status.clear()
        self._set_action_enabled(True)

    def _submit(self) -> None:
        """Apply the form through the Transmitter backend."""
        try:
            self._created_group = self._submit_group()
        except (KeyError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._status.setText(str(error))
            return

        self.accept()
