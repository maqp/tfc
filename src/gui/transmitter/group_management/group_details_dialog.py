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
from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLabel, QLineEdit, QScrollArea, QSizePolicy, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import ACCENT, AUTHENTICATION_BACKGROUND, POPOVER_BACKGROUND, TEXT_DISABLED, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.group_member_selection import group_member_scroll_style, GroupMemberCard
from src.gui.transmitter.settings.settings_controls import SettingsToggleSwitch
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.statics import NICK_MAX_LENGTH


class GroupDetailDialog(PopoverBase):
    """Popover for editing or removing an existing group."""
    remove_requested = Signal(str)
    save_requested   = Signal()

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 36
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    AUTHENTICATION_BACKGROUND = AUTHENTICATION_BACKGROUND
    EMIT_REJECTED_ON_CLOSE    = True

    PREFERRED_HEIGHT = 560

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 backend      : TransmitterBackend,
                 group        : GroupDisplay,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create the group-management popover."""
        super().__init__(parent, title='Group Details', object_name='groupDetailsPopover')

        self._backend            : TransmitterBackend = backend
        self._group              : GroupDisplay       = group
        self._selected_addresses : set[str]           = set(group.member_addresses)
        self._updated_group      : O[GroupDisplay]    = None

        self._content                  : QWidget
        self._save_button              : ActionButton
        self._name                     : QLineEdit
        self._settings_row             : QWidget
        self._log_messages_label       : QLabel
        self._log_messages             : SettingsToggleSwitch
        self._notifications_label      : QLabel
        self._notifications            : SettingsToggleSwitch
        self._show_message_preview     : SettingsToggleSwitch
        self._member_scroll            : QScrollArea
        self._contact_names_by_address : dict[str, str]
        self._status                   : QLabel
        self._remove_button            : ActionButton

        self._configure_popover()
        self._create_content(accent_color)

        self._name.selectAll()

    def _configure_popover(self) -> None:
        """Configure the transparent group-details surface."""
        self.setMinimumWidth(560)
        self.setStyleSheet(f'''
            QWidget#groupDetailsPopover,
            QWidget#groupDetailsContent,
            QWidget#groupDetailsHeader,
            QWidget#groupDetailsSettings {{
                background: transparent;
            }}
            QWidget#groupDetailsPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#groupDetailsPopover QLabel#mutedLabel {{
                color: {TEXT_DISABLED};
            }}
        ''')

    def _create_content(self, accent_color: str) -> None:
        """Create group identity, settings, membership, and action controls."""
        # Place a transparent content surface below the popover arrow.
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(18, self.ARROW_HEIGHT + 18, 18, 18)

        self._content = QWidget()
        self._content.setObjectName('groupDetailsContent')
        outer_layout.addWidget(self._content)

        # Keep the editor sections compact while allowing the member list to expand.
        layout = QVBoxLayout(self._content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        # Present identity and Receiver-visible preferences before membership.
        self._create_header(layout)
        self._create_name_form(layout)
        self._create_settings_row(layout, accent_color)

        # Give remaining vertical space to the selectable contact list.
        self._member_scroll = self._create_member_scroll(accent_color)
        layout.addWidget(self._member_scroll, stretch=1)

        # Finish with operation feedback.
        self._create_status(layout)

    def _create_header(self, layout: QVBoxLayout) -> None:
        """Create the title and remove/cancel/save actions."""
        # Keep the title and form-level actions on one compact row.
        header = QWidget()
        header.setObjectName('groupDetailsHeader')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        # Let the title consume spare space before the actions.
        title = QLabel('Group Details')
        title.setObjectName('pageTitle')
        header_layout.addWidget(title)
        header_layout.addStretch(1)

        # Mark removal as dangerous before refreshing its dynamic style.
        self._remove_button = ActionButton('Delete Group')
        self._remove_button.setProperty('variant', 'danger')
        self._remove_button.style().unpolish(self._remove_button)
        self._remove_button.style().polish(self._remove_button)
        self._remove_button.update()
        self._remove_button.clicked.connect(self._request_removal)
        header_layout.addWidget(self._remove_button)

        # Leave cancellation local and delegate saving to the owning window.
        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.reject)
        header_layout.addWidget(cancel_button)

        self._save_button = ActionButton('Save')
        self._save_button.clicked.connect(self.save_requested.emit)
        header_layout.addWidget(self._save_button)

        layout.addWidget(header)

    def _create_name_form(self, layout: QVBoxLayout) -> None:
        """Create the editable local group name field."""
        # Align the label with the compact identity editor used elsewhere.
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setFormAlignment(Qt.AlignmentFlag.AlignTop)
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(10)

        # Constrain the editable name to the shared nickname limit.
        self._name = QLineEdit(self._group.name)
        self._name.setPlaceholderText('Group name')
        self._name.setMaxLength(NICK_MAX_LENGTH)
        form.addRow('Group name', self._name)

        layout.addLayout(form)

    def _create_settings_row(self, layout: QVBoxLayout, accent_color: str) -> None:
        """Create logging, unread-counter, and message-preview controls."""
        # Keep all three preferences on one row with labels after their switches.
        self._settings_row = QWidget()
        self._settings_row.setObjectName('groupDetailsSettings')
        settings_layout = QHBoxLayout(self._settings_row)
        settings_layout.setContentsMargins(0, 0, 0, 0)
        settings_layout.setSpacing(8)

        # Seed message logging from the group's persisted state.
        self._log_messages_label = QLabel('Logging')
        self._log_messages       = SettingsToggleSwitch(accent_color)
        self._log_messages.setChecked(self._group.log_messages)
        settings_layout.addWidget(self._log_messages)
        settings_layout.addWidget(self._log_messages_label)
        settings_layout.addStretch(1)

        # Restore the unread-counter preference beside its compact label.
        self._notifications_label = QLabel('Unread counter')
        self._notifications       = SettingsToggleSwitch(accent_color)
        self._notifications.setChecked(self._group.notifications)
        settings_layout.addWidget(self._notifications)
        settings_layout.addWidget(self._notifications_label)
        settings_layout.addStretch(1)

        self._show_message_preview = SettingsToggleSwitch(accent_color)
        self._show_message_preview.setChecked(self._group.show_message_preview)
        self._show_message_preview.setAccessibleName('Show message preview')
        settings_layout.addWidget(self._show_message_preview)
        settings_layout.addWidget(QLabel('Msg Preview'))

        layout.addWidget(self._settings_row)

    def _create_member_scroll(self, accent_color: str) -> QScrollArea:
        """Create the selectable contact membership list."""
        # Keep all contacts visible in a vertically scrolling, accent-aware surface.
        member_scroll = QScrollArea()
        member_scroll.setObjectName('groupMemberScroll')
        member_scroll.setWidgetResizable(True)
        member_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        member_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        member_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        member_scroll.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        member_scroll.setMinimumHeight(96)
        member_scroll.setStyleSheet(group_member_scroll_style(accent_color, background=self.BUBBLE_BACKGROUND))

        # Stack contact cards inside the scroll area's dedicated container.
        container = QWidget()
        cards     = QVBoxLayout(container)
        cards.setContentsMargins(0, 0, 0, 0)
        cards.setSpacing(4)

        # Keep the nickname for each address so authentication previews can show it.
        contacts = self._backend.list_contacts()
        self._contact_names_by_address = {contact.address: contact.nick for contact in contacts}

        # Preselect current members and connect each card to the selection handler.
        for contact in contacts:
            card = GroupMemberCard(contact,
                                   selected     =contact.address in self._selected_addresses,
                                   accent_color = accent_color)
            card.toggled.connect(self._set_member_selected)
            cards.addWidget(card)

        # Anchor cards at the top and hand the populated container to the viewport.
        cards.addStretch(1)
        member_scroll.setWidget(container)

        return member_scroll

    def _create_status(self, layout: QVBoxLayout) -> None:
        """Create the stable operation-feedback row."""
        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        layout.addWidget(self._status)

    @property
    def updated_group(self) -> O[GroupDisplay]:
        """Return the updated group after saving."""
        return self._updated_group

    @property
    def group_id(self) -> str:
        """Return the identifier of the group this popover edits."""
        return self._group.group_id

    @property
    def content(self) -> QWidget:
        """Return the surface disabled while a group action is authenticated."""
        return self._content

    @property
    def save_button(self) -> ActionButton:
        """Return the control that anchors group-save authentication."""
        return self._save_button

    @property
    def remove_button(self) -> ActionButton:
        """Return the control that anchors group-removal authentication."""
        return self._remove_button

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def focus_name(self) -> None:
        """Focus the group-name field for immediate editing."""
        self._name.setFocus()
        self._name.selectAll()

    def set_status(self, message: str) -> None:
        """Show operation feedback inside the group popover."""
        self._status.setText(message)

    def _set_member_selected(self, address: str, selected: bool) -> None:
        """Track selected contact addresses."""
        if selected:
            self._selected_addresses.add(address)
        else:
            self._selected_addresses.discard(address)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _request_removal(self) -> None:
        """Request removal of the profile-bound group being edited."""
        self.remove_requested.emit(self._group.group_id)

    def protected_setting_changes(self) -> tuple[SettingChangePreview, ...]:
        """Return security-sensitive group changes awaiting authentication."""
        changes: list[SettingChangePreview] = []

        # Describe a changed local name before membership and preference changes.
        trimmed_name = self._name.text().strip()
        if trimmed_name != self._group.name:
            changes.append(SettingChangePreview(name     = 'Group name',
                                                previous = self._group.name,
                                                new      = trimmed_name))

        # Show the saved contact names for added and removed addresses.
        original_members = set(self._group.member_addresses)
        additions = self._selected_addresses - original_members
        if additions:
            changes.append(SettingChangePreview(name     = 'Members added',
                                                previous = 'None',
                                                new      = self._member_summary(additions)))

        removals = original_members - self._selected_addresses
        if removals:
            changes.append(SettingChangePreview(name     = 'Members removed',
                                                previous = self._member_summary(removals),
                                                new      = 'None'))

        # Capture the Receiver-visible group preferences in display order.
        log_messages  = self._log_messages.isChecked()
        notifications = self._notifications.isChecked()
        if log_messages != self._group.log_messages:
            changes.append(SettingChangePreview(name     = 'Message logging',
                                                previous = 'On' if self._group.log_messages else 'Off',
                                                new      = 'On' if log_messages else 'Off'))

        if notifications != self._group.notifications:
            changes.append(SettingChangePreview(name     = 'Unread messages counter',
                                                previous = 'On' if self._group.notifications else 'Off',
                                                new      = 'On' if notifications else 'Off'))

        show_message_preview = self._show_message_preview.isChecked()
        if show_message_preview != self._group.show_message_preview:
            changes.append(SettingChangePreview(name     = 'Message preview',
                                                previous = 'On' if self._group.show_message_preview else 'Off',
                                                new      = 'On' if show_message_preview else 'Off'))

        return tuple(changes)

    def _member_summary(self, addresses: set[str]) -> str:
        """Return a concise nickname-oriented membership preview."""
        names = sorted(self._contact_names_by_address.get(address, address[:5])
                       for address in addresses)
        if len(names) <= 3:
            return ', '.join(names)
        return f'{", ".join(names[:3])} +{len(names) - 3} more'

    def apply_changes(self) -> bool:
        """Apply the captured group details through the backend."""
        try:
            self._updated_group = self._backend.change_group_details(self._group.group_id,
                                                                     self._name.text(),
                                                                     sorted(self._selected_addresses),
                                                                     log_messages         = self._log_messages.isChecked(),
                                                                     notifications        = self._notifications.isChecked(),
                                                                     show_message_preview = self._show_message_preview.isChecked())
        except (KeyError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._status.setText(str(error))
            return False

        self.accept()
        return True
