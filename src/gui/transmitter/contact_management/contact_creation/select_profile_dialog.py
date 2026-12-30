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

from dataclasses import dataclass
from typing import Optional as O

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QMouseEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QButtonGroup, QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QPushButton, QRadioButton, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.profile import MAX_PROFILE_NAME_CHARS, Profile
from src.common.exceptions import ValidationError
from src.gui.common.theme.colors import ACCENT, LIGHT, TEXT_CAUTION, TEXT_MUTED, TEXT_NEW, TEXT_NORMAL
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.common import configure_round_help_button


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class ContactProfileChoice:
    """Identity selected for a new contact, independent of sidebar state."""
    existing_profile_id : O[str] = None
    new_profile_name    : O[str] = None


class ProfileChoiceInfoPopover(PopoverBase):
    """Brief, arrow-anchored explanation of a dedicated or shared profile."""
    POPOVER_WIDTH   = 600
    DRAW_ARROW_JOIN = True

    def __init__(self, parent: QWidget, *, dedicated: bool) -> None:
        """Explain the selected profile kind without changing the contact draft."""
        super().__init__(parent, object_name='profileChoiceInfoPopover')
        self.setFixedWidth(min(self.POPOVER_WIDTH, parent.width() - 16))
        self.setStyleSheet('QWidget#profileChoiceInfoPopover QLabel { background: transparent; }')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, self.ARROW_HEIGHT + 7, 12, 9)
        layout.setSpacing(3)
        title = QLabel('Dedicated profile' if dedicated else 'Shared profile')
        title.setStyleSheet(f'color: {TEXT_NORMAL}; font-weight: bold;')
        title.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        layout.addWidget(title)
        if dedicated:
            lines = (
                ("Provides profile unlinkability i.e. contact can't prove to another user they share you as a contact.", TEXT_NEW),
                ("Can be taken offline / deleted to block contact from sending you messages and seeing when you're online.", TEXT_NEW),
                ("Can't join groups as adding more contacts to the profile means it's no longer dedicated.", TEXT_CAUTION),
            )
        else:
            lines = (
                ('Is a shared identity across multiple contacts of some peer network.', TEXT_NEW),
                ('Allows group chats with other contacts under the profile.', TEXT_NEW),
                ("Contact can be blocked by removing them, but they still know the address and thus, when the profile is online.", TEXT_CAUTION),
            )
        for message, color in lines:
            label = QLabel(f'• {message}')
            label.setWordWrap(True)
            label.setStyleSheet(f'color: {color};')
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            layout.addWidget(label)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Dismiss the information box when any part of it is clicked."""
        self.dismiss()
        event.accept()


class SelectProfileDialog(QDialog):
    """Offer a new dedicated profile by default when choosing a contact's identity."""
    ok_enabled_changed = Signal(bool)

    def __init__(self,
                 parent       : QWidget,
                 profiles     : list[ProfileDisplay],
                 accent_color : str = ACCENT,
                 ) -> None:
        """Offer new-profile creation before optional existing-profile selection."""
        super().__init__(parent)
        self._accent_color = accent_color
        self.setWindowTitle('Select Profile For New Contact')
        self.setMinimumWidth(520)
        self._info = AnchoredPopoverHandle(self)

        self.existing_radio = QRadioButton('Use Existing Profile')
        self.new_radio      = QRadioButton('Create New Profile')
        self._radio_group   = QButtonGroup(self)
        self._radio_group.setExclusive(True)
        self._radio_group.addButton(self.existing_radio)
        self._radio_group.addButton(self.new_radio)
        self.new_radio.setChecked(True)

        self.profile_combo = QComboBox(self)
        self.profile_combo.addItem('Select Profile', None)
        self._existing_profile_names = frozenset(profile.name.casefold() for profile in profiles)
        for profile in profiles:
            self.profile_combo.addItem(profile.name, profile.profile_pub_key)
        self.profile_combo.setCurrentIndex(0)
        self.name_input = QLineEdit(self)
        self.name_input.setPlaceholderText('Profile name')
        self.name_input.setValidator(QRegularExpressionValidator(QRegularExpression(f'.{{0,{MAX_PROFILE_NAME_CHARS}}}'), self.name_input))
        self.name_input.inputRejected.connect(self._reject_name_input)
        self.name_warning = QLabel('', self)
        self.name_warning.setTextFormat(Qt.TextFormat.PlainText)
        self.name_warning.setObjectName('profileNameCollisionWarning')
        self.name_warning.setWordWrap(True)
        self.name_warning.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        self.name_warning.setVisible(False)

        self.existing_help = QPushButton('?', self)
        self.new_help      = QPushButton('?', self)
        configure_round_help_button(self.existing_help, 'sharedProfileHelpButton', accent_color)
        configure_round_help_button(self.new_help, 'dedicatedProfileHelpButton', accent_color)
        self.existing_help.clicked.connect(lambda: self._toggle_info(self.existing_help, dedicated=False))
        self.new_help.clicked.connect(lambda: self._toggle_info(self.new_help, dedicated=True))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)
        for radio, field, help_button in ((self.new_radio, self.name_input, self.new_help),
                                          (self.existing_radio, self.profile_combo, self.existing_help)):
            row = QHBoxLayout()
            row.setSpacing(12)
            row.addWidget(radio)
            row.addWidget(field, 1)
            row.addWidget(help_button)
            if radio is self.new_radio:
                new_option = QVBoxLayout()
                new_option.setSpacing(4)
                new_option.addLayout(row)
                new_option.addWidget(self.name_warning)
                layout.addLayout(new_option)
            else:
                layout.addLayout(row)
        layout.addStretch(1)

        self.existing_radio.toggled.connect(self._update_state)
        self.new_radio.toggled.connect(self._update_state)
        self.profile_combo.currentIndexChanged.connect(self._update_state)
        self.name_input.textChanged.connect(self._update_state)
        self._update_state()

    def set_accent_color(self, accent_color: str) -> None:
        """Refresh the active choice and both help buttons after an accent change."""
        self._accent_color = accent_color
        configure_round_help_button(self.existing_help, 'sharedProfileHelpButton', accent_color)
        configure_round_help_button(self.new_help, 'dedicatedProfileHelpButton', accent_color)
        self._update_state()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Backend connection: profile choice                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def choice(self) -> O[ContactProfileChoice]:
        """Return the explicit valid choice, or None until selection is complete."""
        if self.existing_radio.isChecked():
            profile_id = self.profile_combo.currentData()
            return ContactProfileChoice(existing_profile_id=profile_id) if profile_id else None
        if self.new_radio.isChecked():
            try:
                name = Profile.validate_name(self.name_input.text())
            except ValidationError:
                return None
            if name.casefold() in self._existing_profile_names:
                return None
            return ContactProfileChoice(new_profile_name=name)
        return None

    @property
    def can_submit(self) -> bool:
        """Return whether the active option has a valid value."""
        return self.choice is not None

    def submit(self) -> None:
        """Advance only when the active choice is complete."""
        if self.can_submit:
            self.accept()

    def dismiss_info(self) -> None:
        """Close contextual help before leaving this workflow step."""
        self._info.close()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _reject_name_input(self) -> None:
        """Keep the new-profile draft and report a rejected name edit."""
        self.name_warning.setText(f'Profile names must be printable and at most {MAX_PROFILE_NAME_CHARS} characters.')
        self.name_warning.setVisible(True)
        self.ok_enabled_changed.emit(False)

    def _update_state(self, *_args: object) -> None:
        """Enable only the chosen identity input and report whether it can advance."""
        existing  = self.existing_radio.isChecked()
        new       = self.new_radio.isChecked()
        collision = self._colliding_name() if new else None

        self.profile_combo.setEnabled(existing)
        self.name_input.setEnabled(new)
        self.existing_radio.setStyleSheet(self._radio_style(muted=new))
        self.new_radio     .setStyleSheet(self._radio_style(muted=existing))
        self.profile_combo .setStyleSheet('' if existing else f'color: {TEXT_MUTED};')
        self.name_input    .setStyleSheet('' if new else f'color: {TEXT_MUTED};')
        self.name_warning.setText(f'Profile "{collision}" already exists.' if collision is not None else '')
        self.name_warning.setVisible(collision is not None)
        self.ok_enabled_changed.emit(self.can_submit)

    def _colliding_name(self) -> O[str]:
        """Return the trimmed name when it matches an existing profile."""
        try:
            name = Profile.validate_name(self.name_input.text())
        except ValidationError:
            return None
        return name if name.casefold() in self._existing_profile_names else None

    def _radio_style(self, *, muted: bool) -> str:
        """Keep the outer indicator ring visible against the dark panel."""
        label_color = TEXT_MUTED if muted else TEXT_NORMAL
        return f'''
            QRadioButton {{ color: {label_color}; spacing: 8px; }}
            QRadioButton::indicator {{
                width: 18px;
                height: 18px;
                border: 2px solid {LIGHT};
                border-radius: 11px;
                background: transparent;
            }}
            QRadioButton::indicator:checked {{
                border: 2px solid {LIGHT};
                background: {self._accent_color};
            }}
        '''

    def _toggle_info(self, anchor: QPushButton, *, dedicated: bool) -> None:
        """Toggle the explanation anchored to the requested profile-kind button."""
        self._info.toggle(lambda: ProfileChoiceInfoPopover(self, dedicated=dedicated), anchor)
