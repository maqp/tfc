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

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QKeyEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QVBoxLayout, QWidget

from src.common.entities.profile import MAX_PROFILE_NAME_CHARS
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase


class CreateProfilePopover(PopoverBase):
    """Collect a new profile name beside the navigation pane's + button."""

    submitted = Signal(str)

    POPOVER_WIDTH = 380

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, parent: QWidget) -> None:
        """Build the name form whose owning page commits profile creation."""
        super().__init__(parent, title='Create Profile', object_name='createProfilePopover')
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'''
            QWidget#createProfilePopover,
            QWidget#createProfilePopover QWidget[role="createProfileActions"] {{
                background: transparent;
            }}
            QWidget#createProfilePopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#createProfilePopover QLabel#profileCreationError {{
                color: {TEXT_CAUTION};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 18, 22, 20)
        layout.setSpacing(12)
        title = QLabel('Create Profile')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        self.name_input = QLineEdit(self)
        self.name_input.setPlaceholderText('Profile name')
        self.name_input.setValidator(QRegularExpressionValidator(QRegularExpression(f'.{{0,{MAX_PROFILE_NAME_CHARS}}}'), self.name_input))
        self.name_input.inputRejected.connect(self._reject_name_input)
        self.name_input.textChanged.connect(self._update_name)
        self.name_input.returnPressed.connect(self.submit)
        layout.addWidget(self.name_input)

        self.error_label = QLabel('', self)
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.setObjectName('profileCreationError')
        self.error_label.setWordWrap(True)
        self.error_label.hide()
        layout.addWidget(self.error_label)

        actions = QWidget(self)
        actions.setProperty('role', 'createProfileActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 2, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)
        self.cancel_button = ActionButton('Cancel', parent=actions)
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)
        self.ok_button = ActionButton('OK', parent=actions)
        self.ok_button.clicked.connect(self.submit)
        self.ok_button.setEnabled(False)
        actions_layout.addWidget(self.ok_button)
        layout.addWidget(actions)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _reject_name_input(self) -> None:
        """Keep the profile-name draft and show why its edit was rejected."""
        self.ok_button.setEnabled(False)
        self.show_error(f'Profile names must be printable and at most {MAX_PROFILE_NAME_CHARS} characters.')

    def _update_name(self, name: str) -> None:
        """Enable submission only for a complete printable profile name."""
        name = name.strip()
        self.ok_button.setEnabled(bool(name) and name.isprintable() and len(name) <= MAX_PROFILE_NAME_CHARS)
        self.error_label.hide()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Treat Escape as cancellation."""
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            return
        super().keyPressEvent(event)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def submit(self) -> None:
        """Let the owning page create the profile before closing this popover."""
        if self.ok_button.isEnabled():
            self.submitted.emit(self.name_input.text().strip())

    def show_error(self, message: str) -> None:
        """Keep backend validation errors beside the name field."""
        self.error_label.setText(message)
        self.error_label.show()
        self.adjustSize()
