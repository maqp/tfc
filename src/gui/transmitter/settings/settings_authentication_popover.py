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

from typing import cast

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QLineEdit, QScrollArea, QVBoxLayout, QWidget

from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.gui.common.theme.colors import (
    AUTHENTICATION_BACKGROUND,
    BG_INPUT_FIELD,
    CARD_INPUT,
    CARD_OUTLINE,
    POPOVER_BACKGROUND,
    TEXT_CAUTION,
    TEXT_DISABLED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.settings.settings_models import SettingChangePreview


class SettingsAuthenticationPopover(PopoverBase):
    """Authenticate privileged settings before any change is applied."""

    submitted = Signal(str)

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND
    BUBBLE_BORDER     = CARD_OUTLINE
    DRAW_ARROW_JOIN   = True

    EMIT_REJECTED_ON_CLOSE = True

    POPOVER_WIDTH = 480

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent  : QWidget,
                 changes : tuple[SettingChangePreview, ...],
                 ) -> None:
        """Create the current-master-password prompt and change summary."""
        super().__init__(parent,
                         title       = 'Authenticate setting changes',
                         object_name = 'settingsAuthenticationPopover',
                         arrow_tip_x = self.POPOVER_WIDTH - self.ARROW_MARGIN)

        # Retain the exact preview and controls used throughout this authentication attempt.
        self.changes         : tuple[SettingChangePreview, ...] = changes
        self.change_names    : list[QLabel]                     = []
        self.previous_values : list[QLabel]                     = []
        self.new_values      : list[QLabel]                     = []

        self.changes_scroll      : QScrollArea
        self.password_input      : QLineEdit
        self.status_label        : QLabel
        self.cancel_button       : ActionButton
        self.authenticate_button : ActionButton

        self._configure_surface()
        self._create_content()
        self.password_input.setFocus()

    def _configure_surface(self) -> None:
        """Configure the fixed popover shell and its authentication palette."""
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(self._style_sheet())

    @staticmethod
    def _style_sheet() -> str:
        """Return styling for the change preview and password prompt."""
        return f'''
            QWidget#settingsAuthenticationPopover,
            QWidget#settingsAuthenticationPopover QWidget[role="settingsAuthenticationActions"],
            QWidget#settingsAuthenticationPopover QWidget[role="settingChangePreview"] {{
                background: transparent;
            }}
            QWidget#settingsAuthenticationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#settingsAuthenticationPopover QLabel#mutedLabel {{
                color: {TEXT_DISABLED};
            }}
            QWidget#settingsAuthenticationPopover QScrollArea,
            QWidget#settingsAuthenticationPopover QScrollArea > QWidget,
            QWidget#settingsAuthenticationPopover QScrollArea > QWidget > QWidget {{
                background: transparent;
                border: 0;
            }}
            QWidget#settingsAuthenticationPopover QLabel[role="previousValue"] {{
                color: {TEXT_DISABLED};
            }}
            QWidget#settingsAuthenticationPopover QLabel[role="changeArrow"] {{
                color: {TEXT_DISABLED};
                font-size: 18px;
            }}
            QWidget#settingsAuthenticationPopover QLineEdit {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {AUTHENTICATION_BACKGROUND};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 34px;
                padding: 4px 10px;
                selection-background-color: {CARD_INPUT};
                selection-color: {WHITE};
            }}
        '''

    def _create_content(self) -> None:
        """Create the change summary, password field, status, and actions."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 20, 22, 20)
        layout.setSpacing(12)

        title = QLabel('Authenticate setting changes')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        self._create_change_summary(layout)
        self._create_password_prompt(layout)
        self._create_actions(layout)

    def _create_change_summary(self, layout: QVBoxLayout) -> None:
        """Create a bounded scroll area listing every protected change."""
        changes_container = QWidget()
        changes_container.setProperty('role', 'settingChangePreview')
        changes_layout = QVBoxLayout(changes_container)
        changes_layout.setContentsMargins(0, 0, 0, 0)
        changes_layout.setSpacing(8)

        for index, change in enumerate(self.changes):
            changes_layout.addWidget(self._create_change_preview(change, first=index == 0))

        # Give the list the remaining height after the password, status, and actions.
        self.changes_scroll = QScrollArea()
        self.changes_scroll.setObjectName('settingsAuthenticationChangesScroll')
        self.changes_scroll.setWidgetResizable(True)
        self.changes_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.changes_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.changes_scroll.setMinimumHeight(1)
        self.changes_scroll.setMaximumHeight(260)
        self.changes_scroll.setWidget(changes_container)
        layout.addWidget(self.changes_scroll, stretch=1)

    def _create_change_preview(self, change: SettingChangePreview, *, first: bool) -> QWidget:
        """Create one named previous-to-new value comparison."""
        preview = QWidget()
        preview.setProperty('role', 'settingChangePreview')
        preview_layout = QGridLayout(preview)
        preview_layout.setContentsMargins(0, 0 if first else 2, 0, 2)
        preview_layout.setHorizontalSpacing(12)
        preview_layout.setVerticalSpacing(4)

        # Place the setting name above its comparable old and new values.
        name = QLabel(change.name)
        name.setTextFormat(Qt.TextFormat.PlainText)
        name.setProperty('role', 'settingName')
        preview_layout.addWidget(name, 0, 0, 1, 3)

        previous = QLabel(change.previous)
        previous.setTextFormat(Qt.TextFormat.PlainText)
        previous.setProperty('role', 'previousValue')
        previous.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        preview_layout.addWidget(previous, 1, 0)

        arrow = QLabel('→')
        arrow.setProperty('role', 'changeArrow')
        arrow.setAlignment(Qt.AlignmentFlag.AlignCenter)
        preview_layout.addWidget(arrow, 1, 1)

        new = QLabel(change.new)
        new.setTextFormat(Qt.TextFormat.PlainText)
        new.setProperty('role', 'newValue')
        preview_layout.addWidget(new, 1, 2)
        preview_layout.setColumnStretch(0, 1)
        preview_layout.setColumnStretch(2, 1)

        self.change_names.append(name)
        self.previous_values.append(previous)
        self.new_values.append(new)

        return preview

    def _create_password_prompt(self, layout: QVBoxLayout) -> None:
        """Create the current-master-password field and hidden error row."""
        self.password_input = QLineEdit()
        self.password_input.setObjectName('settingsAuthenticationPassword')
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.setPlaceholderText('Current master password')
        self.password_input.returnPressed.connect(self._submit)
        layout.addWidget(self.password_input)

        self.status_label = QLabel('')
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setObjectName('settingsAuthenticationStatus')
        self.status_label.setWordWrap(True)
        self.status_label.hide()
        layout.addWidget(self.status_label)

    def _create_actions(self, layout: QVBoxLayout) -> None:
        """Create cancellation and authentication actions."""
        actions = QWidget()
        actions.setProperty('role', 'settingsAuthenticationActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 4, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)

        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)

        self.authenticate_button = ActionButton('Authenticate')
        self.authenticate_button.clicked.connect(self._submit)
        actions_layout.addWidget(self.authenticate_button)
        layout.addWidget(actions)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def fit_height(self) -> None:
        """Fit the popover between its Save anchor and the bottom of Settings."""
        parent = cast(QWidget, self.parentWidget())
        layout = cast(QVBoxLayout, self.layout())

        # Measure wrapped feedback at the current width before allocating the list's height.
        preferred_height = layout.totalHeightForWidth(self.width())
        if preferred_height < 0:
            preferred_height = self.sizeHint().height()

        available_height = parent.height() - self.y() - 8
        self.resize(self.width(), min(preferred_height, available_height))

    def show_error(self, message: str) -> None:
        """Keep the popover open and focus the password after an authentication error."""
        self.status_label.setText(message)
        self.status_label.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        self.status_label.show()
        self.password_input.selectAll()
        self.password_input.setFocus()
        self.fit_height()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _submit(self) -> None:
        """Request authentication with the entered current master password."""
        if len(self.password_input.text()) > MAX_PASSWORD_INPUT_LENGTH:
            self.show_error(f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
            return

        self.submitted.emit(self.password_input.text())
