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

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QSlider, QTextEdit, QVBoxLayout, QWidget

from src.gui.common.theme.colors import (
    ACCENT_MUTED, BG_INSET, contrast_color, CONTROL_BACKGROUND, POPOVER_BACKGROUND,
    DANGER, DANGER_HIGHLIGHT, LIGHT, POSITIVE, POSITIVE_HIGHLIGHT,
)
from src.gui.common.theme.fonts import atkinson_mono_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase


class GeneratedPasswordPopover(PopoverBase):
    """Show a selectable registration password with adjustable visibility."""

    ARROW_EDGE: PopoverArrowEdge = 'bottom'

    BUBBLE_BACKGROUND      = POPOVER_BACKGROUND
    EMIT_REJECTED_ON_CLOSE = True

    def __init__(self, parent: QWidget) -> None:
        """Create the password display and registration actions."""
        super().__init__(parent, object_name='registrationPasswordPopover')
        self.setStyleSheet(f'''
            QPushButton:enabled:!hover:!pressed {{ background: {CONTROL_BACKGROUND}; }}
            QPushButton[variant="danger"]:focus:!pressed {{ background: {DANGER}; }}
        ''')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16 + self.ARROW_HEIGHT)
        layout.setSpacing(12)

        header = QHBoxLayout()

        instruction = QLabel('Move the slider until the password is barely visible. '
                             'Write it down and press Accept.')
        instruction.setObjectName('mutedLabel')
        instruction.setStyleSheet('background: transparent;')
        instruction.setWordWrap(True)
        header.addWidget(instruction, 1)

        cancel = ActionButton('Cancel')
        cancel.setProperty('variant', 'danger')
        cancel.clicked.connect(self.reject)
        header.addWidget(cancel, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header)

        # A single paragraph allows native triple-click selection of all ten words.
        self._password_display = QTextEdit()
        self._password_display.setObjectName('registrationPasswordValue')
        self._password_display.setReadOnly(True)
        self._password_display.setAcceptRichText(False)
        self._password_display.setFixedHeight(68)
        layout.addWidget(self._password_display)

        self._contrast_slider = QSlider(Qt.Orientation.Horizontal)
        self._contrast_slider.setProperty('role', 'trustLevel')
        self._contrast_slider.setFixedHeight(24)
        self._contrast_slider.setRange(0, 100)
        self._contrast_slider.valueChanged.connect(self._contrast_changed)
        layout.addWidget(self._contrast_slider)

        actions = QHBoxLayout()
        actions.addStretch(1)
        self.new_password_button = ActionButton('New Password')
        self._accept_button      = ActionButton('Accept')
        self._accept_button.setEnabled(False)
        self._accept_button.clicked.connect(self.accept)
        actions.addWidget(self.new_password_button)
        actions.addWidget(self._accept_button)
        layout.addLayout(actions)
        self._contrast_changed(0)

    def set_password(self, password: str) -> None:
        """Hide the new passphrase and require revealing it before acceptance."""
        self._accept_button.setEnabled(False)
        self._contrast_slider.setValue(0)
        self._password_display.setPlainText(password)

    def accept(self) -> None:
        """Accept only after the current passphrase has been revealed."""
        if self._accept_button.isEnabled():
            super().accept()

    def _contrast_changed(self, value: int) -> None:
        """Adjust normal and selected text together to limit shoulder surfing."""
        color           = contrast_color(value, BG_INSET)
        selection_color = contrast_color(value, ACCENT_MUTED)
        self._password_display.setStyleSheet(f'''
            QTextEdit#registrationPasswordValue {{
                {atkinson_mono_qss(14)}
                background: {BG_INSET};
                border: 0;
                border-radius: 6px;
                padding: 6px;
                color: {color};
                selection-background-color: {ACCENT_MUTED};
                selection-color: {selection_color};
            }}
        ''')
        if value > 0:
            self._accept_button.setEnabled(True)


class EmptyPasswordPopover(PopoverBase):
    """Require explicit confirmation before registering with an empty password."""

    ARROW_EDGE: PopoverArrowEdge = 'bottom'
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    def __init__(self, parent: QWidget) -> None:
        """Create the empty-password warning and colored decision buttons."""
        super().__init__(parent, object_name='emptyPasswordPopover')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16 + self.ARROW_HEIGHT)
        layout.setSpacing(16)
        warning = QLabel('Are you sure you want to use empty password?')
        warning.setStyleSheet('background: transparent;')
        warning.setWordWrap(True)
        layout.addWidget(warning)

        actions = QHBoxLayout()
        actions.addStretch(1)
        safe = ActionButton('No (back to safety)')
        safe.setObjectName('emptyPasswordBack')
        safe.clicked.connect(self.reject)
        dangerous = ActionButton('Yes (dangerous)')
        dangerous.setObjectName('emptyPasswordProceed')
        dangerous.clicked.connect(self.accept)
        actions.addWidget(safe)
        actions.addWidget(dangerous)
        layout.addLayout(actions)
        self.setStyleSheet(f'''
            QPushButton:!hover:!pressed {{ background: {CONTROL_BACKGROUND}; }}
            QPushButton#emptyPasswordBack:hover {{ background: {POSITIVE}; color: {LIGHT}; }}
            QPushButton#emptyPasswordBack:pressed {{ background: {POSITIVE_HIGHLIGHT}; color: {LIGHT}; }}
            QPushButton#emptyPasswordProceed:hover {{ background: {DANGER}; color: {LIGHT}; }}
            QPushButton#emptyPasswordProceed:pressed {{ background: {DANGER_HIGHLIGHT}; color: {LIGHT}; }}
        ''')
