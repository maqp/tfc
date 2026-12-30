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

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QMouseEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QLabel, QLineEdit, QWidget

from src.gui.common.theme.colors import WHITE
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ConfirmationCodeInput(QLineEdit):
    """Hexadecimal confirmation-code input, two characters by default."""

    completed = Signal(str)
    clicked   = Signal()

    def __init__(self,
                 *,
                 width            : int        = 72,
                 minimum_height   : O[int]     = None,
                 object_name      : O[str]     = None,
                 role             : O[str]     = None,
                 placeholder_text : str        = 'ff',
                 code_length      : int        = 2,
                 emit_on_return   : bool       = True,
                 emit_on_complete : bool       = True,
                 parent           : O[QWidget] = None,
                 ) -> None:
        """Create a centered hexadecimal confirmation-code field."""
        super().__init__(parent)
        self._code_length      = code_length
        self._emit_on_complete = emit_on_complete

        if object_name is not None:
            self.setObjectName(object_name)
        if role is not None:
            self.setProperty('role', role)
        self._configure_code_input(width, minimum_height,
                                   placeholder_text, code_length)

        if emit_on_return:
            self.returnPressed.connect(self._emit_completed_if_ready)
        self.textChanged.connect(self._text_changed)

    def _configure_code_input(self,
                              width            : int,
                              minimum_height   : O[int],
                              placeholder_text : str,
                              code_length      : int,
                              ) -> None:
        """Configure the confirmation field's dimensions, font, and accepted input."""
        self.setPlaceholderText(placeholder_text)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedWidth(width)
        if minimum_height is not None:
            self.setMinimumHeight(minimum_height)

        self.setFont(atkinson_mono_font(20, bold=True))
        self.setStyleSheet(atkinson_mono_qss(20, bold=True))

        # Reject whole oversized edits: maxLength would clip before validation.
        hexadecimal_input = QRegularExpression(f'[0-9a-fA-F]{{0,{code_length}}}')
        self.setValidator(QRegularExpressionValidator(hexadecimal_input, self))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Emit clicked before handling normal text-field selection."""
        self.clicked.emit()
        super().mousePressEvent(event)

    def _text_changed(self, text: str) -> None:
        """Emit completed when the configured number of characters is present."""
        if self._emit_on_complete and len(text) == self._code_length:
            self.completed.emit(text)

    def _emit_completed_if_ready(self) -> None:
        """Emit completed from Return when the code is complete."""
        text = self.text()
        if len(text) == self._code_length:
            self.completed.emit(text)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ConfirmationCodeLabel(QLabel):
    """Selectable monospace label for displayed confirmation codes."""

    def __init__(self,
                 text   : str = '',
                 *,
                 color  : str = WHITE,
                 parent : O[QWidget] = None,
                 ) -> None:
        """Create a selectable confirmation-code display label."""
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.setFont(atkinson_mono_font(20, bold=True))
        self.set_code_color(color)

    def set_code_color(self, color: str) -> None:
        """Set the displayed code color."""
        font_style = atkinson_mono_qss(20, bold=True)
        self.setStyleSheet(f'background: transparent; color: {color}; {font_style}')
