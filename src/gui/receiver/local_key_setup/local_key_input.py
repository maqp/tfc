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
from PySide6.QtGui import QKeyEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QApplication, QFrame, QLabel, QLayoutItem, QWidget

from src.common.statics import CryptoVarLength
from src.gui.common.theme.colors import ACCENT, contrast_color, grayscale_contrast_color, LOCAL_KEY_GUIDE_COLOR, LOCAL_KEY_SEPARATOR_COLOR
from src.gui.common.theme.fonts import atkinson_mono_font, ATKINSON_MONO_QSS, atkinson_mono_qss
from src.gui.common.widgets.chunked_input import ChunkBoxBase, ChunkGridInput
from src.gui.receiver.common import (
    LOCAL_KEY_CHUNK_BACKGROUND_GRAY,
    LOCAL_KEY_CHUNK_BOX_WIDTH,
    LOCAL_KEY_CHUNK_LETTERS,
    LOCAL_KEY_CHUNK_PLACEHOLDER,
    LOCAL_KEY_CHUNK_SIZE,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class LocalKeyChunkBox(ChunkBoxBase):
    """One three-character local-key chunk input."""

    digit_entered = Signal()

    def __init__(self, validator: QRegularExpressionValidator) -> None:
        """Create a decimal-only local-key chunk box."""
        super().__init__(LOCAL_KEY_CHUNK_SIZE, validator)
        self._contrast_value = 0
        self._text_color     = grayscale_contrast_color(0, LOCAL_KEY_CHUNK_BACKGROUND_GRAY)

        self.setProperty('role', 'localKeyChunkInput')
        self.setPlaceholderText(LOCAL_KEY_CHUNK_PLACEHOLDER)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedWidth(LOCAL_KEY_CHUNK_BOX_WIDTH)
        self.setFixedHeight(48)
        self.setTextMargins(0, 0, 0, 0)

        self.setFont(atkinson_mono_font(16, bold=True))
        self.setStyleSheet(self._style_sheet(self._text_color, self._selection_text_color()))
        self.setFixedSize(LOCAL_KEY_CHUNK_BOX_WIDTH, 48)

    def set_placeholder_visible(self, visible: bool) -> None:
        """Show the placeholder only when the full chunk input is empty."""
        self.setPlaceholderText(LOCAL_KEY_CHUNK_PLACEHOLDER if visible else '')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Preserve keyboard editing and notify the keypad after an accepted digit."""
        previous_text = self.text()
        entered_digit = event.text()
        super().keyPressEvent(event)
        if len(entered_digit) == 1 and entered_digit in '0123456789' and self.text() != previous_text:
            self.digit_entered.emit()

    def mark_valid(self) -> None:
        """Prevent editing after the key has been accepted."""
        self.setReadOnly(True)
        self.setStyleSheet(self._style_sheet(self._text_color, self._selection_text_color()))

    def set_contrast_value(self, slider_value: int) -> None:
        """Render entered, placeholder, and selected characters with matching contrast."""
        self._contrast_value = min(max(slider_value, 0), 100)
        self._text_color     = grayscale_contrast_color(self._contrast_value, LOCAL_KEY_CHUNK_BACKGROUND_GRAY)
        self.setStyleSheet(self._style_sheet(self._text_color, self._selection_text_color()))

    def reset(self) -> None:
        """Clear validation styling and allow entry again."""
        self.setReadOnly(False)
        self.setStyleSheet(self._style_sheet(self._text_color, self._selection_text_color()))
        self.clear()

    def _selection_text_color(self) -> str:
        """Return selected text color with the same contrast over accent."""
        return contrast_color(self._contrast_value, ACCENT)

    @staticmethod
    def _style_sheet(color: str, selection_color: str) -> str:
        """Return local-key chunk styling that keeps the Atkinson mono font active."""
        style     = f'{atkinson_mono_qss(16, bold=True)} padding: 0px; min-height: 48px; max-height: 48px;'
        selection = f' selection-background-color: {ACCENT}; selection-color: {selection_color};'
        return f'{style} color: {color}; placeholder-text-color: {color};{selection}'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class LocalKeyChunkInput(ChunkGridInput):
    """Chunked Local Key Protection Key input."""
    completed                = Signal(str)
    full_key_paste_requested = Signal(str)
    digit_entered            = Signal()

    def __init__(self) -> None:
        """Create 29 three-digit inputs in three rows of ten positions."""
        super().__init__(LOCAL_KEY_CHUNK_SIZE,
                         10,
                         margins                 = (0, 0, 0, 2),
                         horizontal_spacing      = 6,
                         vertical_spacing        = 6,
                         full_text_paste_enabled = False)
        self._valid = False
        self.full_text_paste_requested.connect(self.full_key_paste_requested.emit)
        self.rebuild_fields(chunk_count       = len(LOCAL_KEY_CHUNK_LETTERS),
                            validator_pattern = f'[0-9]{{0,{LOCAL_KEY_CHUNK_SIZE}}}',
                            labels            = LOCAL_KEY_CHUNK_LETTERS)
        self._add_grid_separator()

        self._boxes = [cast(LocalKeyChunkBox, field) for field in self._fields]

        self._update_placeholder_visibility()

    def _add_grid_separator(self) -> None:
        """Separate the two five-column halves without changing chunk navigation."""
        # Move the right half into a new column so guide labels stay above their fields.
        for index in reversed(range(self._layout.count())):
            # noinspection unnecessary-cast
            row, column, _, _ = cast(tuple[int, int, int, int], self._layout.getItemPosition(index))
            if column >= 5:
                # noinspection unnecessary-cast
                item   = cast(QLayoutItem, self._layout.itemAt(index))
                widget = cast(QWidget, item.widget())
                self._layout.addWidget(widget, row, column + 1)

        self._layout.setColumnStretch(5, 0)
        self._layout.setColumnStretch(10, 1)
        self._layout.setColumnMinimumWidth(5, 1)

        separator = QFrame()
        separator.setObjectName('localKeyGridSeparator')
        separator.setFixedWidth(1)
        separator.setStyleSheet(f'background: {LOCAL_KEY_SEPARATOR_COLOR};')
        self._layout.addWidget(separator, 0, 5, 6, 1, Qt.AlignmentFlag.AlignHCenter)

    def key_text(self) -> str:
        """Return the complete decimal key text."""
        return self.chunk_text()

    def enter_digit(self, digit: str) -> None:
        """Enter an on-screen digit using the focused field's keyboard behavior."""
        if self._valid:
            return

        box = self.focusWidget()
        if not isinstance(box, LocalKeyChunkBox):
            self.focus_first_empty()
            box = self.focusWidget()

        event = QKeyEvent(QKeyEvent.Type.KeyPress, ord(digit), Qt.KeyboardModifier.NoModifier, digit)
        QApplication.sendEvent(box, event)

    def backspace(self) -> None:
        """Erase input using the same cross-chunk behavior as physical backspace."""
        if self._valid:
            return

        box = self.focusWidget()
        if not isinstance(box, LocalKeyChunkBox):
            self.focus_first_empty()
            box = self.focusWidget()

        event = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_Backspace, Qt.KeyboardModifier.NoModifier)
        QApplication.sendEvent(box, event)

    def focus_first_empty(self) -> None:
        """Focus the first incomplete chunk."""
        for box in self._boxes:
            if len(box.text()) < LOCAL_KEY_CHUNK_SIZE:
                box.setFocus()
                box.setCursorPosition(len(box.text()))
                return

        self._boxes[-1].setFocus()

    def set_full_key_paste_enabled(self, enabled: bool) -> None:
        """Allow whole-key pasting through any field for local testing or Qubes."""
        self.set_full_text_paste_enabled(enabled)

    def set_key_text(self, key_text: str) -> None:
        """Populate every chunk from a complete 87-digit key."""
        self._valid = False
        self.set_chunk_text(key_text, emit_changed=False, filter_input=False)
        self.completed.emit(self.key_text())

    def mark_valid(self) -> None:
        """Render all chunks as accepted."""
        self._valid = True
        for box in self._boxes:
            box.mark_valid()

    def set_contrast(self, slider_value: int) -> None:
        """Adjust entered and placeholder key contrast against the input background."""
        for box in self._boxes:
            box.set_contrast_value(slider_value)

    def reset(self) -> None:
        """Clear all chunk boxes and reset validation state."""
        self._valid = False
        for box in self._boxes:
            box.reset()
        self._update_placeholder_visibility()

    def _create_chunk_box(self, validator: QRegularExpressionValidator) -> LocalKeyChunkBox:
        """Return a styled local-key chunk field."""
        box = LocalKeyChunkBox(validator)
        box.digit_entered.connect(self.digit_entered.emit)
        return box

    def _create_chunk_label(self, text: str) -> QLabel:
        """Return a styled local-key chunk label."""
        letter_label = QLabel(text)
        letter_label.setFont(atkinson_mono_font(10, bold=True))
        letter_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        letter_label.setStyleSheet(f'background: transparent; color: {LOCAL_KEY_GUIDE_COLOR}; {ATKINSON_MONO_QSS} '
                                   'font-size: 10pt; font-weight: 700;')
        return letter_label

    def _after_chunk_text_set(self) -> None:
        """Refresh placeholder visibility after programmatic updates."""
        self._update_placeholder_visibility()

    def _handle_chunk_text_changed(self) -> None:
        """Advance focus and emit the full key when every chunk is filled."""
        if self._valid:
            return

        self._update_placeholder_visibility()

        key_text = self.key_text()
        if len(key_text) == CryptoVarLength.ENCODED_B10_LKPK:
            self.completed.emit(key_text)

    def _update_placeholder_visibility(self) -> None:
        """Show placeholder chunks only while no local-key chunk has input."""
        show_placeholder = all(box.text() == '' for box in self._boxes)
        for box in self._boxes:
            box.set_placeholder_visible(show_placeholder)
