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

from collections.abc import Sequence
from typing import cast, Optional as O

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QContextMenuEvent, QKeyEvent, QKeySequence, QRegularExpressionValidator
from PySide6.QtWidgets import QApplication, QGridLayout, QLabel, QLayoutItem, QLineEdit, QWidget


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ChunkBoxBase(QLineEdit):
    """One fixed-width chunk field with shared paste and backspace behavior."""

    full_text_paste_requested = Signal(str)
    backspace_empty_requested = Signal()

    def __init__(self,
                 chunk_size       : int,
                 validator        : O[QRegularExpressionValidator] = None,
                 parent           : O[QWidget]                     = None,
                 *,
                 max_paste_length : O[int]                         = None,
                 ) -> None:
        """Create a chunk field."""
        super().__init__(parent)
        self._full_text_paste_enabled = False
        self._max_paste_length        = max_paste_length

        # Qt's maxLength clips pastes before validation; reject the complete edit instead.
        if validator is None:
            pattern   = QRegularExpression(f'.{{0,{chunk_size}}}')
            validator = QRegularExpressionValidator(pattern, self)
        self.setValidator(validator)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_full_text_paste_enabled(self, enabled: bool) -> None:
        """Enable whole-value paste handling for this box."""
        self._full_text_paste_enabled = enabled

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Handle whole-value paste and empty-backspace navigation."""
        if self._full_text_paste_enabled and event.matches(QKeySequence.StandardKey.Paste):
            self.paste()
            event.accept()
            return

        if event.key() == Qt.Key.Key_Backspace and self.text() == '':
            self.backspace_empty_requested.emit()
            event.accept()
            return

        super().keyPressEvent(event)

    def paste(self) -> None:
        """Paste a whole value or a single chunk while the field is editable."""
        if self.isReadOnly():
            return

        if self._full_text_paste_enabled:
            text = QApplication.clipboard().text()
            if self._accept_paste_length(text):
                self.full_text_paste_requested.emit(text)
            return

        super().paste()

    def _accept_paste_length(self, text: str) -> bool:
        """Report an oversized paste before sending its text to the grid."""
        if self._max_paste_length is not None and len(text) > self._max_paste_length:
            self.inputRejected.emit()
            return False
        return True

    def contextMenuEvent(self, event: QContextMenuEvent) -> None:
        """Route the standard menu's Paste action through whole-value validation."""
        menu = self.createStandardContextMenu()
        for action in menu.actions():
            # Qt connects its standard action directly to the C++ paste slot.
            if action.objectName() == 'edit-paste':
                action.triggered.disconnect()
                action.triggered.connect(self.paste)

        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.popup(event.globalPos())


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ChunkGridInput(QWidget):
    """Grid of labeled chunk fields with shared navigation mechanics."""

    text_changed = Signal(str)
    full_text_paste_requested = Signal(str)
    input_rejected = Signal()

    def __init__(self,
                 chunk_size              : int,
                 columns                 : int,
                 *,
                 margins                 : tuple[int, int, int, int] = (0, 0, 0, 0),
                 horizontal_spacing      : int                       = 8,
                 vertical_spacing        : int                       = 8,
                 full_text_paste_enabled : bool                      = True,
                 parent                  : O[QWidget]                = None,
                 ) -> None:
        """Create an empty chunk grid."""
        super().__init__(parent)
        self._chunk_size = chunk_size
        self._columns = columns
        self._full_text_paste_enabled = full_text_paste_enabled
        self._fields: list[ChunkBoxBase] = []

        self._layout = QGridLayout(self)
        self._layout.setContentsMargins(*margins)
        self._layout.setHorizontalSpacing(horizontal_spacing)
        self._layout.setVerticalSpacing(vertical_spacing)

    def rebuild_fields(self,
                       *,
                       chunk_count       : int,
                       validator_pattern : str,
                       labels            : O[Sequence[str]] = None,
                       ) -> None:
        """Rebuild the grid fields and labels."""
        self._validate_chunk_labels(chunk_count, labels)
        self._clear_grid()

        validator = QRegularExpressionValidator(QRegularExpression(validator_pattern), self)

        for index in range(chunk_count):
            label_text = labels[index] if labels is not None else self._chunk_identifier(index)

            self._add_chunk_field(validator, label_text, index)

        for column in range(self._columns):
            self._layout.setColumnStretch(column, 1)

    def _create_chunk_box(self, validator: QRegularExpressionValidator) -> ChunkBoxBase:
        """Return a new chunk field."""
        return ChunkBoxBase(self._chunk_size, validator, self)

    def _create_chunk_label(self, text: str) -> QLabel:
        """Return a new chunk label."""
        label = QLabel(text)
        label.setObjectName('mutedLabel')
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        return label

    def _add_chunk_field(self,
                         validator  : QRegularExpressionValidator,
                         label_text : str,
                         index      : int,
                         ) -> None:
        """Add one labeled and connected field to the grid."""
        row    = (index // self._columns) * 2
        column = index % self._columns

        # Add the label that identifies the field in the chunk sequence.
        label = self._create_chunk_label(label_text)
        self._layout.addWidget(label, row, column)

        # Create the field and connect its shared paste and navigation behavior.
        field = self._create_chunk_box(validator)
        field.set_full_text_paste_enabled(self._full_text_paste_enabled)
        field.textEdited.connect(
            lambda text, field_index=index: self._field_edited(field_index, text))
        field.backspace_empty_requested.connect(
            lambda field_index=index: self._backspace_empty_field(field_index))
        field.full_text_paste_requested.connect(self._handle_full_text_paste)
        field.inputRejected.connect(self.input_rejected.emit)

        self._layout.addWidget(field, row + 1, column)
        self._fields.append(field)

    @staticmethod
    def _validate_chunk_labels(chunk_count : int,
                               labels      : O[Sequence[str]],
                               ) -> None:
        """Require one supplied label for every chunk field."""
        if labels is not None and len(labels) != chunk_count:
            raise ValueError('chunk label count must match chunk count')

    def _clear_grid(self) -> None:
        """Remove all current field and label widgets from the grid."""
        # Grid builders add only widgets; a nonempty layout has a first item.
        while self._layout.count():
            item   = cast(QLayoutItem, self._layout.takeAt(0))
            widget = cast(QWidget, item.widget())
            widget.deleteLater()

        self._fields.clear()

    @staticmethod
    def _chunk_identifier(index: int) -> str:
        """Return spreadsheet-style labels for chunk fields."""
        label = ''
        index += 1

        # Convert the zero-based field index to letters A-Z, AA-AZ, and onward.
        while index:
            index, remainder = divmod(index - 1, 26)
            label = chr(ord('A') + remainder) + label
        return label

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def chunk_text(self) -> str:
        """Return chunk contents as one contiguous string."""
        return ''.join(field.text() for field in self._fields)

    def set_chunk_text(self,
                       text         : str,
                       *,
                       emit_changed : bool = True,
                       filter_input : bool = True,
                       ) -> None:
        """Set chunk fields from a contiguous string."""
        for index, field in enumerate(self._fields):
            chunk_start = index * self._chunk_size
            chunk       = text[chunk_start:chunk_start + self._chunk_size]
            if filter_input:
                chunk = self._filter_chunk_text(chunk)

            self._set_field_text(field, chunk)

        self._after_chunk_text_set()
        if emit_changed:
            self._handle_chunk_text_changed()

    def clear_chunks(self, *, emit_changed: bool = True) -> None:
        """Clear all chunk fields."""
        for field in self._fields:
            self._set_field_text(field, '')

        self._after_chunk_text_set()
        if emit_changed:
            self._handle_chunk_text_changed()

    def set_full_text_paste_enabled(self, enabled: bool) -> None:
        """Allow or disallow whole-value paste through every field."""
        self._full_text_paste_enabled = enabled
        for field in self._fields:
            field.set_full_text_paste_enabled(enabled)

    def focus_first_chunk(self,
                          reason: Qt.FocusReason = Qt.FocusReason.OtherFocusReason,
                          ) -> None:
        """Focus the first chunk field."""
        if self._fields:
            self._fields[0].setFocus(reason)

    @staticmethod
    def _set_field_text(field : ChunkBoxBase,
                        text  : str,
                        ) -> None:
        """Replace field text without treating it as a user edit."""
        signals_were_blocked = field.blockSignals(True)
        field.setText(text)
        field.blockSignals(signals_were_blocked)

    def _filter_chunk_text(self, text: str) -> str:
        """Filter one chunk of input before displaying it."""
        return text

    def _after_chunk_text_set(self) -> None:
        """Hook after fields are populated programmatically."""


    def _field_edited(self, index: int, text: str) -> None:
        """Filter the edited chunk, report the new value, and move focus when it fills."""
        filtered_text = self._filter_chunk_text(text)[:self._chunk_size]
        if filtered_text != text:
            field = self._fields[index]
            self._set_field_text(field, filtered_text)
            text = filtered_text

        if len(text) == self._chunk_size and index + 1 < len(self._fields):
            self._fields[index + 1].setFocus()
            self._fields[index + 1].selectAll()

        self._handle_chunk_text_changed()

    def _backspace_empty_field(self, index: int) -> None:
        """Delete the previous field's last character from an empty field."""
        if index <= 0:
            return

        previous_field = self._fields[index - 1]
        previous_text  = previous_field.text()
        if previous_text:
            previous_field.setText(previous_text[:-1])
            previous_field.setCursorPosition(len(previous_text) - 1)
            self._handle_chunk_text_changed()
        else:
            previous_field.setCursorPosition(0)

        previous_field.setFocus()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _changed_text(self) -> str:
        """Return the value emitted by text_changed."""
        return self.chunk_text()

    def _handle_full_text_paste(self, text: str) -> None:
        """Handle a whole-value paste request from any field."""
        self.full_text_paste_requested.emit(text)

    def _handle_chunk_text_changed(self) -> None:
        """Emit current grid text after user-visible changes."""
        self.text_changed.emit(self._changed_text())
