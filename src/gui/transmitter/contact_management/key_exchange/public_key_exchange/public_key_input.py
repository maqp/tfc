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

from functools import partial
from typing import cast, Optional as O

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QClipboard, QFocusEvent, QMouseEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QApplication

from src.common.statics import B58Alphabet, PublicKeyEncoding
from src.common.utils.encoding import (
    bound_public_key_encoded_length,
    convert_bound_public_key_text,
    decode_bound_public_key,
    filter_bound_public_key_text,
)
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.common.widgets.chunked_input import ChunkBoxBase, ChunkGridInput
from src.gui.transmitter.statics import PUBLIC_KEY_CHUNK_SIZE, PUBLIC_KEY_GRID_COLUMNS


class PublicKeyChunkBox(ChunkBoxBase):
    """One manual public-key chunk input."""

    focus_received            = Signal(object)
    clicked                   = Signal()
    selection_paste_requested = Signal(str)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 validator        : O[QRegularExpressionValidator] = None,
                 *,
                 max_paste_length : O[int]                         = None,
                 ) -> None:
        """Create a public-key chunk box."""
        super().__init__(PUBLIC_KEY_CHUNK_SIZE, validator, max_paste_length=max_paste_length)

        # Keep manually compared chunks centered in a fixed-width typeface.
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFont(atkinson_mono_font(14))
        self.setStyleSheet(atkinson_mono_qss(14))

    def set_validation_color(self, color: O[str]) -> None:
        """Set key validation feedback color for the chunk text."""
        style = atkinson_mono_qss(14)
        if color is not None:
            style = f'{style} color: {color};'
        self.setStyleSheet(style)

    def focusInEvent(self, event: QFocusEvent) -> None:
        """Report the active field so its scroll area can follow the caret."""
        super().focusInEvent(event)
        self.focus_received.emit(self)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Report left clicks even when this field already has focus."""
        super().mousePressEvent(event)
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Route middle-click paste through the whole-grid paste handler."""
        if event.button() == Qt.MouseButton.MiddleButton:
            clipboard = QApplication.clipboard()
            if not self.isReadOnly() and clipboard.supportsSelection():
                text = clipboard.text(QClipboard.Mode.Selection)
                if self._accept_paste_length(text):
                    self.selection_paste_requested.emit(text)
            event.accept()
            return
        super().mouseReleaseEvent(event)


class PublicKeyChunkInput(ChunkGridInput):
    """Chunked public-key input for manual MLKEM1024-X448 key exchange."""
    text_changed              = Signal(str)
    focused_chunk_changed     = Signal(object)
    clicked                   = Signal()
    paste_requires_empty_grid = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create a chunked hybrid public-key input grid."""
        super().__init__(PUBLIC_KEY_CHUNK_SIZE,
                         PUBLIC_KEY_GRID_COLUMNS,
                         margins            = (14, 10, 14, 10),
                         horizontal_spacing = 18)

        self._encoding         : bytes  = bytes(PublicKeyEncoding.BASE32)
        self._validation_color : O[str] = None

        self._key_owner_address     = ''
        self._key_recipient_address = ''

        self._rebuild_fields()

    def set_checksum_addresses(self,
                              key_owner_address     : str,
                              key_recipient_address : str,
                              ) -> None:
        """Bind checksum conversion and validation to one ordered address pair."""
        self._key_owner_address     = key_owner_address
        self._key_recipient_address = key_recipient_address

    @property
    def encoding(self) -> bytes:
        """Return the active manual public-key encoding marker."""
        return self._encoding

    def set_encoding(self, encoding: bytes) -> None:
        """Switch encoding and keep as much typed key material as is deterministic."""
        if encoding == self._encoding:
            return

        # Convert complete keys exactly and retain only deterministic partial-prefix characters.
        current_text     = self.public_key_text()
        current_encoding = self._encoding
        converted_text   = convert_bound_public_key_text(current_text,
                                                         current_encoding,
                                                         encoding,
                                                         self._key_owner_address,
                                                         self._key_recipient_address)

        # Rebuild the grid for the new encoded length before restoring converted input.
        self._encoding = encoding
        self._rebuild_fields()

        if converted_text:
            self.set_public_key_text(converted_text)

        # Relay must learn the encoding change even when no input survived conversion.
        self.text_changed.emit(self.partial_public_key_text())

    def public_key_text(self) -> str:
        """Join the public-key text from all fields."""
        return ''.join(field.text() for field in self._fields)

    def set_public_key_text(self,
                            public_key         : str,
                            emit_changed       : bool = False,
                            preserve_positions : bool = False,
                            ) -> None:
        """Set public-key chunk fields from cached text."""
        key_length = self._key_length()
        if len(public_key) > key_length:
            self.input_rejected.emit()
            return

        if preserve_positions:
            key_text = public_key.ljust(key_length)
        else:
            key_text = self._filter_key_text(public_key)

        self.set_chunk_text(key_text,
                            emit_changed = emit_changed,
                            filter_input = preserve_positions)

    def partial_public_key_text(self) -> str:
        """Return partial input while preserving chunk positions."""
        return ''.join(field.text().ljust(PUBLIC_KEY_CHUNK_SIZE) for field in self._fields).rstrip()

    def is_complete(self) -> bool:
        """Return True when all encoded public-key characters are present."""
        return len(self.public_key_text()) == self._key_length()

    def set_validation_color(self, color: O[str]) -> None:
        """Set validation feedback color for all public-key chunk fields."""
        if color == self._validation_color:
            return
        self._validation_color = color
        for field in self._fields:
            cast(PublicKeyChunkBox, field).set_validation_color(color)

    def setFocus(self, reason: Qt.FocusReason = Qt.FocusReason.OtherFocusReason) -> None:
        """Focus the first chunk input."""
        self.focus_first_chunk(reason)

    def _rebuild_fields(self) -> None:
        """Rebuild the chunk grid for the active public-key encoding."""
        # Newly created fields start with the default validation style.
        self._validation_color = None

        # Recreate the grid for the encoded length and accepted alphabet.
        self.rebuild_fields(chunk_count       = self._chunk_count(),
                            validator_pattern = self._validator_pattern())

        # Shorten the final field when the encoded length does not fill a complete chunk.
        # Both supported encoded lengths end in a partial chunk.
        tail_length = self._key_length() % PUBLIC_KEY_CHUNK_SIZE
        pattern     = QRegularExpression(self._validator_pattern(chunk_size=tail_length))
        self._fields[-1].setValidator(QRegularExpressionValidator(pattern, self))

        # Report focus changes so the enclosing scroll area can follow keyboard entry.
        for field in self._fields:
            chunk_box = cast(PublicKeyChunkBox, field)
            chunk_box.focus_received.connect(self.focused_chunk_changed.emit)
            chunk_box.clicked.connect(self.clicked.emit)
            chunk_box.selection_paste_requested.connect(
                partial(self._handle_full_text_paste, mode=QClipboard.Mode.Selection))

    def _create_chunk_box(self, validator: QRegularExpressionValidator) -> PublicKeyChunkBox:
        """Return a styled public-key chunk field."""
        return PublicKeyChunkBox(validator, max_paste_length=self._key_length())

    def _filter_chunk_text(self, text: str) -> str:
        """Return public-key input filtered for the active encoding."""
        return self._filter_key_text(text)

    def _changed_text(self) -> str:
        """Return partial public-key text for text_changed."""
        return self.partial_public_key_text()

    def _handle_full_text_paste(self,
                                text : str,
                                *,
                                mode : QClipboard.Mode = QClipboard.Mode.Clipboard,
                                ) -> None:
        """Fill an empty grid with a complete key after verifying its checksum."""
        if self.public_key_text():
            self.paste_requires_empty_grid.emit()
            return

        try:
            decode_bound_public_key(text,
                                    self._encoding,
                                    self._key_owner_address,
                                    self._key_recipient_address)
        except ValueError:
            self.input_rejected.emit()
            return

        clipboard = QApplication.clipboard()
        if clipboard.text(mode) == text:
            clipboard.clear(mode)

        self.set_chunk_text(text, filter_input=False)

    def _filter_key_text(self, text: str) -> str:
        """Return input text filtered for the active encoding."""
        return filter_bound_public_key_text(text, self._encoding)

    def _key_length(self) -> int:
        """Return the encoded hybrid public-key length for the active encoding."""
        return bound_public_key_encoded_length(self._encoding)

    def _chunk_count(self) -> int:
        """Return number of chunk fields needed for the active encoding."""
        return (self._key_length() + PUBLIC_KEY_CHUNK_SIZE - 1) // PUBLIC_KEY_CHUNK_SIZE

    def _validator_pattern(self, *, chunk_size: int = PUBLIC_KEY_CHUNK_SIZE) -> str:
        """Return a per-chunk validator pattern for the active encoding."""
        if self._encoding == PublicKeyEncoding.BASE32:
            return f'[a-zA-Z2-7]{{0,{chunk_size}}}'
        return f'[{B58Alphabet.B58_ALPHABET}]{{0,{chunk_size}}}'
