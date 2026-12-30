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

from typing import cast, Optional as O

from PySide6.QtCore import QRectF, QRegularExpression, Qt, Signal
from PySide6.QtGui import QColor, QFocusEvent, QPainter, QPaintEvent, QRegularExpressionValidator, QResizeEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QScrollArea, QSizePolicy, QVBoxLayout, QWidget

from src.common.crypto.psk_printable import (
    decode_printable_psk,
    clean_printed_psk_text,
    PRINTABLE_PSK_ALPHABET,
    printable_psk_encoded_length,
    PRINTABLE_PSK_GROUP_SIZE,
    printable_psk_groups,
)
from src.common.statics import CompoundFieldLength
from src.gui.common.theme.colors import (
    ACCENT,
    ACCENT_MUTED,
    BG_CODE_FIELD,
    BG_INPUT_FIELD,
    TEXT_CAUTION,
    TEXT_DISABLED,
    TEXT_MUTED,
    TEXT_NEW,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.common.theme.qss import scrollbar_qss, status_label_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chunked_input import ChunkBoxBase, ChunkGridInput


PRINTED_PSK_COLUMNS = 5
PRINTED_PSK_ENCODED_LENGTH = printable_psk_encoded_length(CompoundFieldLength.PSK_FILE_SIZE)
PRINTED_PSK_GROUPS = printable_psk_groups('A' * PRINTED_PSK_ENCODED_LENGTH)
PRINTED_PSK_GROUP_COUNT = len(PRINTED_PSK_GROUPS)
PRINTED_PSK_LAST_GROUP_SIZE = len(PRINTED_PSK_GROUPS[-1][1])
PRINTED_PSK_GUIDE_LABEL_FIELD_GAP = 1
PRINTED_PSK_FIELD_ROW_SPACING = 14
PRINTED_PSK_CHUNK_BACKGROUND = BG_INPUT_FIELD
PRINTED_PSK_CHUNK_RADIUS = 6
PRINTED_PSK_CHUNK_WIDTH = 100
PRINTED_PSK_CHUNK_HEIGHT = 34
PRINTED_PSK_TEXT_COLOR = TEXT_NORMAL


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class PrintedPSKChunkBox(ChunkBoxBase):
    """One printable PSK Base32 chunk field."""

    focus_received = Signal(object)

    def __init__(self, chunk_size: int, validator: QRegularExpressionValidator) -> None:
        """Create a styled printable PSK chunk field."""
        super().__init__(chunk_size, validator)
        self.setObjectName('printedPSKChunk')
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFont(atkinson_mono_font(14, bold=True))
        self.setFrame(False)
        self.setAutoFillBackground(False)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setTextMargins(4, 2, 4, 2)
        self._text_color = PRINTED_PSK_TEXT_COLOR
        self._apply_chunk_style()

    def set_validation_color(self, color: O[str]) -> None:
        """Set checksum validation feedback color for the chunk text."""
        self._text_color = color or PRINTED_PSK_TEXT_COLOR
        self._apply_chunk_style()

    def _apply_chunk_style(self) -> None:
        """Apply transparent chunk styling while preserving the current text color."""
        self.setStyleSheet(f'''
            QLineEdit#printedPSKChunk {{
                background: transparent;
                border: 0;
                color: {self._text_color};
                padding: 0;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {WHITE};
                {atkinson_mono_qss(14, bold=True)}
            }}
        ''')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def focusInEvent(self, event: QFocusEvent) -> None:
        """Emit a signal when this chunk becomes the active input field."""
        super().focusInEvent(event)
        self.focus_received.emit(self)


class PrintedPSKChunkFrame(QWidget):
    """Rounded visual frame behind one printed PSK chunk input."""

    def __init__(self, field: PrintedPSKChunkBox) -> None:
        """Create a fixed-size rounded input frame."""
        super().__init__()
        self.setObjectName('printedPSKChunkFrame')
        self.setFixedSize(PRINTED_PSK_CHUNK_WIDTH, PRINTED_PSK_CHUNK_HEIGHT)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.setAutoFillBackground(False)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFocusProxy(field)
        self._field = field
        field.setParent(self)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the transparent line edit aligned with the rounded frame."""
        super().resizeEvent(event)
        self._field.setGeometry(self.rect())

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw a symmetric rounded background behind the transparent line edit."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(PRINTED_PSK_CHUNK_BACKGROUND))
        painter.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5),
                                PRINTED_PSK_CHUNK_RADIUS,
                                PRINTED_PSK_CHUNK_RADIUS)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class PrintedPSKInput(ChunkGridInput):
    """Chunked input for a printed Base32 PSK."""

    text_changed          = Signal(str)
    focused_chunk_changed = Signal(object)

    def __init__(self) -> None:
        """Create the printed PSK input grid."""
        super().__init__(PRINTABLE_PSK_GROUP_SIZE,
                         PRINTED_PSK_COLUMNS,
                         margins            = (16, 12, 16, 12),
                         horizontal_spacing = 14,
                         vertical_spacing   = PRINTED_PSK_FIELD_ROW_SPACING)
        self.setObjectName('printedPSKInputGrid')
        self._build_printed_psk_fields()
        self._fields[-1].setMaxLength(PRINTED_PSK_LAST_GROUP_SIZE)
        self._checksum_valid = False
        self._input_status   = self._create_input_status()
        self._layout.addWidget(self._input_status,
                               -(-PRINTED_PSK_GROUP_COUNT // PRINTED_PSK_COLUMNS),
                               0,
                               1,
                               PRINTED_PSK_COLUMNS,
                               alignment=Qt.AlignmentFlag.AlignCenter)
        for column in range(PRINTED_PSK_COLUMNS):
            self._layout.setColumnStretch(column, 0)
        self._layout.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
        self._sync_input_status()

    def printed_psk_text(self) -> str:
        """Return the printable PSK as one contiguous string."""
        return self.chunk_text()

    def set_printed_psk_text(self,
                             printed_psk  : str,
                             emit_changed : bool = True,
                             ) -> None:
        """Strip grouping from the printed PSK and spread it across the fields."""
        try:
            psk_text = clean_printed_psk_text(printed_psk)
        except ValueError:
            psk_text = ''.join(char.upper() for char in printed_psk
                                     if char.upper() in PRINTABLE_PSK_ALPHABET)

        self.set_chunk_text(psk_text[:PRINTED_PSK_ENCODED_LENGTH], emit_changed=False)
        self._sync_input_status()
        if emit_changed:
            self.text_changed.emit(self.printed_psk_text())

    def is_complete(self) -> bool:
        """Return True when the printed PSK has all expected Base32 characters."""
        return len(self.printed_psk_text()) == PRINTED_PSK_ENCODED_LENGTH

    def has_valid_checksum(self) -> bool:
        """Return True when the complete printed PSK checksum is valid."""
        return self._checksum_valid

    def set_validation_color(self, color: O[str]) -> None:
        """Set checksum validation feedback color for all printed PSK fields."""
        for field in self._fields:
            cast(PrintedPSKChunkBox, field).set_validation_color(color)

    def setFocus(self, reason: Qt.FocusReason = Qt.FocusReason.OtherFocusReason) -> None:
        """Focus the first chunk input."""
        self.focus_first_chunk(reason)

    def _build_printed_psk_fields(self) -> None:
        """Build the fixed PSK format with guide labels bound tightly to their fields."""
        # Each new input has one labeled group per printable PSK chunk.
        validator = QRegularExpressionValidator(QRegularExpression('[A-Za-z2-7]{0,5}'), self)

        for index, (label_text, _group) in enumerate(PRINTED_PSK_GROUPS):
            row    = index // self._columns
            column = index % self._columns

            chunk = QWidget()
            chunk.setObjectName('printedPSKChunkGroup')
            chunk_layout = QVBoxLayout(chunk)
            chunk_layout.setContentsMargins(0, 0, 0, 0)
            chunk_layout.setSpacing(PRINTED_PSK_GUIDE_LABEL_FIELD_GAP)

            label = self._create_chunk_label(label_text)
            chunk_layout.addWidget(label)

            # Preserve shared chunk navigation while wrapping the field in its custom frame.
            field = self._create_chunk_box(validator)
            field.set_full_text_paste_enabled(self._full_text_paste_enabled and index == 0)
            field.textEdited.connect(lambda text, i=index: self._field_edited(i, text))
            field.backspace_empty_requested.connect(lambda i=index: self._backspace_empty_field(i))
            field.full_text_paste_requested.connect(self._handle_full_text_paste)
            field.focus_received.connect(self.focused_chunk_changed.emit)
            chunk_layout.addWidget(PrintedPSKChunkFrame(field))

            self._layout.addWidget(chunk, row, column)
            self._fields.append(field)

        for column in range(self._columns):
            self._layout.setColumnStretch(column, 1)

    def _create_chunk_box(self, validator: QRegularExpressionValidator) -> PrintedPSKChunkBox:
        """Return a styled printed PSK chunk field."""
        return PrintedPSKChunkBox(PRINTABLE_PSK_GROUP_SIZE, validator)

    def _create_chunk_label(self, text: str) -> QLabel:
        """Return a two-letter group identifier label."""
        label = QLabel(text)
        label.setObjectName('mutedLabel')
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setFont(atkinson_mono_font(10, bold=True))
        label.setFixedWidth(PRINTED_PSK_CHUNK_WIDTH)
        return label

    @staticmethod
    def _create_input_status() -> QLabel:
        """Return the printable PSK input status label."""
        label = QLabel()
        label.setObjectName('printedPSKInputStatus')
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setStyleSheet(f'background: transparent; color: {TEXT_MUTED}; font-weight: 700;')
        return label

    def _filter_chunk_text(self, text: str) -> str:
        """Return uppercase Base32 text only."""
        return ''.join(char.upper() for char in text if char.upper() in PRINTABLE_PSK_ALPHABET)

    def _handle_chunk_text_changed(self) -> None:
        """Refresh checksum/count status and emit current printed PSK text."""
        self._sync_input_status()
        super()._handle_chunk_text_changed()

    def _sync_input_status(self) -> None:
        """Show count, checksum error, or success for the current printed PSK input."""
        entered = len(self.printed_psk_text())
        if entered < PRINTED_PSK_ENCODED_LENGTH:
            self._checksum_valid = False
            self._set_input_status(f'{entered}/{PRINTED_PSK_ENCODED_LENGTH}', TEXT_MUTED)
            self.set_validation_color(None)
            return

        # Decode the completed value to authenticate its printable checksum.
        try:
            decode_printable_psk(self.printed_psk_text())
        except ValueError:
            self._checksum_valid = False
            self._set_input_status('Checksum error - Check that the entered PSK is correct.', TEXT_CAUTION)
            self.set_validation_color(TEXT_CAUTION)
            return

        self._checksum_valid = True
        self._set_input_status('PSK input successfully.', TEXT_NEW)
        self.set_validation_color(TEXT_NEW)

    def _set_input_status(self, message: str, color: str) -> None:
        """Show the input validation result below the printed PSK grid."""
        self._input_status.setText(message)
        self._input_status.setStyleSheet(f'background: transparent; color: {color}; font-weight: 700;')

    def _handle_full_text_paste(self, text: str) -> None:
        """Spread a pasted printed PSK across all chunks."""
        self.set_printed_psk_text(text)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverPrintedPSKImportView(QWidget):
    """Conversation-pane view for importing a printed contact PSK."""

    import_requested = Signal(str, str)
    cancel_requested = Signal()

    def __init__(self) -> None:
        """Create the printed PSK import view."""
        super().__init__()
        self.setObjectName('printedPSKImportView')
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setStyleSheet(f'''
            QWidget#printedPSKImportView,
            QWidget#printedPSKImportActions,
            QWidget#printedPSKChunkGroup {{
                background: transparent;
            }}
            QWidget#printedPSKInputGrid {{
                background: {BG_CODE_FIELD};
            }}
            QLabel#mutedLabel,
            QLabel#printedPSKImportStatus {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QLineEdit#printedPSKPassword {{
                background: {BG_INPUT_FIELD};
                border: 0;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 34px;
                max-height: 42px;
                padding: 4px 8px;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {WHITE};
                {atkinson_mono_qss(12)}
            }}
            QLineEdit#printedPSKChunk {{
                background: transparent;
                border: 0;
                color: {TEXT_NORMAL};
                padding: 0;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {WHITE};
            }}
            QLabel#mutedLabel {{
                font-weight: 700;
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        # Keep the complete chunk grid reachable on shorter Receiver displays.
        scroll_area = QScrollArea()
        scroll_area.setObjectName('printedPSKScrollArea')
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QScrollArea.Shape.NoFrame)
        self._psk_input = PrintedPSKInput()
        self._psk_input.text_changed.connect(self._sync_import_enabled)
        self._psk_input.focused_chunk_changed.connect(self._ensure_printed_psk_chunk_visible)
        scroll_area.setWidget(self._psk_input)
        self._psk_scroll_area = scroll_area
        layout.addWidget(scroll_area, stretch=1)

        # Collect the decryption password independently from the printable PSK value.
        self._password = QLineEdit()
        self._password.setObjectName('printedPSKPassword')
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText('PSK password')
        self._password.setFixedHeight(42)
        self._password.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._password.textChanged.connect(self._sync_import_enabled)
        self._password.returnPressed.connect(self._request_import)

        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('printedPSKImportStatus')
        self._status.setWordWrap(True)
        self._status.setVisible(False)
        layout.addWidget(self._status)

        # Keep password entry and workflow actions visible below the scrolling grid.
        actions = QWidget()
        actions.setObjectName('printedPSKImportActions')
        action_layout = QHBoxLayout(actions)
        action_layout.setContentsMargins(10, 0, 10, 6)
        action_layout.setSpacing(10)
        action_layout.addWidget(self._password, stretch=1, alignment=Qt.AlignmentFlag.AlignTop)

        cancel = ActionButton('Cancel')
        cancel.clicked.connect(self.cancel_requested.emit)
        action_layout.addWidget(cancel, alignment=Qt.AlignmentFlag.AlignTop)

        self._import_button = ActionButton('Import')
        self._import_button.clicked.connect(self._request_import)
        self._import_button.setEnabled(False)
        action_layout.addWidget(self._import_button, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addWidget(actions)
        self.set_accent_color()

    @property
    def password(self) -> str:
        """Return entered PSK password."""
        return self._password.text()

    @property
    def printed_psk(self) -> str:
        """Return entered printable PSK text."""
        return self._psk_input.printed_psk_text()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def reset(self) -> None:
        """Clear the view for a fresh import."""
        self._password.clear()
        self._psk_input.clear_chunks()
        self.set_status('')
        self._sync_import_enabled()

    def set_status(self,
                   message : str,
                   color   : str = TEXT_MUTED,
                   ) -> None:
        """Show import status text in the requested theme color."""
        self._status.setStyleSheet(status_label_qss(color))
        self._status.setText(message)
        self._status.setVisible(bool(message))

    def set_accent_color(self, accent_color: str = ACCENT) -> None:
        """Apply accent-aware scrollbar styling to the printed PSK entry area."""
        self._psk_scroll_area.setStyleSheet(f'''
            QScrollArea#printedPSKScrollArea {{
                background: {BG_CODE_FIELD};
                border: 0;
            }}
            QScrollArea#printedPSKScrollArea > QWidget > QWidget {{
                background: {BG_CODE_FIELD};
            }}
            {scrollbar_qss('QScrollArea#printedPSKScrollArea', accent_color, background=BG_CODE_FIELD)}
        ''')

    def focus_psk(self) -> None:
        """Focus the first PSK chunk."""
        self._psk_input.setFocus()

    def focus_password(self) -> None:
        """Focus and select the password input."""
        self._password.setFocus()
        self._password.selectAll()

    def _ensure_printed_psk_chunk_visible(self, field: QWidget) -> None:
        """Scroll the focused printed PSK row into view."""
        chunk_widget = field
        while chunk_widget.objectName() != 'printedPSKChunkGroup':
            # Focus signals come only from fields attached to their frame/group.
            chunk_widget = cast(QWidget, chunk_widget.parentWidget())
        self._psk_scroll_area.ensureWidgetVisible(chunk_widget, 8, 12)

    def _request_import(self) -> None:
        """Request import when all required fields are present."""
        # Keep focus on the first incomplete or invalid credential field.
        if not self._psk_input.is_complete():
            self.set_status('Enter the complete printed PSK.')
            self._psk_input.setFocus()
            return

        if not self._psk_input.has_valid_checksum():
            self._psk_input.setFocus()
            return

        if self._password.text() == '':
            self.set_status('Enter the PSK password.')
            self._password.setFocus()
            return

        self.import_requested.emit(self.printed_psk, self.password)

    def _sync_import_enabled(self, *_args: object) -> None:
        """Enable import only when the printed PSK and password are present."""
        self.set_status('')
        self._import_button.setEnabled(self._psk_input.has_valid_checksum() and self._password.text() != '')
