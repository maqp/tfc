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

import html

from typing import cast

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QLayoutItem, QScrollArea, QSizePolicy, QTabWidget, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayPublicKey
from src.common.statics import PublicKeyEncoding
from src.common.utils.encoding import decode_bound_public_key, encode_bound_public_key
from src.gui.common.theme.colors import BG_1_PANEL, BG_NESTED_PANEL, KEY_CARD_BORDER, KEY_CARD_INNER_BORDER, STATUS_ONLINE, TEXT_ERROR, TEXT_MUTED
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Panel


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

PUBLIC_KEY_CHUNK_SIZE   = 7
PUBLIC_KEY_GRID_COLUMNS = 4
INCORRECT_KEY_MARK      = '&#816;'


def truncated_address(address: str) -> str:
    """Return the short address label used by a public-key tab."""
    return address[:5]


def public_key_chunks(public_key: str) -> list[str]:
    """Remove whitespace and split the public-key text into fixed-width chunks."""
    key_text = ''.join(public_key.split())
    return [key_text[index:index + PUBLIC_KEY_CHUNK_SIZE]
            for index in range(0, len(key_text), PUBLIC_KEY_CHUNK_SIZE)]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Backend connection                             │
# └───────────────────────────────────────────────────────────────────────────┘

def public_key_for_encoding(public_key            : str,
                            encoding              : bytes,
                            key_owner_address     : str,
                            key_recipient_address : str,
                            ) -> str:
    """Return key text in the encoding selected for manual Transmitter input."""
    if encoding != PublicKeyEncoding.BASE32:
        return public_key

    key_text       = ''.join(public_key.split())
    raw_public_key = decode_bound_public_key(key_text,
                                             PublicKeyEncoding.BASE58,
                                             key_owner_address,
                                             key_recipient_address)
    return encode_bound_public_key(raw_public_key,
                                   PublicKeyEncoding.BASE32,
                                   key_owner_address,
                                   key_recipient_address)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                  GUI interaction / state transitions                      │
# └───────────────────────────────────────────────────────────────────────────┘

def ensure_public_key_grid(key_grid     : QGridLayout,
                           chunk_labels : list[QLabel],
                           chunk_count  : int
                           ) -> None:
    """Rebuild public-key chunk labels when the selected encoding changes length."""
    if len(chunk_labels) == chunk_count:
        return

    # Discard the previous encoding's labels before constructing the replacement grid.
    while key_grid.count():
        # This grid contains only labels and count() guarantees a first item.
        item  = cast(QLayoutItem, key_grid.takeAt(0))
        label = cast(QLabel, item.widget())
        label.deleteLater()
    chunk_labels.clear()

    chunk_font = atkinson_mono_font(14)
    for index in range(chunk_count):
        row    = (index // PUBLIC_KEY_GRID_COLUMNS) * 2
        column = index % PUBLIC_KEY_GRID_COLUMNS

        identifier_label = QLabel(public_key_chunk_identifier(index))
        identifier_label.setObjectName('mutedLabel')
        identifier_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        key_grid.addWidget(identifier_label, row, column)

        chunk_label = QLabel('')
        chunk_label.setFont(chunk_font)
        chunk_label.setStyleSheet(atkinson_mono_qss(14))
        chunk_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        chunk_label.setMinimumWidth(86)
        chunk_label.setTextFormat(Qt.TextFormat.RichText)
        chunk_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        key_grid.addWidget(chunk_label, row + 1, column)
        chunk_labels.append(chunk_label)

    for column in range(PUBLIC_KEY_GRID_COLUMNS):
        key_grid.setColumnStretch(column, 1)


def partial_public_key_chunks(partial_public_key: str, chunk_count: int) -> list[str]:
    """Return partial-input chunks while preserving unfilled character positions."""
    total_length = chunk_count * PUBLIC_KEY_CHUNK_SIZE
    partial_key  = partial_public_key[:total_length]
    chunks       = [partial_key[index:index + PUBLIC_KEY_CHUNK_SIZE].ljust(PUBLIC_KEY_CHUNK_SIZE)
                    for index in range(0, total_length, PUBLIC_KEY_CHUNK_SIZE)]
    return chunks


def public_key_chunk_identifier(index: int) -> str:
    """Return the spreadsheet-style label for one public-key chunk."""
    label = ''
    index += 1
    while index:
        index, remainder = divmod(index - 1, 26)
        label = chr(ord('A') + remainder) + label
    return label


def set_public_key_chunk_feedback(label: QLabel, chunk: str, partial_chunk: str, has_feedback: bool) -> None:
    """Highlight correct and incorrect characters in one public-key chunk."""
    if not has_feedback:
        label.setText(html.escape(chunk))
        return

    fragments: list[str] = []
    for index, char in enumerate(chunk):
        if index >= len(partial_chunk) or partial_chunk[index] == ' ':
            fragments.append(_public_key_feedback_fragment(char, TEXT_MUTED))
        elif partial_chunk[index] == char:
            fragments.append(_public_key_feedback_fragment(char, STATUS_ONLINE))
        else:
            fragments.append(_public_key_feedback_fragment(char, TEXT_ERROR, incorrect=True))
    label.setText(''.join(fragments))


def _public_key_feedback_fragment(char: str, color: str, *, incorrect: bool = False) -> str:
    """Return one escaped key character with accessible error marking."""
    # Qt rich text anchors the combining mark to the following incorrect glyph.
    prefix = INCORRECT_KEY_MARK if incorrect else ''
    return f'<span style="color:{color};">{prefix}{html.escape(char)}</span>'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class PublicKeysPage(QWidget):
    """Contain the empty state and profile-filtered public-key tabs."""

    def __init__(self) -> None:
        """Create an empty public-key page."""
        super().__init__()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        self.placeholder: QLabel = QLabel('Received public keys will appear here.')
        self.placeholder.setObjectName('mutedLabel')
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.placeholder, stretch=1)

        self.tabs: QTabWidget = QTabWidget()
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setVisible(False)
        layout.addWidget(self.tabs, stretch=1)


class PublicKeyCardPage(QWidget):
    """Present one contact public key and its manual-input feedback."""

    copy_requested = Signal()

    CARD_MARGIN = 18

    def __init__(self, public_key: RelayPublicKey, *, show_copy_action: bool) -> None:
        """Create a profile-bound public-key card."""
        super().__init__()

        self.received_label    : QLabel
        self.instruction_label : QLabel
        self.key_grid          : QGridLayout
        self.chunk_labels      : list[QLabel] = []
        self.key_scroll        : QScrollArea

        # Retain explicit ownership on the tab page so filtering never depends on row position.
        self.setProperty('profileAddress', public_key.profile_address)
        self.setProperty('contactAddress', public_key.address)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(0)
        layout.addWidget(self._create_card(show_copy_action), stretch=1)

    def _create_card(self, show_copy_action: bool) -> Panel:
        """Create the bordered key card and its feedback regions."""
        card = Panel()
        card.setObjectName('publicKeyCard')
        card.setStyleSheet(f'''
            QFrame#publicKeyCard {{
                background: {BG_1_PANEL};
                border: 1px solid {KEY_CARD_BORDER};
                border-radius: 8px;
            }}
            QFrame#publicKeyCard QLabel,
            QFrame#publicKeyCard QWidget#publicKeyHeader {{
                background: transparent;
            }}
            QScrollArea#publicKeyScroll {{
                background: {BG_NESTED_PANEL};
                border: 1px solid {KEY_CARD_INNER_BORDER};
                border-radius: 6px;
            }}
            QScrollArea#publicKeyScroll > QWidget > QWidget {{
                background: {BG_NESTED_PANEL};
            }}
        ''')

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(self.CARD_MARGIN, self.CARD_MARGIN,
                                       self.CARD_MARGIN, self.CARD_MARGIN)
        card_layout.setSpacing(12)
        card_layout.addWidget(self._create_header(show_copy_action))

        self.instruction_label = QLabel('')
        self.instruction_label.setObjectName('pageSubtitle')
        self.instruction_label.setWordWrap(True)
        self.instruction_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.instruction_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.instruction_label.setVisible(False)
        card_layout.addWidget(self.instruction_label)

        self.key_scroll = self._create_key_scroll()
        card_layout.addWidget(self.key_scroll, stretch=1)
        return card

    def _create_header(self, show_copy_action: bool) -> QWidget:
        """Create the received-event label and optional copy action."""
        header = QWidget()
        header.setObjectName('publicKeyHeader')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        self.received_label = QLabel('')
        self.received_label.setObjectName('mutedLabel')
        self.received_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.received_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        header_layout.addWidget(self.received_label, stretch=1)

        if show_copy_action:
            copy_button = ActionButton('Copy')
            copy_button.clicked.connect(self._request_copy)
            header_layout.addWidget(copy_button)
        return header

    def _create_key_scroll(self) -> QScrollArea:
        """Create the scrollable public-key chunk grid."""
        self.key_grid = QGridLayout()
        self.key_grid.setContentsMargins(14, 14, 14, 14)
        self.key_grid.setHorizontalSpacing(18)
        self.key_grid.setVerticalSpacing(8)

        key_grid_container = QWidget()
        key_grid_container.setLayout(self.key_grid)
        key_grid_container.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)

        key_scroll = QScrollArea()
        key_scroll.setObjectName('publicKeyScroll')
        key_scroll.setWidgetResizable(True)
        key_scroll.setWidget(key_grid_container)
        key_scroll.viewport().setStyleSheet(f'background: {BG_NESTED_PANEL};')
        return key_scroll

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _request_copy(self, _checked: bool = False) -> None:
        """Forward the clipboard request without retaining key material."""
        self.copy_requested.emit()
