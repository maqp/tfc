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

from typing import TypeAlias

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayFingerprintExport
from src.common.crypto.fingerprint import Fingerprint
from src.common.utils.encoding import b10encode
from src.common.utils.strings import split_string
from src.gui.common.fp_paper_printing import FingerprintPrintEntry
from src.gui.common.theme.colors import CONTROL_BACKGROUND, DANGER, DANGER_HIGHLIGHT, FINGERPRINT_CARD_BACKGROUND, TEXT_MUTED, TEXT_NORMAL, WHITE
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Panel


FingerprintEntryRow : TypeAlias = tuple[int, str, str, str]

SHORT_ADDRESS_GUIDE = 'Short Addr: _________'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Backend connection                             │
# └───────────────────────────────────────────────────────────────────────────┘

def fingerprint_export_key(fingerprint_export: RelayFingerprintExport) -> str:
    """Return a non-account-derived storage key for one fingerprint export."""
    return (fingerprint_export.user_fingerprint + fingerprint_export.contact_fingerprint).hex()


def ordered_fingerprint_entries(fingerprint_export: RelayFingerprintExport) -> list[FingerprintPrintEntry]:
    """Return fingerprint rows ordered by their numeric base10 values."""
    entries: list[FingerprintEntryRow] = [
        (_fingerprint_numeric_value(fingerprint_export.user_fingerprint),
         'You',
         SHORT_ADDRESS_GUIDE,
         _format_fingerprint(fingerprint_export.user_fingerprint)),
        (_fingerprint_numeric_value(fingerprint_export.contact_fingerprint),
         'Contact',
         SHORT_ADDRESS_GUIDE,
         _format_fingerprint(fingerprint_export.contact_fingerprint)),
    ]
    entries.sort(key=_fingerprint_entry_value)
    return [FingerprintPrintEntry(role, address, fingerprint)
            for _value, role, address, fingerprint in entries]


def _fingerprint_numeric_value(fingerprint: bytes) -> int:
    """Return the integer representation of the fingerprint."""
    return int(b10encode(Fingerprint(fingerprint)))


def _fingerprint_entry_value(entry: FingerprintEntryRow) -> int:
    """Return the numeric value used to order a fingerprint export row."""
    return entry[0]


def _format_fingerprint(fingerprint: bytes) -> str:
    """Format a Relay fingerprint like the terminal and Transmitter GUIs."""
    base_10_fingerprint = b10encode(Fingerprint(fingerprint))[:(3 * 5 * 5)]
    fingerprint_rows    = split_string(base_10_fingerprint, item_len=(5 * 5))
    return '\n'.join(' '.join(split_string(row, item_len=5)) for row in fingerprint_rows)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class FingerprintExportCard(Panel):
    """Present one address-free fingerprint export with print/delete actions."""
    print_requested  = Signal()
    delete_requested = Signal()

    MAXIMUM_WIDTH  = 940
    CONTENT_MARGIN = 18

    # --------------------------------------------------------------------------

    def __init__(self, fingerprint_export: RelayFingerprintExport) -> None:
        """Create an address-free fingerprint export card."""
        super().__init__()

        self._summary_label : QLabel

        # Keep the exported fingerprint surface visually distinct from the canvas.
        self.setObjectName('fingerprintExportCard')
        self.setMaximumWidth(self.MAXIMUM_WIDTH)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setStyleSheet(f'''
            QFrame#fingerprintExportCard {{
                background: {FINGERPRINT_CARD_BACKGROUND};
                border: 1px solid {CONTROL_BACKGROUND};
                border-radius: 8px;
            }}
            QFrame#fingerprintExportCard QLabel,
            QFrame#fingerprintExportCard QWidget#fingerprintCardHeader {{
                background: transparent;
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(self.CONTENT_MARGIN, self.CONTENT_MARGIN,
                                  self.CONTENT_MARGIN, self.CONTENT_MARGIN)
        layout.setSpacing(12)
        layout.addWidget(self._create_header())

        self.set_export(fingerprint_export)

    def _create_header(self) -> QWidget:
        """Create the address-free summary and export actions."""
        header = QWidget()
        header.setObjectName('fingerprintCardHeader')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        # Reveal only the export time and generic pair description in the Relay UI.
        self._summary_label = QLabel('')
        self._summary_label.setTextFormat(Qt.TextFormat.RichText)
        self._summary_label.setMinimumWidth(0)
        self._summary_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self._summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        header_layout.addWidget(self._summary_label, stretch=1)

        print_button = ActionButton('Print')
        print_button.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        print_button.clicked.connect(self._request_print)
        header_layout.addWidget(print_button)

        delete_button = QPushButton('X')
        delete_button.setObjectName('fingerprintDeleteButton')
        delete_button.setProperty('role', 'neutralAction')
        delete_button.setToolTip('Delete fingerprint export')
        delete_button.setCursor(Qt.CursorShape.PointingHandCursor)
        delete_button.setFixedSize(36, 36)
        delete_button.setStyleSheet(f'''
            QPushButton#fingerprintDeleteButton[role="neutralAction"] {{
                font-size: 16px;
                font-weight: 700;
                padding: 0;
            }}
            QPushButton#fingerprintDeleteButton[role="neutralAction"]:hover {{
                background: {DANGER};
                color: {WHITE};
            }}
            QPushButton#fingerprintDeleteButton[role="neutralAction"]:pressed {{
                background: {DANGER_HIGHLIGHT};
                color: {WHITE};
            }}
        ''')
        delete_button.clicked.connect(self._request_delete)
        header_layout.addWidget(delete_button)
        return header

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_export(self, fingerprint_export: RelayFingerprintExport) -> None:
        """Update the generic summary for the latest matching export."""
        timestamp = html.escape(fingerprint_export.timestamp.strftime('%Y-%m-%d %H:%M:%S'))
        self._summary_label.setText(f'<span style="color: {TEXT_MUTED};">{timestamp} - </span>'
                                    f'<span style="color: {TEXT_NORMAL};">Exported fingerprint pair</span>')
        self._summary_label.setToolTip('')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _request_print(self, _checked: bool = False) -> None:
        """Forward print intent without exposing fingerprint-derived card state."""
        self.print_requested.emit()

    def _request_delete(self, _checked: bool = False) -> None:
        """Forward deletion intent without exposing fingerprint-derived card state."""
        self.delete_requested.emit()
