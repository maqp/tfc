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

from datetime import datetime
from typing import Optional as O

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QLabel, QProgressBar, QPushButton, QStackedWidget, QVBoxLayout

from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_0_CANVAS,
    BG_INPUT_FIELD,
    BUTTON_CANVAS,
    CARD_OUTLINE,
    DARK,
    TEXT_MUTED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.fonts import atkinson_mono_qss
from src.gui.common.widgets.chrome import Page, PageHeader, Panel
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend


class RelaySetupStartup:
    """Present the first-run Relay exchange in the startup stack."""

    def __init__(self,
                 stack : QStackedWidget,
                 page  : 'RelaySetupPage',
                 ) -> None:
        """Store the stack and Relay setup page."""
        self._stack : QStackedWidget = stack
        self._page  : RelaySetupPage = page

    def start(self, backend: TransmitterBackend) -> None:
        """Show the Relay setup page and start setup."""
        self._page.set_accent_color(backend.settings.accent_color)
        self._stack.setCurrentWidget(self._page)
        self._page.start_setup(backend)


class RelaySetupPage(Page):
    """Complete the initial transfer of configuration data to Relay."""

    completed = Signal()

    def __init__(self) -> None:
        """Create the Relay setup page."""
        super().__init__()

        # Track the backend exchange and prevent duplicate confirmation delivery.
        self._backend               : O[TransmitterBackend] = None
        self._accent_color          : str                   = ACCENT
        self._closing_after_confirm : bool                  = False

        # Restarting setup retires callbacks for the previous exchange and flash.
        self._confirmation_timer: QTimer = QTimer(self)
        self._confirmation_timer.setSingleShot(True)
        self._confirmation_timer.setInterval(500)
        self._confirmation_timer.timeout.connect(self.completed.emit)
        self._resend_timer: QTimer = QTimer(self)
        self._resend_timer.setSingleShot(True)
        self._resend_timer.setInterval(2000)

        # Declare controls created by the page-construction helpers.
        self._progress          : QProgressBar
        self._confirmation_code : ConfirmationCodeInput
        self._status            : QLabel
        self._resend_button     : QPushButton
        self._resend_status     : QLabel

        self._create_content()
        self._resend_timer.timeout.connect(self._resend_status.clear)
        self.set_accent_color(self._accent_color)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_content(self) -> None:
        """Create the Relay setup progress, confirmation, and resend controls."""
        # Explain which Relay snapshot the short confirmation authenticates.
        header = PageHeader('Relay Setup',
                            'Enter the confirmation code displayed after Relay receives profiles, contacts, and groups.')
        self._page_layout.addWidget(header)

        # Keep the complete setup workflow on one framed surface.
        panel = Panel()
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(18, 18, 18, 18)
        panel_layout.setSpacing(12)

        self._create_progress(panel_layout)
        self._create_confirmation_controls(panel_layout)
        self._create_resend_controls(panel_layout)

        self._page_layout.addWidget(panel)
        self._page_layout.addStretch(1)

    def _create_progress(self, layout: QVBoxLayout) -> None:
        """Create the progress indicator for Relay setup."""
        self._progress = QProgressBar()
        self._progress.setProperty('role', 'onionStatus')
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.setFormat('Not started')
        layout.addWidget(self._progress)

    def _create_confirmation_controls(self, layout: QVBoxLayout) -> None:
        """Create the Relay-provided confirmation input and status row."""
        # Bind the constrained input label to the code shown by Relay.
        confirmation_label = QLabel('Confirmation Code (from Relay)')
        confirmation_label.setObjectName('pageSubtitle')
        confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_label.setStyleSheet('background: transparent;')
        layout.addWidget(confirmation_label)

        self._confirmation_code = ConfirmationCodeInput()
        self._confirmation_code.completed.connect(self._complete)
        layout.addWidget(self._confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Reserve a stable row for backend failures and confirmation feedback.
        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        self._status.setStyleSheet('background: transparent;')
        self._status.setWordWrap(True)
        layout.addWidget(self._status)

    def _create_resend_controls(self, layout: QVBoxLayout) -> None:
        """Create the setup replay action and its temporary timestamp."""
        self._resend_button = QPushButton('Resend Relay Setup Data')
        self._resend_button.setProperty('role', 'neutralAction')
        self._resend_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._resend_button.clicked.connect(self._resend)
        layout.addWidget(self._resend_button, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Retain vertical space while short-lived resend feedback is absent.
        self._resend_status = QLabel('')
        self._resend_status.setTextFormat(Qt.TextFormat.PlainText)
        self._resend_status.setObjectName('mutedLabel')
        self._resend_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._resend_status.setStyleSheet('background: transparent;')
        self._resend_status.setMinimumHeight(self._resend_status.fontMetrics().lineSpacing())
        layout.addWidget(self._resend_status)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to local Relay setup controls."""
        accent, accent_highlight, accent_muted = accent_palette(accent_color)
        self._accent_color = accent

        self._progress.setStyleSheet(self._progress_style(accent))
        self._confirmation_code.setStyleSheet(self._confirmation_style(accent_highlight, accent_muted))
        self._resend_button.setStyleSheet(self._resend_button_style(accent, accent_highlight))

    @staticmethod
    def _progress_style(accent: str) -> str:
        """Return accent-aware Relay setup progress styling."""
        return f'''
            QProgressBar {{
                background: {DARK};
                border: 1px solid {CARD_OUTLINE};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 18px;
                text-align: center;
            }}
            QProgressBar[role="onionStatus"] {{
                background: {BG_0_CANVAS};
                color: {WHITE};
            }}
            QProgressBar::chunk {{
                background: {accent};
                border-radius: 5px;
            }}
        '''

    @staticmethod
    def _confirmation_style(accent_highlight: str, accent_muted: str) -> str:
        """Return Relay confirmation input styling for the active accent."""
        return f'''
            QLineEdit {{
                {atkinson_mono_qss(20, bold=True)}
                background: {BG_INPUT_FIELD};
                border: 1px solid {CARD_OUTLINE};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            QLineEdit:focus {{
                border: 1px solid {accent_highlight};
            }}
            QLineEdit:disabled {{
                background: {BG_0_CANVAS};
                border: 1px solid {CARD_OUTLINE};
                color: {TEXT_MUTED};
            }}
        '''

    @staticmethod
    def _resend_button_style(accent: str, accent_highlight: str) -> str:
        """Return Relay setup resend-button styling for the active accent."""
        return f'''
            QPushButton[role="neutralAction"] {{
                background: {BUTTON_CANVAS};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QPushButton[role="neutralAction"]:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QPushButton[role="neutralAction"]:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
            QPushButton[role="neutralAction"]:disabled {{
                background: {BG_0_CANVAS};
                color: {TEXT_MUTED};
            }}
        '''

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Backend exchange and page transitions               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def start_setup(self, backend: TransmitterBackend) -> None:
        """Send the complete setup data batch to Relay."""
        self._backend = backend
        self._reset_setup_view()

        # Start the backend-owned ordered projection before reporting progress.
        try:
            backend.begin_relay_setup()
        except (OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._status.setText(str(error))
            self._progress.setFormat('Failed')
            return

        self._progress.setValue(80)
        self._progress.setFormat('Waiting for Relay confirmation')

    def _reset_setup_view(self) -> None:
        """Restore the page controls to their pre-transmission state."""
        self._confirmation_timer.stop()
        self._resend_timer.stop()
        self._closing_after_confirm = False
        self._confirmation_code.clear()
        self._confirmation_code.setEnabled(True)
        self._status.clear()
        self._resend_status.clear()
        self._resend_button.setEnabled(True)
        self._progress.setValue(0)
        self._progress.setFormat('Not started')

    def _resend(self) -> None:
        """Rebuild and resend the complete Relay setup data batch."""
        backend = self._backend
        if backend is None:
            self._status.setText('Relay setup has not started.')
            return

        try:
            backend.resend_relay_setup()
        except (OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._status.setText(str(error))
            return

        # Report the fresh pending batch while retaining only the current flash message.
        self._reset_setup_view()
        self._progress.setValue(80)
        self._progress.setFormat('Relay setup resent')
        self._resend_status.setText(f'{datetime.now():%H:%M:%S} Relay setup data resent')
        self._resend_timer.start()

    def _complete(self, confirmation_code: str) -> None:
        """Validate the displayed code and acknowledge its consumption to Relay."""
        if self._closing_after_confirm:
            return

        backend = self._backend
        if backend is None:
            self._status.setText('Relay setup has not started.')
            return

        # Authenticate the code against the exact backend-owned pending snapshot.
        try:
            is_completed = backend.complete_relay_setup(confirmation_code)
        except ValueError:
            is_completed = False
        except (OSError, RuntimeError, SoftError) as error:
            self._status.setText(str(error))
            return

        # Keep the whole invalid code selected so it can be replaced atomically.
        if not is_completed:
            self._status.setText('Incorrect confirmation code')
            self._confirmation_code.selectAll()
            self._confirmation_code.setFocus()
            return

        # Lock accepted input while the success state remains visible.
        self._closing_after_confirm = True
        self._progress.setValue(100)
        self._progress.setFormat('Complete')
        self._confirmation_code.setEnabled(False)
        self._resend_button.setEnabled(False)
        self._status.setText('Confirmation Code OK')
        self._confirmation_timer.start()
