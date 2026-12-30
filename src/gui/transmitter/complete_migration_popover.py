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

from collections.abc import Callable
from datetime import datetime

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import (
    accent_palette,
    BG_DIALOG_INPUT,
    DISABLED_BACKGROUND,
    POPOVER_BACKGROUND,
    TEXT_CAUTION,
    TEXT_DISABLED,
    TEXT_MUTED,
    TEXT_NEW,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.qss import status_label_qss
from src.gui.common.widgets.buttons import PrimaryButton
from src.gui.common.widgets.chrome import PageHeader
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.popover import PopoverBase
from src.gui.common.widgets.resend_countdown import ResendCountdown


class CompleteMigrationPopover(PopoverBase):
    """Confirm one stage of a contact migration using the named program's code."""
    confirmation_accepted = Signal()

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    def __init__(self,
                 parent             : QWidget,
                 resend_request     : Callable[[], None],
                 complete_migration : Callable[[str], bool],
                 nick               : str,
                 new_profile        : OnionPublicKeyProfile,
                 accent_color       : str,
                 *,
                 from_receiver      : bool = False,
                 ) -> None:
        """Create scoped resend and confirmation controls matching Relay setup."""
        title = f'Complete Migration for {nick}'
        super().__init__(parent, title=title, arrow_tip_x=0)
        self._resend_request     = resend_request
        self._complete_migration = complete_migration
        self._from_receiver      = from_receiver

        self._closing_after_confirm = False
        self._confirmation_timer    = QTimer(self)
        self._confirmation_timer.setSingleShot(True)
        self._confirmation_timer.setInterval(500)
        self._confirmation_timer.timeout.connect(self.accept)
        self.accepted.connect(self.confirmation_accepted.emit)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, self.ARROW_HEIGHT + 22, 26, 24)
        layout.setSpacing(8)
        layout.addWidget(PageHeader(title))

        if from_receiver:
            instruction_text = (f'Enter the confirmation code from Receiver Program\n'
                                f'to complete migration of {nick} to profile U:{new_profile.short_address}')
        else:
            instruction_text = (f"Enter the confirmation code from {nick}'s Migration Response\n"
                                f'to complete migration of contact to profile U:{new_profile.short_address}')
        instructions = QLabel(instruction_text)
        instructions.setTextFormat(Qt.TextFormat.PlainText)
        instructions.setObjectName('mutedLabel')
        instructions.setWordWrap(False)
        instructions.setMinimumHeight(instructions.fontMetrics().lineSpacing() * 2)
        instructions.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        layout.addWidget(instructions)
        layout.addSpacing(4)

        confirmation_label = QLabel('Confirmation Code (from Receiver)' if from_receiver
                                    else 'Confirmation Code (from Relay)')
        confirmation_label.setObjectName('mutedLabel')
        confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(confirmation_label)

        self._confirmation_code = ConfirmationCodeInput(width            = 96,
                                                        object_name      = 'migrationOverlayConfirmationCode',
                                                        placeholder_text = 'fff',
                                                        code_length      = ConfirmationCodeMigration.HEX_LENGTH)
        self._confirmation_code.completed.connect(self._complete)
        layout.addWidget(self._confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        self._receiver_delivery_countdown = ResendCountdown(self, accent_color)
        self._receiver_delivery_countdown.resend_requested.connect(self._resend)
        self.finished.connect(self._receiver_delivery_countdown.stop)
        layout.addWidget(self._receiver_delivery_countdown)

        self._status = QLabel('Ready')
        self._status.setObjectName('migrationOverlayStatus')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self._status)

        close_button = PrimaryButton('Close')
        close_button.setObjectName('migrationOverlayButton')
        close_button.clicked.connect(self.reject)

        self._resend_button = PrimaryButton('Resend Migration Command' if from_receiver else 'Resend Migration Request')
        self._resend_button.setObjectName('migrationOverlayButton')
        self._resend_button.clicked.connect(self._resend)

        buttons = QHBoxLayout()
        buttons.addStretch()
        buttons.addWidget(close_button)
        buttons.addWidget(self._resend_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        self._resend_button.setVisible(not from_receiver)
        self._resend_button.setEnabled(not from_receiver)
        self.set_accent_color(accent_color)
        if from_receiver:
            self._receiver_delivery_countdown.start()

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the Relay setup palette to the migration confirmation controls."""
        accent, accent_highlight, accent_muted = accent_palette(accent_color)
        self._receiver_delivery_countdown.set_accent_color(accent_color)
        self.setStyleSheet(f'''
            QWidget {{
                background: transparent;
            }}
            QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#mutedLabel, QLabel#migrationOverlayStatus {{
                color: {TEXT_DISABLED};
            }}
            QLineEdit#migrationOverlayConfirmationCode {{
                background: {BG_DIALOG_INPUT};
                border: 0;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            QLineEdit#migrationOverlayConfirmationCode:focus {{
                border: 0;
            }}
            QPushButton#migrationOverlayButton {{
                background: {DISABLED_BACKGROUND};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QPushButton#migrationOverlayButton:hover {{
                background: {accent};
            }}
            QPushButton#migrationOverlayButton:pressed {{
                background: {accent_highlight};
            }}
        ''')

    def _resend(self) -> None:
        """Resend this stage's migration data and retain its confirmation code."""
        if self._closing_after_confirm or not self.isEnabled():
            return
        try:
            self._resend_request()
        except (OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._set_status(str(error), TEXT_CAUTION)
            return
        self._set_status(f'{datetime.now():%H:%M:%S} - Migration data sent')
        if not self._from_receiver:
            self._confirmation_code.setFocus()

    def _complete(self, confirmation_code: str) -> None:
        """Ask the backend to verify the code and complete the scoped migration."""
        if self._closing_after_confirm:
            return
        try:
            completed = self._complete_migration(confirmation_code)
        except ValueError:
            completed = False
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            self._set_status(str(error), TEXT_CAUTION)
            return
        if not completed:
            self._set_status('Incorrect confirmation code', TEXT_CAUTION)
            self._confirmation_code.selectAll()
            self._confirmation_code.setFocus()
            return

        self._closing_after_confirm = True
        self._receiver_delivery_countdown.stop()
        self._confirmation_code.setEnabled(False)
        self._resend_button.setEnabled(False)
        self._set_status('Confirmation Code OK', TEXT_NEW)
        self._confirmation_timer.start()

    def _set_status(self,
                    text  : str,
                    color : str = TEXT_MUTED,
                    ) -> None:
        """Show migration feedback with the shared status-label styling."""
        self._status.setStyleSheet(status_label_qss(color))
        self._status.setText(text)
