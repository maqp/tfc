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
from typing import cast, Optional as O

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLayoutItem, QSizePolicy, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.gui.common.theme.colors import (
    ACCENT,
    ACCENT_HIGHLIGHT,
    ACCENT_MUTED,
    BG_INPUT_DARK,
    CONTROL_HOVER,
    POPOVER_BACKGROUND,
    TEXT_CAUTION,
    TEXT_MUTED,
    TEXT_NEW,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.fonts import atkinson_mono_qss
from src.gui.common.theme.qss import status_label_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.popover import PopoverBase
from src.gui.common.widgets.resend_countdown import ResendCountdown
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.trust_level_selector import TrustLevelSelector
from src.gui.transmitter.statics import PSK_IMPORT_CLEANUP_WARNING_TEXT, PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS, PSK_TRUST_LEVEL_TOOLTIPS


class ContactPSKImportPopover(PopoverBase):
    """Popover for starting and confirming Receiver-side contact PSK import."""

    resend_requested = Signal(str)
    confirmation_code_entered = Signal(str, str)
    trust_level_saved = Signal(str, object)

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    def __init__(self,
                 parent  : QWidget,
                 address : str,
                 ) -> None:
        """Create the Contact PSK import popover."""
        super().__init__(parent,
                         title       = 'Contact PSK Import',
                         object_name = 'contactPSKImportPopover')
        self._address: str = address

        self._confirmation_code : O[ConfirmationCodeInput] = None
        self._trust_selector    : O[TrustLevelSelector]    = None
        self._trust_save_button : O[ActionButton]          = None
        self._resend_countdown  : O[ResendCountdown]       = None

        self._content_layout : QVBoxLayout
        self._status         : QLabel = QLabel('')

        self._configure_popover()
        self._create_confirmation_content()
        self.finished.connect(self.stop_resending)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _configure_popover(self) -> None:
        """Apply the fixed import-popover size and palette."""

        self.setMinimumWidth(560)
        self.setStyleSheet(f'''
            QWidget#contactPSKImportPopover,
            QWidget#contactPSKImportContent {{
                background: transparent;
            }}
            QWidget#contactPSKImportPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#contactPSKImportPopover QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#contactPSKImportPopover QLabel#mutedLabel,
            QWidget#contactPSKImportPopover QLabel#contactPSKImportStatus {{
                background: transparent;
                color: {TEXT_MUTED};
            }}
            QWidget#contactPSKImportPopover QPushButton {{
                background: {CONTROL_HOVER};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QWidget#contactPSKImportPopover QPushButton:hover {{
                background: {ACCENT};
            }}
            QWidget#contactPSKImportPopover QPushButton:pressed {{
                background: {ACCENT_HIGHLIGHT};
            }}
            QWidget#contactPSKImportPopover QLineEdit#contactPSKImportConfirmationCode {{
                background: {BG_INPUT_DARK};
                border: 0;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {WHITE};
            }}
        ''')

    def _create_confirmation_content(self) -> None:
        """Create Receiver command, status, and confirmation-code controls."""

        # Reserve the arrow area while keeping the import controls compact.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 18, 22, 18)
        layout.setSpacing(10)

        # Group the changing import step inside one transparent content surface.
        content = QWidget()
        content.setObjectName('contactPSKImportContent')
        content_layout = QVBoxLayout(content)

        self._content_layout = content_layout
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(10)

        # Identify the flow and let the user resend the Receiver import request.
        title = QLabel('Contact PSK Import')
        title.setObjectName('pageTitle')
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        content_layout.addWidget(title)

        countdown = ResendCountdown(self, ACCENT)
        self._resend_countdown = countdown
        countdown.resend_requested.connect(self._request_resend)
        content_layout.addWidget(countdown)
        countdown.start()

        # Keep command progress in a stable row so status changes do not shift the form.
        self._status.setObjectName('contactPSKImportStatus')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        content_layout.addWidget(self._status)

        # Collect the short code displayed by Receiver for this contact import.
        confirmation_label = QLabel('Confirmation Code (from Receiver)')
        confirmation_label.setObjectName('mutedLabel')
        confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        content_layout.addWidget(confirmation_label)

        confirmation_code = ConfirmationCodeInput(object_name    = 'contactPSKImportConfirmationCode',
                                                  emit_on_return = False)
        self._confirmation_code = confirmation_code
        confirmation_code.setStyleSheet(f'''
            QLineEdit#contactPSKImportConfirmationCode {{
                {atkinson_mono_qss(20, bold=True)}
                background: {BG_INPUT_DARK};
                border: 0;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {WHITE};
            }}
        ''')
        confirmation_code.completed.connect(self._confirmation_code_completed)
        content_layout.addWidget(confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        layout.addWidget(content)

    @property
    def address(self) -> str:
        """Return the contact address this popover confirms."""
        return self._address

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Import confirmation and trust selection               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_sent_timestamp(self, timestamp: datetime) -> None:
        """Show the timestamp of the latest queued Receiver import command."""
        self.set_status(f'{timestamp:%H:%M:%S} - Sent "Start PSK Import" command to Receiver')

    def set_status(self,
                   message : str,
                   color   : str = TEXT_MUTED,
                   ) -> None:
        """Set status text and color."""
        self._status.setStyleSheet(status_label_qss(color))
        self._status.setText(message)
        self._status.setVisible(bool(message))

    def set_success(self) -> None:
        """Show successful import confirmation."""
        self.stop_resending()
        if self._confirmation_code is not None:
            self._confirmation_code.setEnabled(False)
        self.set_status('Contact PSK Import OK', TEXT_NEW)

    def show_psk_trust_level(self, contact: ContactDisplay) -> None:
        """Replace the import confirmation view with the PSK trust-level selector."""

        # Replace the completed import step without creating a second popover.
        self.setWindowTitle('PSK Trust Level')
        self._clear_content_layout()
        self._content_layout.setSpacing(8)

        # Identify the authentication step above the selectable trust levels.
        title = QLabel('PSK Trust Level')
        title.setObjectName('pageTitle')
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._content_layout.addWidget(title)

        # Start from the backend-confirmed contact state and allow only PSK levels.
        trust_selector = TrustLevelSelector(contact.trust_level,
                                            PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS,
                                            label_prefix     = '',
                                            tooltip_by_level = PSK_TRUST_LEVEL_TOOLTIPS,
                                            center_summary   = True,
                                            tooltip_parent   = self)
        self._trust_selector = trust_selector
        trust_selector.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._content_layout.addWidget(trust_selector)

        # Reuse the status row for authentication and persistence feedback.
        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('contactPSKImportStatus')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)
        self._status.setVisible(False)
        self._content_layout.addWidget(self._status)

        # Submit the selected trust level through the owning verification workflow.
        save_button = ActionButton('Save')
        self._trust_save_button = save_button
        save_button.clicked.connect(self._emit_trust_level_saved)
        self._content_layout.addWidget(save_button, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Recalculate the popover bounds for the shorter trust-selection step.
        self.adjustSize()
        self.updateGeometry()

    def focus_confirmation_code(self) -> None:
        """Focus and select the confirmation-code input."""
        if self._confirmation_code is not None:
            self._confirmation_code.setFocus()
            self._confirmation_code.selectAll()

    @property
    def trust_save_button(self) -> O[ActionButton]:
        """Return the control that anchors imported-PSK trust authentication."""
        return self._trust_save_button

    def _request_resend(self) -> None:
        """Request another Receiver-side PSK import command for this contact."""
        if self._confirmation_code is None or not self._confirmation_code.isEnabled():
            return
        self.resend_requested.emit(self._address)

    def stop_resending(self) -> None:
        """Stop automatic import requests when the operation ends."""
        if self._resend_countdown is not None:
            self._resend_countdown.stop()

    def _confirmation_code_completed(self, text: str) -> None:
        """Emit the code once both characters are present."""
        self.confirmation_code_entered.emit(self._address, text)

    def _emit_trust_level_saved(self) -> None:
        """Emit the selected PSK trust level."""
        if self._trust_selector is not None:
            self.trust_level_saved.emit(self._address, self._trust_selector.trust_level)

    def _clear_content_layout(self) -> None:
        """Remove the current popover contents."""
        self.stop_resending()
        self._confirmation_code = None
        self._trust_selector    = None
        self._trust_save_button = None
        self._resend_countdown  = None
        # This layout contains only the widgets created by the two import steps.
        while self._content_layout.count():
            item   = cast(QLayoutItem, self._content_layout.takeAt(0))
            widget = cast(QWidget, item.widget())
            widget.hide()
            widget.deleteLater()


class PSKImportCleanupWarningPopover(PopoverBase):
    """Warning shown after Receiver-side contact PSK import confirmation."""
    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND
    POPOVER_WIDTH     = 560

    def __init__(self, parent: QWidget) -> None:
        """Create the post-import removable media warning popover."""
        super().__init__(parent,
                         title       = 'PSK Import Warning',
                         object_name = 'pskImportCleanupWarningPopover')

        self._configure_popover()
        self._create_content()

    def _configure_popover(self) -> None:
        """Apply the cleanup warning size and palette."""
        self.setMinimumWidth(360)
        self.setStyleSheet(f'''
            QWidget#pskImportCleanupWarningPopover,
            QWidget#pskImportCleanupWarningContent {{
                background: transparent;
            }}
            QWidget#pskImportCleanupWarningPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#pskImportCleanupWarningPopover QLabel#pskImportCleanupWarningText {{
                background: transparent;
                color: {TEXT_CAUTION};
                font-weight: 700;
            }}
            QWidget#pskImportCleanupWarningPopover QPushButton#pskImportCleanupWarningClose {{
                background: {CONTROL_HOVER};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QWidget#pskImportCleanupWarningPopover QPushButton#pskImportCleanupWarningClose:hover {{
                background: {ACCENT};
            }}
            QWidget#pskImportCleanupWarningPopover QPushButton#pskImportCleanupWarningClose:pressed {{
                background: {ACCENT_HIGHLIGHT};
            }}
        ''')

    def _create_content(self) -> None:
        """Create the close action and removable-media warning."""

        # Reserve the arrow area around one compact warning surface.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 14, 22, 18)
        layout.setSpacing(8)

        # Place the warning beside its vertically centered acknowledgment action.
        content = QWidget()
        content.setObjectName('pskImportCleanupWarningContent')
        content_layout = QHBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(10)

        warning = QLabel(PSK_IMPORT_CLEANUP_WARNING_TEXT)
        warning.setObjectName('pskImportCleanupWarningText')
        warning.setWordWrap(True)
        warning.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        content_layout.addWidget(warning, stretch=1)

        # Let the user acknowledge the warning after destroying the transfer medium.
        close_button = ActionButton('Close')
        close_button.setObjectName('pskImportCleanupWarningClose')
        close_button.clicked.connect(self.close)
        content_layout.addWidget(close_button, alignment=Qt.AlignmentFlag.AlignVCenter)

        layout.addWidget(content)
