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
from functools import partial
from typing import Optional as O, TYPE_CHECKING

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QLabel, QSizePolicy, QVBoxLayout

from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_DIALOG_INPUT,
    CARD_INPUT,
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
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


class OnionServiceDialog(PopoverBase):
    """Floating overlay for resending initial Tor connection data."""

    resend_requested = Signal()

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : 'TransmitterMainWindow',
                 backend      : TransmitterBackend,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create the Relay setup replay overlay."""
        super().__init__(parent,
                         title       = 'Relay Setup',
                         arrow_tip_x = 0)

        # Tie the dialog to one backend session and its setup confirmation.
        self._window                : TransmitterMainWindow = parent
        self._backend               : TransmitterBackend    = backend
        self._closing_after_confirm : bool                  = False
        self._confirmation_timer    : QTimer                = QTimer(self)
        self._confirmation_timer.setSingleShot(True)
        self._confirmation_timer.setInterval(500)
        self._confirmation_timer.timeout.connect(self.accept)

        # Declare controls shared by replay and confirmation callbacks.
        self._address            : QLabel
        self._confirmation_label : QLabel
        self._confirmation_code  : ConfirmationCodeInput
        self._status             : QLabel
        self._resend_button      : PrimaryButton

        self.setMinimumSize(680, 300)
        self._create_content()
        self.set_accent_color(accent_color)

    @property
    def resend_button(self) -> PrimaryButton:
        """Return the control anchoring Relay setup replay prompts."""
        return self._resend_button

    def _create_content(self) -> None:
        """Create the Relay restart guidance, replay action, and confirmation fields."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, self.ARROW_HEIGHT + 22, 26, 24)
        layout.setSpacing(8)

        # Explain that replay is reserved for a restarted Relay Program.
        layout.addWidget(PageHeader('Relay Setup'))

        instructions = QLabel('If the Relay Program was restarted, re-send its initial setup data from the button below.')
        instructions.setObjectName('mutedLabel')
        instructions.setWordWrap(True)
        instructions.setMinimumHeight(instructions.fontMetrics().lineSpacing() * 2)
        instructions.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        layout.addWidget(instructions)

        self._create_address_fields(layout)
        self._create_replay_action(layout)
        self._create_confirmation_fields(layout)
        self._create_close_action(layout)

    def _create_address_fields(self, layout: QVBoxLayout) -> None:
        """Create the reserved address identity rows for Relay setup replay."""
        # Keep the account address available without displaying it in the final dialog.
        address_label = QLabel('Profile TFC Address:')
        address_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        address_label.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; font-weight: 700;')
        address_label.setVisible(False)
        layout.addWidget(address_label)

        self._address = QLabel(self._backend.onion_address)
        self._address.setFont(self._mono_font())
        self._address.setWordWrap(True)
        self._address.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._address.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._address.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; font-weight: 400;')
        self._address.setVisible(False)
        layout.addWidget(self._address)

        layout.addSpacing(4)

    def _create_replay_action(self, layout: QVBoxLayout) -> None:
        """Create the action that requests a fresh Relay setup projection."""
        resend_button = PrimaryButton('Resend Relay Setup Data')
        resend_button.setObjectName('onionOverlayButton')
        resend_button.clicked.connect(self.resend_requested.emit)
        self._resend_button = resend_button
        layout.addWidget(resend_button, alignment=Qt.AlignmentFlag.AlignHCenter)

    def _create_confirmation_fields(self, layout: QVBoxLayout) -> None:
        """Create confirmation controls revealed after a successful replay."""
        # Retain row geometry while confirmation remains unavailable before replay.
        self._confirmation_label = QLabel('Confirmation Code (from Relay)')
        self._confirmation_label.setObjectName('mutedLabel')
        self._confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_label_policy = self._confirmation_label.sizePolicy()
        confirmation_label_policy.setRetainSizeWhenHidden(True)
        self._confirmation_label.setSizePolicy(confirmation_label_policy)
        self._confirmation_label.setVisible(False)
        layout.addWidget(self._confirmation_label)

        self._confirmation_code = ConfirmationCodeInput(object_name='onionOverlayConfirmationCode')
        self._confirmation_code.completed.connect(self._complete)
        confirmation_code_policy = self._confirmation_code.sizePolicy()
        confirmation_code_policy.setRetainSizeWhenHidden(True)
        self._confirmation_code.setSizePolicy(confirmation_code_policy)
        self._confirmation_code.setVisible(False)
        layout.addWidget(self._confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        self._status = QLabel('Ready')
        self._status.setObjectName('onionOverlayStatus')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self._status)

    def _create_close_action(self, layout: QVBoxLayout) -> None:
        """Create the explicit dialog dismissal action."""
        close_button = PrimaryButton('Close')
        close_button.setObjectName('onionOverlayButton')
        close_button.clicked.connect(self.reject)
        layout.addWidget(close_button, alignment=Qt.AlignmentFlag.AlignHCenter)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to the Onion Service overlay."""
        accent, accent_highlight, accent_muted = accent_palette(accent_color)

        # Apply one palette to all dialog controls so replay cannot leave stale colors.
        self.setStyleSheet(f'''
            QWidget {{
                background: transparent;
            }}
            QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#pageSubtitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#mutedLabel {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QLabel#onionOverlayStatus {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QLineEdit {{
                background: transparent;
                border: 1px solid {CARD_INPUT};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            QLineEdit#onionOverlayConfirmationCode {{
                background: {BG_DIALOG_INPUT};
                border: 0;
            }}
            QLineEdit#onionOverlayConfirmationCode:focus {{
                border: 0;
            }}
            QPushButton#onionOverlayButton {{
                background: {DISABLED_BACKGROUND};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QPushButton#onionOverlayButton:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QPushButton#onionOverlayButton:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
        ''')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Backend replay and confirmation                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def resend_relay_setup(self) -> None:
        """Ask for recovery consent during masking or resend Relay setup directly."""
        if self._backend.settings.traffic_masking:
            self._confirm_traffic_masking_recovery()
        else:
            self._send_relay_setup(confirmed_traffic_masking_recovery=False)

    def _send_relay_setup(self, *, confirmed_traffic_masking_recovery: bool) -> None:
        """Resend Relay setup and show the confirmation controls after it succeeds."""
        # Ask the backend to rebuild the complete projection from authoritative state.
        try:
            onion_address = self._backend.resend_initial_relay_setup(
                confirmed_traffic_masking_recovery=confirmed_traffic_masking_recovery)
        except (OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._set_status(str(error))
            return

        # Bind visible state to the address and confirmation issued for this replay.
        self._address.setText(onion_address)
        self._confirmation_timer.stop()
        self._closing_after_confirm = False
        self._confirmation_code.clear()
        self._confirmation_label.setVisible(True)
        self._confirmation_code.setVisible(True)
        self._confirmation_code.setEnabled(True)
        self._confirmation_code.setFocus()
        self._set_status(f'{datetime.now():%H:%M:%S} - Relay setup data sent')

    def _confirm_traffic_masking_recovery(self) -> None:
        """Require explicit recovery consent in a popover anchored to Resend."""
        popover = self._window.open_action_confirmation(
            owner           = self._window,
            anchor          = self.resend_button,
            on_confirmed    = partial(self._send_relay_setup, confirmed_traffic_masking_recovery=True),
            title           = 'Reveal active endpoint use?',
            description     = ('Resending Relay setup data while Traffic Masking is active reveals that this '
                               'endpoint is in use. Only continue if Relay Program had to be restarted '
                               'and needs its setup data again.'),
            confirm_text    = 'Yes',
            arrow_edge      = 'top',
            arrow_alignment = 'center',
            blocked_widget  = self.resend_button,
            on_rejected     = partial(self._set_status, 'Relay setup data was not resent.'),
        )
        confirm_button = popover.confirm_button
        confirm_button.setProperty('role', 'neutralAction')
        confirm_button.setProperty('variant', 'danger')
        style = confirm_button.style()
        style.unpolish(confirm_button)
        style.polish(confirm_button)
        confirm_button.update()

        popover.cancel_button.setFocus()

    def _complete(self, confirmation_code: str) -> None:
        """Validate the displayed code and acknowledge its consumption to Relay."""
        if self._closing_after_confirm:
            return

        # Authenticate the code against the exact pending backend projection.
        try:
            completed = self._backend.complete_relay_setup(confirmation_code)
        except ValueError:
            completed = False
        except (OSError, RuntimeError, SoftError) as error:
            self._set_status(str(error))
            return

        # Keep the whole invalid code selected so it can be replaced atomically.
        if not completed:
            self._set_status('Incorrect confirmation code', TEXT_CAUTION)
            self._confirmation_code.selectAll()
            self._confirmation_code.setFocus()
            return

        # Lock accepted input while the success state remains visible.
        self._closing_after_confirm = True
        self._confirmation_code.setEnabled(False)
        self._set_status('Confirmation Code OK', TEXT_NEW)
        self._confirmation_timer.start()

    def _set_status(self,
                    text  : str,
                    color : str = TEXT_MUTED,
                    ) -> None:
        """Set status text with the requested theme color."""
        self._status.setStyleSheet(status_label_qss(color))
        self._status.setText(text)

    @staticmethod
    def _mono_font() -> QFont:
        """Return the monospace font used for the address field."""
        font = QFont('DejaVu Sans Mono')
        font.setStyleHint(QFont.StyleHint.Monospace)
        return font


class OnionServiceSetupRestart:
    """Starts Onion Service resend/setup from the main menu."""

    def __init__(self) -> None:
        """Create the menu-driven Onion Service setup controller."""
        self._dialog : O[OnionServiceDialog] = None

    @property
    def dialog(self) -> O[OnionServiceDialog]:
        """Return the active restart dialog, if one is open."""
        return self._dialog

    def open(self,
             parent       : 'TransmitterMainWindow',
             backend      : TransmitterBackend,
             accent_color : str,
             ) -> OnionServiceDialog:
        """Create or refresh the Onion Service restart dialog."""
        if self._dialog is None:
            dialog       = OnionServiceDialog(parent, backend, accent_color)
            self._dialog = dialog
            dialog.resend_requested.connect(partial(self._request_resend, parent, dialog, backend))
            dialog.finished.connect(partial(self._clear_dialog, dialog))

            def dismiss_action_prompt(_result: int) -> None:
                """Dismiss a pending replay prompt when its dialog finishes."""
                parent.dismiss_action_authentication_for_owner(dialog)

            dialog.finished.connect(dismiss_action_prompt)
        else:
            dialog = self._dialog
            dialog.set_accent_color(accent_color)

        return dialog

    @staticmethod
    def _request_resend(parent  : 'TransmitterMainWindow',
                        dialog  : OnionServiceDialog,
                        backend : TransmitterBackend,
                        ) -> None:
        """Ask the owning Transmitter window to authenticate each replay request."""
        if backend.settings.auth_resend_relay_setup:
            parent.open_action_authentication(owner            = parent,
                                              anchor           = dialog.resend_button,
                                              on_authenticated = dialog.resend_relay_setup,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'left',
                                              description      = 'Resend Relay setup data.',
                                              blocked_widget   = dialog.resend_button)
            return

        dialog.resend_relay_setup()

    def toggle(self,
               parent       : 'TransmitterMainWindow',
               backend      : TransmitterBackend,
               accent_color : str,
               ) -> O[OnionServiceDialog]:
        """Open the dialog when closed, or reject the active dialog."""
        if self._dialog is None:
            return self.open(parent, backend, accent_color)

        self._dialog.reject()
        return None

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to the open dialog."""
        if self._dialog is not None:
            self._dialog.set_accent_color(accent_color)

    def _clear_dialog(self,
                      dialog  : OnionServiceDialog,
                      _result : int,
                      ) -> None:
        """Release only the exact replay dialog whose completion was reported."""
        if self._dialog is dialog:
            self._dialog = None
