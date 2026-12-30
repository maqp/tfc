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
from random import SystemRandom
from typing import Optional as O

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QGridLayout, QHBoxLayout, QLabel, QSizePolicy, QSlider, QVBoxLayout, QWidget

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.exceptions import ValidationError
from src.gui.common.theme.colors import BG_2_RAISED, CARD_OUTLINE, contrast_color, TEXT_NORMAL
from src.gui.common.theme.fonts import atkinson_mono_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Page, PageHeader, Panel
from src.gui.common.widgets.confirmation import ConfirmationCodeLabel
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import CONTACT_ONLINE_COLOR, LOCAL_KEY_CHECKSUM_ERROR, LOCAL_KEY_CLIPBOARD_ERROR, STATUS_STYLE, WARNING_STATUS_STYLE
from src.gui.receiver.local_key_setup.local_key_input import LocalKeyChunkInput
from src.gui.transmitter.statics import SECURE_NUMPAD_BUTTON_SCALE, SECURE_NUMPAD_FONT_SIZE


LOCAL_KEY_SETUP_INSTRUCTIONS = (
    'Adjust Contrast Slider and Enter Protection Key with the Secure Numpad or with your keyboard.'
)


class LocalKeySetupPage(Page):
    """Receiver-side Local Key Setup page."""

    completed = Signal()
    cancelled = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the Receiver local-key input page."""
        super().__init__()

        # Track the active import so pending ciphertext is discarded only once.
        self._backend      : O[ReceiverBackend] = None
        self._allow_cancel : bool               = False
        self._completed    : bool               = False
        self._discarded    : bool               = False

        self._imported_lkpk_hash: O[LKPKHash] = None

        self._completion_timer = QTimer(self)
        self._completion_timer.setInterval(100)
        self._completion_timer.timeout.connect(self._poll_completion)

        self.setMinimumWidth(1066)
        header = QWidget()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)
        header_layout.addWidget(PageHeader('Local Key Setup', LOCAL_KEY_SETUP_INSTRUCTIONS), stretch=1)

        self._cancel_button = ActionButton('Cancel')
        self._cancel_button.setFixedHeight(34)
        self._cancel_button.setStyleSheet('min-height: 34px; max-height: 34px; padding: 0px 14px;')
        self._cancel_button.clicked.connect(self._cancel)
        self._cancel_button.setVisible(False)
        header_layout.addWidget(self._cancel_button, alignment=Qt.AlignmentFlag.AlignTop)
        self._page_layout.addWidget(header)

        # Keep both card outlines aligned while the keypad remains at the top.
        exchange_layout = QHBoxLayout()
        exchange_layout.setSpacing(12)

        controls_panel = Panel()
        controls_panel.setObjectName('localKeyControlsCard')
        controls_layout = QVBoxLayout(controls_panel)
        controls_layout.setContentsMargins(18, 18, 18, 18)
        controls_layout.setSpacing(14)

        key_panel = Panel()
        key_panel.setObjectName('localKeyProtectionCard')
        key_layout = QVBoxLayout(key_panel)
        key_layout.setContentsMargins(18, 18, 18, 18)
        key_layout.setSpacing(14)
        exchange_layout.addWidget(controls_panel, stretch=1)
        exchange_layout.addWidget(key_panel)

        self._key_slider_panel = QWidget()
        self._key_slider_panel.setProperty('role', 'panelFill')
        self._key_slider_panel.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        key_slider_layout = QVBoxLayout(self._key_slider_panel)
        key_slider_layout.setContentsMargins(0, 0, 0, 0)
        key_slider_layout.setSpacing(0)

        self._key_input = LocalKeyChunkInput()
        self._key_input.setFixedHeight(self._key_input.sizeHint().height())
        self._key_input.completed.connect(self._complete)
        self._key_input.full_key_paste_requested.connect(self._paste_local_key)
        key_slider_layout.addWidget(self._key_input, alignment=Qt.AlignmentFlag.AlignHCenter)

        self._contrast_slider_row = QWidget()
        self._contrast_slider_row.setProperty('role', 'panelFill')
        self._contrast_slider_row.setFixedHeight(38)
        contrast_slider_layout = QVBoxLayout(self._contrast_slider_row)
        contrast_slider_layout.setContentsMargins(0, 14, 0, 0)
        contrast_slider_layout.setSpacing(0)
        self._contrast_slider = QSlider(Qt.Orientation.Horizontal)
        self._contrast_slider.setProperty('role', 'trustLevel')
        self._contrast_slider.setFixedHeight(24)
        self._contrast_slider.setRange(0, 100)
        self._contrast_slider.setValue(0)
        self._contrast_slider.valueChanged.connect(self._contrast_changed)
        contrast_slider_layout.addWidget(self._contrast_slider)
        key_slider_layout.addWidget(self._contrast_slider_row)
        key_layout.addWidget(self._key_slider_panel)

        self._digit_buttons    : list[ActionButton] = []
        self._backspace_button : ActionButton

        self._keypad = QWidget()
        self._keypad.setProperty('role', 'panelFill')
        self._create_numeric_keypad()
        self._key_input.digit_entered.connect(self._shuffle_keypad)
        self._contrast_changed(self._contrast_slider.value())
        controls_layout.addWidget(self._keypad, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Reveal the confirmation code only after authenticated local-key material installs successfully.
        self._success_panel = QWidget()
        self._success_panel.setProperty('role', 'panelFill')
        success_layout = QVBoxLayout(self._success_panel)
        success_layout.setContentsMargins(0, 0, 0, 14)
        success_layout.setSpacing(14)

        self._success_label = QLabel('Local Key Protection Key entered successfully')
        self._success_label.setObjectName('pageTitle')
        self._success_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._success_label.setWordWrap(True)
        self._success_label.setStyleSheet(f'background: transparent; color: {CONTACT_ONLINE_COLOR};')
        success_layout.addWidget(self._success_label)

        self._confirmation_label = QLabel('Confirmation Code (to Transmitter)')
        self._confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._confirmation_label.setWordWrap(True)
        self._confirmation_label.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; font-weight: 700;')
        success_layout.addWidget(self._confirmation_label)

        self._confirmation_code = ConfirmationCodeLabel()
        success_layout.addWidget(self._confirmation_code)

        self._success_panel.setVisible(False)
        controls_layout.addWidget(self._success_panel)

        # Keep validation feedback beside the credential fields.
        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        self._status.setStyleSheet(STATUS_STYLE)
        controls_layout.addWidget(self._status)
        controls_layout.addStretch(1)

        self._page_layout.addLayout(exchange_layout)
        self._page_layout.addStretch(1)

    def _create_numeric_keypad(self) -> None:
        """Label the secure keypad and place ten digits with a fixed backspace."""
        keypad_layout = QVBoxLayout(self._keypad)
        keypad_layout.setContentsMargins(0, 0, 0, 0)
        keypad_layout.setSpacing(6)

        heading = QLabel('Secure Numpad')
        heading.setAlignment(Qt.AlignmentFlag.AlignCenter)
        heading.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; font-weight: 700;')
        keypad_layout.addWidget(heading)

        layout = QGridLayout()
        layout.setSpacing(8)
        keypad_layout.addLayout(layout)

        button_width  = round(64 * SECURE_NUMPAD_BUTTON_SCALE)
        button_height = round(36 * SECURE_NUMPAD_BUTTON_SCALE)

        for index in range(10):
            button = ActionButton('')
            button.setFixedSize(button_width, button_height)
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            button.clicked.connect(partial(self._enter_keypad_digit, button))

            row    = index // 3 if index < 9 else 3
            column = index % 3 if index < 9 else 1
            layout.addWidget(button, row, column)
            self._digit_buttons.append(button)

        self._backspace_button = ActionButton('⌫')
        self._backspace_button.setAccessibleName('Backspace')
        self._backspace_button.setFixedSize(button_width, button_height)
        self._backspace_button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._backspace_button.clicked.connect(self._key_input.backspace)
        layout.addWidget(self._backspace_button, 3, 2)
        self._shuffle_keypad()

    def _shuffle_keypad(self) -> None:
        """Randomize digit labels while leaving backspace in its fixed position."""
        digits = list('0123456789')

        # Use kernel CSPRNG to shuffle the keypad
        rng = SystemRandom()
        rng.shuffle(digits)

        for button, digit in zip(self._digit_buttons, digits):
            button.setText(digit)

    def _enter_keypad_digit(self, button: ActionButton) -> None:
        """Type the digit currently displayed by an on-screen button."""
        self._key_input.enter_digit(button.text())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _contrast_changed(self, value: int) -> None:
        """Match input and keypad contrast without hover or press highlighting."""
        self._key_input.set_contrast(value)
        color = contrast_color(value, BG_2_RAISED)

        # QSS sizes exclude the one-pixel border on each side.
        button_height = round(36 * SECURE_NUMPAD_BUTTON_SCALE)
        font_style    = atkinson_mono_qss(SECURE_NUMPAD_FONT_SIZE, bold=True)
        self._keypad.setStyleSheet(
            'QPushButton, QPushButton:hover, QPushButton:pressed, QPushButton:focus, QPushButton:disabled {'
            f' background: {BG_2_RAISED}; color: {color}; border: 1px solid {CARD_OUTLINE};'
            f' min-height: {button_height - 2}px; max-height: {button_height - 2}px;'
            f' {font_style} border-radius: 6px; padding: 0px; }}')

    def _paste_local_key(self, clipboard_text: str) -> None:
        """Validate and import a full LKPK pasted into any editable field."""
        QApplication.clipboard().clear()
        key_digits = ''.join(clipboard_text.split())
        if not self._valid_clipboard_local_key(key_digits):
            self._set_status(LOCAL_KEY_CLIPBOARD_ERROR, warning=True)
            self._key_input.focus_first_empty()
            return

        self._set_status('')
        self._key_input.set_key_text(key_digits)

    @staticmethod
    def _valid_clipboard_local_key(key_text: str) -> bool:
        """Return True when pasted clipboard text is a validly encoded LKPK."""
        try:
            LocalKeyProtectionKey.from_base10(key_text)
        except (ValueError, ValidationError):
            return False

        return True

    def _set_status(self, text: str, *, warning: bool = False) -> None:
        """Set status text with normal or warning coloring."""
        self._status.setStyleSheet(WARNING_STATUS_STYLE if warning else STATUS_STYLE)
        self._status.setText(text)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def start_setup(self,
                    backend      : ReceiverBackend,
                    *,
                    allow_cancel : bool = False,
                    ) -> None:
        """Begin rendering a pending local-key setup packet."""
        self._backend      = backend
        self._allow_cancel = allow_cancel
        self._completed    = False
        self._discarded    = False

        self._imported_lkpk_hash = None
        backend.has_local_key_setup_completion(None)

        # Reset all sensitive entry and result widgets before accepting a new datagram.
        self._key_input.reset()
        self._keypad.setEnabled(True)
        self._keypad.setVisible(True)
        self._shuffle_keypad()
        self._contrast_slider.setEnabled(True)
        self._contrast_slider_row.setVisible(True)
        self._contrast_slider.setValue(0)
        self._key_input.set_contrast(0)
        self._success_panel.setVisible(False)
        self._confirmation_code.clear()
        self._set_status('')
        self._cancel_button.setEnabled(True)
        self._cancel_button.setVisible(allow_cancel)
        self._key_input.set_full_key_paste_enabled(bool(backend.settings.local_testing_mode or backend.settings.qubes))
        self._key_input.focus_first_empty()
        self._completion_timer.start()

    def _complete(self, key_text: str) -> None:
        """Import the local key when all chunks have been entered."""
        if self._completed:
            return

        # Prefer any newer ciphertext before attempting the entered LKPK against stale setup data.
        try:
            if self._backend is None:
                raise RuntimeError('Receiver backend is not ready.')
            if self._backend.cache_newer_pending_local_key_datagram():
                self._restart_for_new_local_key(self._backend)
                return
            confirmation_code  = self._backend.import_local_key(key_text)
            imported_lkpk_hash = self._backend.local_key_db.lkpk_hash
        except ValueError as error:
            message = str(error)
            self._set_status(message, warning=message == LOCAL_KEY_CHECKSUM_ERROR)
            self._key_input.focus_first_empty()
            return
        except RuntimeError as error:
            self._set_status(str(error))
            self._key_input.focus_first_empty()
            return

        # Freeze accepted input and reveal the code that authenticates the Transmitter-side exchange.
        self._completed          = True
        self._imported_lkpk_hash = imported_lkpk_hash

        self._key_input.mark_valid()
        self._keypad.setEnabled(False)
        self._keypad.setVisible(False)
        self._contrast_slider.setValue(0)
        self._key_input.set_contrast(0)
        self._contrast_slider.setEnabled(False)
        self._contrast_slider_row.setVisible(False)
        self._set_status('')
        self._confirmation_code.setText(confirmation_code)
        self._success_panel.setVisible(True)
        self._cancel_button.setEnabled(False)

    def _cancel(self) -> None:
        """Cancel a replacement local-key setup."""
        if not self._allow_cancel:
            return

        self.abort()
        self.cancelled.emit()

    def abort(self) -> None:
        """Discard pending local-key ciphertexts when setup ends before import."""
        self._completion_timer.stop()
        self._discard_if_incomplete()
        self._backend            = None
        self._imported_lkpk_hash = None

    def _discard_if_incomplete(self) -> None:
        """Discard the pending ciphertext once if the setup was not completed."""
        if self._backend is None or self._completed or self._discarded:
            return

        self._backend.discard_pending_local_key_datagrams()
        self._discarded = True

    def complete_from_transmitter(self) -> None:
        """Leave only after Transmitter confirms the key imported by this attempt."""
        if self._backend is None:
            return

        # A new candidate supersedes even a matching completion for the previous import.
        if self._backend.cache_newer_pending_local_key_datagram():
            self._restart_for_new_local_key(self._backend)
            return

        if not self._completed or self._imported_lkpk_hash is None:
            return

        if not self._backend.has_local_key_setup_completion(self._imported_lkpk_hash):
            return

        self._completion_timer.stop()
        self._backend            = None
        self._imported_lkpk_hash = None
        self.completed.emit()

    def _poll_completion(self) -> None:
        """Close on matching completion or restart when a newer local key arrives."""
        self.complete_from_transmitter()

    def _restart_for_new_local_key(self, backend: ReceiverBackend) -> None:
        """Abandon current input and show the newest pending local key."""
        self.start_setup(backend, allow_cancel=self._allow_cancel)
        self._set_status('New local key received from Transmitter')
