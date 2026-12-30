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
from typing import cast, Optional as O

from PySide6.QtCore import QMimeData, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPalette, QResizeEvent
from PySide6.QtWidgets import QApplication, QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QSlider, QVBoxLayout, QWidget

from src.common.exceptions import SoftError
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    contrast_color,
    grayscale_contrast_color,
    LOCAL_KEY_GUIDE_COLOR,
    LOCAL_KEY_SEPARATOR_COLOR,
    TEXT_CAUTION,
    TEXT_MUTED,
    TEXT_NEW,
    TEXT_NORMAL,
)
from src.gui.common.theme.fonts import atkinson_mono_font, ATKINSON_MONO_QSS
from src.gui.common.theme.qss import status_label_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Page, Panel
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.resend_countdown import ResendCountdown
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.common import configure_round_help_button, saved_gui_accent_color
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_LOCAL_KEY_PAGE
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.statics import (
    LOCAL_KEY_CHUNK_BOX_WIDTH,
    LOCAL_KEY_CHUNK_LETTERS,
    LOCAL_KEY_CHUNK_SIZE,
    LOCAL_KEY_DISPLAY_BACKGROUND_GRAY,
    LOCAL_KEY_PLACEHOLDER,
    LOCAL_KEY_SETUP_INFO,
)


class LocalKeyChunkDisplay(QWidget):
    """Display the local key protection key as labeled three-character chunks."""

    def __init__(self) -> None:
        """Create the chunk display."""
        super().__init__()
        self._chunk_labels   : list[QLabel] = []
        self._contrast_value : int          = 0

        # Match the key field to its enclosing security panel.
        self.setProperty('role', 'panelFill')

        # Align each guide letter directly above its three-character key chunk.
        layout = QGridLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setHorizontalSpacing(6)
        layout.setVerticalSpacing(6)

        guide_font = atkinson_mono_font(10, bold=True)
        chunk_font = atkinson_mono_font(16, bold=True)

        # Keep three rows of ten chunk positions aligned with Receiver's input.
        for index, letter in enumerate(LOCAL_KEY_CHUNK_LETTERS):
            row    = (index // 10) * 2
            column = index % 10
            if column >= 5:
                column += 1

            # Show the transfer guide above the key position it identifies.
            guide_label = QLabel(letter)
            guide_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            guide_label.setFont(guide_font)
            guide_label.setStyleSheet(f'background: transparent; color: {LOCAL_KEY_GUIDE_COLOR}; {ATKINSON_MONO_QSS} '
                                      'font-size: 10pt; font-weight: 700;')
            layout.addWidget(guide_label, row, column)

            # Keep each key chunk selectable without surrendering contrast control to the OS.
            chunk_label = QLabel('---')
            chunk_label.setTextFormat(Qt.TextFormat.PlainText)
            chunk_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            chunk_label.setFixedWidth(LOCAL_KEY_CHUNK_BOX_WIDTH)
            chunk_label.setFixedHeight(48)
            chunk_label.setFont(chunk_font)
            chunk_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self._apply_chunk_style(chunk_label)
            layout.addWidget(chunk_label, row + 1, column)
            self._chunk_labels.append(chunk_label)

        # Match Receiver's center guide and leave six pixels clear on each side.
        layout.setColumnMinimumWidth(5, 1)

        separator = QFrame()
        separator.setObjectName('localKeyGridSeparator')
        separator.setFixedWidth(1)
        separator.setStyleSheet(f'background: {LOCAL_KEY_SEPARATOR_COLOR};')
        layout.addWidget(separator, 0, 5, 6, 1, Qt.AlignmentFlag.AlignHCenter)

    def set_key(self, key: str) -> None:
        """Render the key with one three-character chunk below each guide letter."""
        # Remove transport spacing before rebuilding the fixed-width chunk sequence.
        key_digits = key.replace(' ', '')
        chunks     = [key_digits[index:index + LOCAL_KEY_CHUNK_SIZE]
                      for index in range(0, len(key_digits), LOCAL_KEY_CHUNK_SIZE)]

        # Replace absent chunks with placeholders so stale key material cannot remain visible.
        for index, label in enumerate(self._chunk_labels):
            label.setText(chunks[index] if index < len(chunks) else '---')

    def clear(self) -> None:
        """Clear visible key material."""
        # Replace every secret-bearing label so no partially stale key remains visible.
        for label in self._chunk_labels:
            label.setText('---')

    def set_contrast(self, slider_value: int) -> None:
        """Adjust visible and selected key-character contrast."""
        # Clamp the UI value before deriving both normal and selection colors.
        self._contrast_value = min(max(slider_value, 0), 100)

        for label in self._chunk_labels:
            self._apply_chunk_style(label)

    def _chunk_style_sheet(self) -> str:
        """Return key chunk styling that does not reveal more on selection."""
        # Derive selected-text contrast from the same deliberate reveal level as normal text.
        selection_color = contrast_color(self._contrast_value, ACCENT)
        text_color      = grayscale_contrast_color(self._contrast_value, LOCAL_KEY_DISPLAY_BACKGROUND_GRAY)
        return (f'background: transparent; color: {text_color}; '
                f'selection-background-color: {ACCENT}; selection-color: {selection_color}; '
                f'{ATKINSON_MONO_QSS} font-size: 16pt; font-weight: 700;')

    def _apply_chunk_style(self, label: QLabel) -> None:
        """Apply selectable-label colors without falling back to OS accent."""
        # Keep copied-key selection legible without changing the underlying text.
        selection_color = contrast_color(self._contrast_value, ACCENT)
        palette = label.palette()
        palette.setColor(QPalette.ColorRole.Highlight, QColor(ACCENT))
        palette.setColor(QPalette.ColorRole.HighlightedText, QColor(selection_color))

        # Apply both palette and stylesheet colors to cover native and styled selections.
        label.setPalette(palette)
        label.setStyleSheet(self._chunk_style_sheet())


class LocalKeyPage(Page):
    """Local key exchange page."""

    completed = Signal()
    cancelled = Signal()

    def __init__(self) -> None:
        """Create the local key exchange page."""
        super().__init__()

        # Track the active backend session and secret-bearing GUI state.
        self._backend                : O[TransmitterBackend]     = None
        self._allow_cancel           : bool                      = False
        self._help_popover           : O[TransmitterHelpPopover] = None
        self._closing_after_confirm  : bool                      = False
        self._confirmation_code_text : str                       = ''
        self._accent_color           : str                       = saved_gui_accent_color()
        self._confirmation_timer     : QTimer                    = QTimer(self)
        self._confirmation_timer.setSingleShot(True)
        self._confirmation_timer.setInterval(500)
        self._confirmation_timer.timeout.connect(self._finish_local_key_exchange)

        self._local_key_protection_key_text : str          = ''
        self._copied_lkpk                   : O[QMimeData] = None

        # Declare controls initialized by the page-construction helpers below.
        self._setup_instructions : QLabel
        self._help_button        : QPushButton
        self._key_display        : LocalKeyChunkDisplay
        self._contrast_slider    : QSlider
        self._confirmation_code  : ConfirmationCodeInput
        self._status             : QLabel
        self._cancel_button      : ActionButton
        self._copy_lkpk_button   : ActionButton
        self._resend_button      : ActionButton

        self._receiver_delivery_countdown: ResendCountdown

        # Build the fixed page before any backend exchange can be attached.
        self._create_header()
        self._create_exchange_panel()
        self._page_layout.addStretch(1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_header(self) -> None:
        """Create local-key guidance and contextual help controls."""
        # Keep the title and transfer instructions beside the help action.
        header = QWidget()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        # Stack durable page identity above mode-specific transfer guidance.
        header_text = QWidget()
        header_text_layout = QVBoxLayout(header_text)
        header_text_layout.setContentsMargins(0, 0, 0, 0)
        header_text_layout.setSpacing(4)

        title_label = QLabel('Local Key Setup')
        title_label.setObjectName('pageTitle')
        header_text_layout.addWidget(title_label)

        self._setup_instructions = QLabel(LOCAL_KEY_SETUP_INFO)
        self._setup_instructions.setObjectName('pageSubtitle')
        self._setup_instructions.setWordWrap(True)
        header_text_layout.addWidget(self._setup_instructions)
        header_layout.addWidget(header_text, stretch=1)

        self._cancel_button = ActionButton('Cancel')
        self._cancel_button.setFixedHeight(34)
        self._cancel_button.setStyleSheet('min-height: 34px; max-height: 34px; padding: 0px 14px;')
        self._cancel_button.clicked.connect(self._cancel)
        self._cancel_button.setVisible(False)
        header_layout.addWidget(self._cancel_button, alignment=Qt.AlignmentFlag.AlignTop)

        # Keep contextual documentation available without leaving the exchange.
        self._help_button = QPushButton('?')
        configure_round_help_button(self._help_button, 'localKeyHelpButton', self._accent_color)
        self._help_button.clicked.connect(self._open_local_key_help)
        header_layout.addWidget(self._help_button, alignment=Qt.AlignmentFlag.AlignTop)
        self._page_layout.addWidget(header)

    def _create_exchange_panel(self) -> None:
        """Create action and key cards with matching heights."""
        exchange_layout = QHBoxLayout()
        exchange_layout.setSpacing(12)

        controls_panel = Panel()
        controls_panel.setObjectName('localKeyControlsCard')
        controls_layout = QVBoxLayout(controls_panel)
        controls_layout.setContentsMargins(18, 18, 18, 18)
        controls_layout.setSpacing(14)
        self._create_actions(controls_layout)
        self._create_confirmation_controls(controls_layout)
        controls_layout.addStretch(1)

        key_panel = Panel()
        key_panel.setObjectName('localKeyProtectionCard')
        key_layout = QVBoxLayout(key_panel)
        key_layout.setContentsMargins(18, 18, 18, 18)
        key_layout.setSpacing(14)
        self._create_key_transfer_controls(key_layout)
        exchange_layout.addWidget(controls_panel, stretch=1)
        exchange_layout.addWidget(key_panel)
        self._page_layout.addLayout(exchange_layout)

    def _create_key_transfer_controls(self, layout: QVBoxLayout) -> None:
        """Create the local-key display and deliberate reveal control."""
        # Label the secret by its destination before presenting any key material.
        key_label = QLabel('Local Key Protection Key (to Receiver)')
        key_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        key_label.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; font-weight: 700;')
        layout.addWidget(key_label, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Keep the generated key hidden until the user deliberately raises contrast.
        self._key_display = LocalKeyChunkDisplay()
        layout.addWidget(self._key_display, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Require an explicit reveal gesture before enabling the initial send.
        self._contrast_slider = QSlider(Qt.Orientation.Horizontal)
        self._contrast_slider.setProperty('role', 'trustLevel')
        self._contrast_slider.setFixedHeight(24)
        self._contrast_slider.setRange(0, 100)
        self._contrast_slider.setValue(0)
        self._contrast_slider.valueChanged.connect(self._contrast_changed)
        layout.addWidget(self._contrast_slider)

    def _create_confirmation_controls(self, layout: QVBoxLayout) -> None:
        """Create Receiver confirmation input and operation status."""
        # Identify the short code as Receiver-provided authentication feedback.
        confirmation_label = QLabel('Confirmation code (from Receiver)')
        confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_label.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; font-weight: 700;')
        layout.addWidget(confirmation_label, alignment=Qt.AlignmentFlag.AlignHCenter)

        # Complete only after the constrained hexadecimal field emits a full code.
        self._confirmation_code = ConfirmationCodeInput(width          = 90,
                                                        minimum_height = 48,
                                                        role           = 'localKeyInput')
        self._confirmation_code.completed.connect(self._complete)
        self._confirmation_code.clicked.connect(self._hide_local_key_protection_key)
        layout.addWidget(self._confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        self._receiver_delivery_countdown = ResendCountdown(self, self._accent_color)
        self._receiver_delivery_countdown.resend_requested.connect(self._resend_current_local_key)
        layout.addWidget(self._receiver_delivery_countdown)

        # Reserve a stable row for confirmation errors and delivery progress.
        self._status = QLabel('Waiting for confirmation code from Receiver')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)
        self._set_status('Waiting for confirmation code from Receiver')
        layout.addWidget(self._status)

    def _create_actions(self, layout: QVBoxLayout) -> None:
        """Create clipboard copy and send actions."""
        # Stack exchange actions beside the key display.
        button_row = QWidget()
        button_row.setProperty('role', 'panelFill')
        button_layout = QVBoxLayout(button_row)
        button_layout.setContentsMargins(0, 0, 0, 0)
        button_layout.setSpacing(8)

        # Enable clipboard export only for local testing and Qubes installations.
        self._copy_lkpk_button = ActionButton('Copy Protection Key')
        self._copy_lkpk_button.clicked.connect(self._copy_lkpk)
        self._copy_lkpk_button.setVisible(False)
        button_layout.addWidget(self._copy_lkpk_button)

        # Start sending disabled until deliberate contrast calibration is recorded.
        self._resend_button = ActionButton('Send Local Key')
        self._resend_button.clicked.connect(self._new_local_key)
        self._resend_button.setEnabled(False)
        button_layout.addWidget(self._resend_button)

        layout.addWidget(button_row, alignment=Qt.AlignmentFlag.AlignHCenter)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Backend session and delivery                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def start_exchange(self,
                       backend      : TransmitterBackend,
                       *,
                       allow_cancel : bool = False,
                       ) -> None:
        """Start or display the local key exchange."""
        # Revoke any abandoned pending exchange before binding this fresh page session.
        backend.cancel_local_key_exchange()
        self._backend      = backend
        self._allow_cancel = allow_cancel

        self._closing_after_confirm = False

        # Clear all prior secret and confirmation material before resetting controls.
        self._clear_sensitive_state()
        self._confirmation_code.setEnabled(False)
        self._cancel_button.setVisible(allow_cancel)
        self._copy_lkpk_button.setVisible(bool(backend.settings.local_testing_mode or backend.settings.qubes))
        self._copy_lkpk_button.setEnabled(False)

        # Require deliberate contrast calibration before the first key is generated.
        self._key_display.set_key(LOCAL_KEY_PLACEHOLDER)
        self._contrast_slider.setValue(0)
        self._key_display.set_contrast(0)
        self._resend_button.setText('Send Local Key')
        self._resend_button.setEnabled(False)
        self._setup_instructions.setText(LOCAL_KEY_SETUP_INFO)
        self._set_status('Adjust the slider and send the Local Key')

    def _contrast_changed(self, value: int) -> None:
        """Adjust key contrast and enable the first send after calibration."""
        self._key_display.set_contrast(value)

        # Contrast gates initial generation; an existing candidate can still be replaced.
        if not self._local_key_protection_key_text:
            self._resend_button.setEnabled(value > 0)

    def _set_status(self, text: str, color: str = TEXT_MUTED) -> None:
        """Set local-key setup status text with a theme color."""
        self._status.setStyleSheet(status_label_qss(color))
        self._status.setText(text)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to local-key help controls."""
        # Validate the accent before updating the page's widgets.
        self._accent_color = accent_palette(accent_color)[0]
        configure_round_help_button(self._help_button, 'localKeyHelpButton', self._accent_color)
        self._receiver_delivery_countdown.set_accent_color(self._accent_color)

        # Keep an already-open help overlay synchronized with the surrounding page.
        if self._help_popover is not None:
            self._help_popover.set_accent_color(self._accent_color)

    def _hide_local_key_protection_key(self) -> None:
        """Hide the LKPK when the confirmation-code field is clicked."""
        self._contrast_slider.setValue(0)

    def _new_local_key(self) -> None:
        """Generate and present the backend-confirmed local key protection key."""
        backend = self._backend
        if backend is None:
            self._set_status('Local key exchange has not started.')
            return

        # Retire retries before replacing their candidate, including on generation failure.
        self._receiver_delivery_countdown.stop()
        # Let backend confirmation state decide whether this is an initial send or replacement.
        try:
            key_display = (backend.replace_local_key()
                           if backend.has_pending_local_key else backend.begin_local_key_exchange())
        except (OSError, RuntimeError, SoftError, ValueError) as error:
            self._set_status(str(error))
            return

        # Retire the previous key's copy before displaying its replacement.
        self._clear_copied_lkpk()
        self._local_key_protection_key_text = key_display.local_key_protection_key.replace(' ', '')
        self._key_display.set_key(key_display.local_key_protection_key)

        # Reset Receiver confirmation input for the newly queued datagram.
        self._resend_button.setText('New Local Key')
        self._resend_button.setEnabled(True)
        self._copy_lkpk_button.setEnabled(True)
        self._confirmation_code.clear()
        self._confirmation_code.setEnabled(True)
        self._confirmation_code.setFocus()
        self._receiver_delivery_countdown.start()
        self._set_status(f'{datetime.now():%H:%M:%S} - '
                         'Generated and sent new Local Key to Receiver Program')

    def _resend_current_local_key(self) -> None:
        """Repeat the backend's current candidate without altering the displayed LKPK."""
        backend = self._backend
        if backend is None or self._closing_after_confirm:
            self._receiver_delivery_countdown.stop()
            return
        if not self.isEnabled():
            return
        try:
            backend.resend_local_key()
        except (OSError, RuntimeError, SoftError, ValueError) as error:
            self._set_status(str(error))

    def _copy_lkpk(self) -> None:
        """Copy the local key protection key to the clipboard."""
        if self._local_key_protection_key_text:
            copied_lkpk = QMimeData()
            copied_lkpk.setText(self._local_key_protection_key_text)
            self._copied_lkpk = copied_lkpk
            QApplication.clipboard().setMimeData(copied_lkpk)

    def _clear_copied_lkpk(self) -> None:
        """Clear the clipboard if it still holds this page's copy."""
        copied_lkpk       = self._copied_lkpk
        self._copied_lkpk = None
        if copied_lkpk is None:
            return

        # Qt can invalidate the saved object after a later copy. Compare identity only.
        clipboard = QApplication.clipboard()
        if clipboard.mimeData() is copied_lkpk:
            clipboard.clear()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the help popover sized to the page."""
        super().resizeEvent(event)
        self._position_local_key_help()

    def _open_local_key_help(self) -> None:
        """Open the local-key explanation popover."""
        # Create one overlay per page, then refresh its content and color on reuse.
        if self._help_popover is None:
            help_popover = TransmitterHelpPopover(self,
                                                  accent_color=self._accent_color,
                                                  initial_page=TRANSMITTER_HELP_LOCAL_KEY_PAGE)
            self._help_popover = help_popover
            help_popover.finished.connect(partial(self._clear_local_key_help, help_popover))
        else:
            help_popover = self._help_popover
            help_popover.set_accent_color(self._accent_color)
            help_popover.open_page(TRANSMITTER_HELP_LOCAL_KEY_PAGE)

        # Cover the current page before exposing the overlay to the user.
        self._position_local_key_help()
        help_popover.show()
        help_popover.raise_()

    def _clear_local_key_help(self, popover: TransmitterHelpPopover, _result: int = 0) -> None:
        """Release the local-key help popover reference."""
        if self._help_popover is popover:
            self._help_popover = None

    def _position_local_key_help(self) -> None:
        """Size the local-key help overlay to cover the page."""
        if self._help_popover is None:
            return

        # Follow page resizes while keeping the overlay dimensions valid for Qt.
        self._help_popover.setGeometry(0, 0, max(1, self.width()), max(1, self.height()))

    def _complete(self, confirmation_code: str) -> None:
        """Authenticate the submitted Receiver confirmation before finalization."""
        # Ignore duplicate delivery while an accepted code awaits backend commitment.
        if self._closing_after_confirm:
            return

        backend = self._backend

        # Require a live page-to-backend binding before authenticating any code.
        if backend is None:
            self._set_status('Local key exchange has not started.')
            return

        # Validate against the confirmation bound to the backend's current staged keyset.
        try:
            is_completed = backend.validate_local_key_confirmation_code(confirmation_code)
        except ValueError:
            is_completed = False
        except (OSError, RuntimeError, SoftError) as error:
            self._set_status(str(error))
            return

        # Return focus to the whole field so an invalid code can be replaced atomically.
        if not is_completed:
            self._set_status('Incorrect confirmation code', TEXT_CAUTION)
            self._confirmation_code.selectAll()
            self._confirmation_code.setFocus()
            return

        # Lock the accepted code while the success status remains visible.
        self._receiver_delivery_countdown.stop()
        self._closing_after_confirm  = True
        self._confirmation_code_text = confirmation_code
        self._confirmation_code.setEnabled(False)
        self._resend_button.setEnabled(False)
        self._set_status('Confirmation Code OK', TEXT_NEW)
        self._confirmation_timer.start()

    def _finish_local_key_exchange(self) -> None:
        """Finalize the local-key exchange after the success status is visible."""
        # The owned timer starts only after validation and stops on every session reset.
        backend = cast(TransmitterBackend, self._backend)

        # Revalidate at the backend commit boundary before promoting staged key material.
        try:
            is_completed = backend.complete_local_key_exchange(self._confirmation_code_text)
        except ValueError:
            is_completed = False
        except (OSError, RuntimeError, SoftError) as error:
            self._closing_after_confirm = False
            self._confirmation_code.setEnabled(True)
            self._resend_button.setEnabled(True)
            self._receiver_delivery_countdown.start()
            self._set_status(str(error))
            return

        # Reopen the complete code for correction if commit-time validation changed.
        if not is_completed:
            self._closing_after_confirm = False
            self._confirmation_code.setEnabled(True)
            self._resend_button.setEnabled(True)
            self._receiver_delivery_countdown.start()
            self._set_status('Incorrect confirmation code', TEXT_CAUTION)
            self._confirmation_code.selectAll()
            self._confirmation_code.setFocus()
            return

        # Remove GUI-held secrets before handing control back to the application shell.
        self._clear_sensitive_state()
        self._closing_after_confirm = False
        self._backend = None
        self.completed.emit()

    def _cancel(self) -> None:
        """Return to conversations without completing a replacement local-key exchange."""
        # Mandatory first-time setup cannot be abandoned through this page.
        if not self._allow_cancel:
            return

        # A requested cancellation must retire delayed commitment even if revocation fails.
        self._confirmation_timer.stop()
        self._receiver_delivery_countdown.stop()
        self._closing_after_confirm = False
        self._confirmation_code.setEnabled(bool(self._local_key_protection_key_text))
        self._resend_button.setEnabled(bool(self._local_key_protection_key_text))

        # Revoke both backend confirmation state and the database's staged keyset.
        if self._backend is not None:
            try:
                self._backend.cancel_local_key_exchange()
            except (OSError, RuntimeError, SoftError, ValueError) as error:
                self._set_status(str(error))
                return

        # Remove GUI-held secrets before returning to the conversation view.
        self._closing_after_confirm = False
        self._clear_sensitive_state()
        self._confirmation_code.setEnabled(False)
        self._copy_lkpk_button.setEnabled(False)
        self._backend = None
        self.cancelled.emit()

    def _clear_sensitive_state(self) -> None:
        """Remove local-key and confirmation material retained by GUI controls."""
        self._clear_copied_lkpk()

        # Drop GUI references to the displayed key and accepted confirmation.
        self._confirmation_timer.stop()
        self._receiver_delivery_countdown.stop()
        self._local_key_protection_key_text = ''
        self._confirmation_code_text = ''

        # Clear every control that could still render or submit those values.
        self._key_display.clear()
        self._contrast_slider.setValue(0)
        self._confirmation_code.clear()
        self._resend_button.setEnabled(False)
        self._copy_lkpk_button.setEnabled(False)
