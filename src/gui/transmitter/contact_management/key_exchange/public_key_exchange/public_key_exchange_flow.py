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
from functools import partial
from typing import Optional as O

from PySide6.QtCore import QPoint, QSize, Qt, QTimer
from PySide6.QtGui import QHideEvent
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QScrollArea, QStackedWidget, QVBoxLayout, QWidget

from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import PublicKeyEncoding
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_0_CANVAS,
    BG_1_PANEL,
    TEXT_CAUTION,
    TEXT_DISABLED,
    TEXT_NEW,
    TEXT_NORMAL,
)
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle, show_anchored_popover
from src.gui.common.widgets.buttons import ActionButton, add_menu_button_action, ButtonStyle, IconButton, RoundedMenu
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.icons import text_icon
from src.gui.common.widgets.popover import PopoverBase
from src.gui.common.widgets.resend_countdown import ResendCountdown
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.contact_key_delivery import ContactKeyDelivery
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_input import PublicKeyChunkInput


PUBLIC_KEY_OPERATION_ERRORS = (OSError, RuntimeError, SoftError, ValidationError, ValueError)


class PublicKeyClearPopover(PopoverBase):
    """Confirmation popover for clearing every manual public-key field."""

    def __init__(self, parent: QWidget, on_clear: Callable[[], None]) -> None:
        """Create a destructive clear confirmation beside the input controls."""
        super().__init__(parent,
                         title       = 'Clear Public Key',
                         object_name = 'publicKeyClearPopover',
                         arrow_tip_x = 0)
        self.setMinimumWidth(380)
        self.setStyleSheet(f'''
            QWidget#publicKeyClearPopover,
            QWidget#publicKeyClearPopover QWidget[role="clearPublicKeyActions"] {{
                background: transparent;
            }}
            QWidget#publicKeyClearPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#publicKeyClearPopover QLabel#pageSubtitle {{
                color: {TEXT_DISABLED};
            }}
        ''')

        self._create_content(on_clear)

    def _create_content(self, on_clear: Callable[[], None]) -> None:
        """Create the warning copy and its cancel or clear actions."""
        # Place the warning beneath the popover arrow with compact dialog spacing.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 18, 20, 18)
        layout.setSpacing(12)

        # State the destructive action before presenting its confirmation controls.
        title_label = QLabel('Clear Public Key')
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)

        message_label = QLabel('Are you sure you want to clear all public key input fields?')
        message_label.setObjectName('pageSubtitle')
        message_label.setWordWrap(True)
        layout.addWidget(message_label)

        # Keep cancellation separate from the destructive clear callback.
        buttons = QWidget()
        buttons.setProperty('role', 'clearPublicKeyActions')
        button_layout = QHBoxLayout(buttons)
        button_layout.setContentsMargins(0, 0, 0, 0)
        button_layout.setSpacing(8)
        button_layout.addStretch(1)

        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.close)
        button_layout.addWidget(cancel_button)

        clear_button = ActionButton('Clear', ButtonStyle.DESTRUCTIVE)
        clear_button.clicked.connect(on_clear)
        clear_button.clicked.connect(self.close)
        button_layout.addWidget(clear_button)

        layout.addWidget(buttons)


class MLKEM1024X448KeyExchangeDialog(QDialog):
    """MLKEM1024-X448 key-exchange workflow."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 backend      : TransmitterBackend,
                 public_key   : MLKEM1024X448PublicKeyDisplay,
                 ok_button    : O[QPushButton] = None,
                 help_button  : O[QPushButton] = None,
                 accent_color : str = ACCENT,
                 menu_button  : O[QPushButton] = None,
                 ) -> None:
        """Create the key-exchange dialog."""
        super().__init__(parent)

        self._backend                        : TransmitterBackend = backend
        self._contact_key_delivery           : ContactKeyDelivery = ContactKeyDelivery(backend)
        self._accent_color                   : str                = accent_color
        self._public_key_accepted            : bool               = False
        self._closing_after_confirm          : bool               = False
        self._resend_countdown               : int                = 0
        self._public_key_input_dirty         : bool               = False
        self._public_key_input_pending       : bool               = False
        self._external_public_key_ok_control : bool               = ok_button is not None

        self._contact_address = public_key.contact_address
        self._user_address    = public_key.user_address

        self._public_key_help_button : O[QPushButton] = help_button
        self._public_key_ok_button   : QPushButton    = ok_button if ok_button is not None else QPushButton('OK')
        self._public_key_menu_button : QPushButton    = (menu_button if menu_button is not None
                                                        else IconButton('', 'Public key actions', icon=text_icon('⋮')))

        self._resend_timer               : QTimer
        self._stack                      : QStackedWidget
        self._public_key_page            : QWidget
        self._receiver_page              : QWidget
        self._status                     : QLabel
        self._receiver_status            : QLabel
        self._receiver_title             : QLabel
        self._contact_public_key         : PublicKeyChunkInput
        self._public_key_scroll          : QScrollArea
        self._receiver_confirmation_code : ConfirmationCodeInput

        self._receiver_delivery_countdown : ResendCountdown

        # The header anchor is outside the embedded form; use its window's bounds.
        self._clear_public_key_popover = AnchoredPopoverHandle(
            self,
            positioner=lambda popover, anchor: show_anchored_popover(anchor.window(), popover, anchor))

        self._configure_dialog(public_key)
        self._public_key_menu = RoundedMenu(self)

        self._resend_button = add_menu_button_action(self._public_key_menu, 'Resend Public Key', self._resend_public_key)
        add_menu_button_action(self._public_key_menu, 'Sync', self._sync_public_key_input)

        self._switch_encoding_button = add_menu_button_action(self._public_key_menu, 'Switch to Base58',
                                                              self._switch_public_key_encoding)

        self._clear_public_key_button = add_menu_button_action(self._public_key_menu, 'Clear Public Key',
                                                               self._toggle_clear_public_key_confirmation,
                                                               style=ButtonStyle.DESTRUCTIVE)
        self._public_key_menu_button.clicked.connect(self._open_public_key_menu)
        apply_dark_theme(self._public_key_menu, accent_color)
        self._public_key_input_timer = QTimer(self)
        self._public_key_input_timer.setSingleShot(True)
        self._public_key_input_timer.setInterval(50)
        self._public_key_input_timer.timeout.connect(self._flush_public_key_input)

        self._draft_save_timer = QTimer(self)
        self._draft_save_timer.setSingleShot(True)
        self._draft_save_timer.setInterval(1000)
        self._draft_save_timer.timeout.connect(self._save_public_key_input)
        self._create_resend_timer()

        self._configure_public_key_action_buttons()
        self._create_content(public_key)
        self.finished.connect(self._receiver_delivery_countdown.stop)

        if self._backend.pending_contact_confirmation_required():
            self._stack.setCurrentWidget(self._receiver_page)
            self._receiver_title.setText('Pending Contact Delivery')
            self._set_public_key_controls_visible(False)
            self._contact_public_key.setEnabled(False)
            self._receiver_confirmation_code.setFocus()
            self._set_status('Waiting for Receiver to confirm the pending contact')
            self._receiver_delivery_countdown.start()
        else:
            # Restore cached input only after Receiver has confirmed the pending contact.
            QTimer.singleShot(0, self, self._queue_current_partial_public_key)

    def _configure_dialog(self, public_key: MLKEM1024X448PublicKeyDisplay) -> None:
        """Configure the embedded or modeless key-exchange surface."""
        self.setObjectName('mlkem1024x448KeyExchangeDialog')
        self.setStyleSheet(f'''
            QDialog#mlkem1024x448KeyExchangeDialog,
            QStackedWidget#mlkem1024x448KeyExchangeStack {{
                background: {BG_1_PANEL};
            }}
        ''')
        self.setWindowTitle(f'MLKEM1024-X448 - {public_key.contact_nick}')
        self.setModal(False)
        self.resize(720, 560)

    def _create_resend_timer(self) -> None:
        """Create the short resend-feedback countdown."""
        self._resend_timer = QTimer(self)
        self._resend_timer.setInterval(1000)
        self._resend_timer.timeout.connect(self._resend_countdown_tick)

    def _create_content(self, public_key: MLKEM1024X448PublicKeyDisplay) -> None:
        """Create the public-key entry and Receiver confirmation views."""
        # Let the embedded host provide outer margins around the workflow.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 7)
        layout.setSpacing(6)

        # Keep entry and Receiver confirmation alive in one workflow stack.
        self._stack = QStackedWidget()
        self._stack.setObjectName('mlkem1024x448KeyExchangeStack')
        self._public_key_page = self._build_public_key_page(public_key)
        self._receiver_page   = self._build_receiver_page()

        self._stack.addWidget(self._public_key_page)
        self._stack.addWidget(self._receiver_page)
        layout.addWidget(self._stack, stretch=1)

        # Reserve one status surface below the active workflow page.
        self._status = QLabel('')
        self._status.setObjectName('mutedLabel')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setWordWrap(True)
        self._status.setVisible(False)
        layout.addWidget(self._status)

    def _build_public_key_page(self, public_key: MLKEM1024X448PublicKeyDisplay) -> QWidget:
        """Build the public-key input step."""
        # Match the page to the surrounding workflow panel.
        page = QWidget()
        page.setObjectName('publicKeyEntryPage')
        page.setStyleSheet(f'''
            QWidget#publicKeyEntryPage {{
                background: {BG_1_PANEL};
            }}
        ''')
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        if not self._external_public_key_ok_control:
            actions = QHBoxLayout()
            actions.addStretch(1)
            actions.addWidget(self._public_key_menu_button)
            actions.addWidget(self._public_key_ok_button)
            layout.addLayout(actions)

        # Restore cached input with checksum ownership bound to this contact pair.
        self._contact_public_key = self._create_public_key_input(public_key)
        self._contact_public_key.input_rejected.connect(self._reject_public_key_input)
        self._contact_public_key.paste_requires_empty_grid.connect(
            partial(self._set_status, 'Clear Public Key before pasting.', caution=True))

        self._public_key_scroll = self._create_public_key_scroll(public_key)
        layout.addWidget(self._public_key_scroll, stretch=1)

        return page

    def _create_public_key_input(self,
                                 public_key: MLKEM1024X448PublicKeyDisplay,
                                 ) -> PublicKeyChunkInput:
        """Create the address-bound chunk grid and restore pending input."""
        contact_public_key = PublicKeyChunkInput()
        contact_public_key.set_checksum_addresses(public_key.contact_address,
                                                 public_key.user_address)

        # Restore the cached encoding before connecting change notifications.
        if public_key.contact_public_key_encoding == PublicKeyEncoding.BASE58:
            contact_public_key.set_encoding(bytes(PublicKeyEncoding.BASE58))
            self._switch_encoding_button.setText('Switch to Base32')

        # Relay receives user edits while focus changes keep the active chunk visible.
        contact_public_key.text_changed.connect(self._partial_contact_public_key_changed)
        contact_public_key.focused_chunk_changed.connect(self._ensure_public_key_chunk_visible)
        contact_public_key.clicked.connect(self._public_key_input_clicked)
        contact_public_key.set_public_key_text(
            public_key.contact_public_key,
            preserve_positions=public_key.contact_public_key_is_partial)

        return contact_public_key

    def _create_public_key_scroll(self, public_key: MLKEM1024X448PublicKeyDisplay) -> QScrollArea:
        """Scroll the typing-order notice together with the public-key grid."""
        contents = QWidget()
        layout   = QVBoxLayout(contents)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        if public_key.contact_types_key_first:
            contact_first_label = QLabel('Contact types the public key first. This may take hours\n'
                                         'or days depending on their available time.')
            contact_first_label.setObjectName('contactFirstLabel')
            contact_first_label.setStyleSheet(f'background: {BG_0_CANVAS}; color: {TEXT_NORMAL};')
            contact_first_label.setContentsMargins(14, 10, 14, 0)
            contact_first_label.setTextFormat(Qt.TextFormat.PlainText)
            contact_first_label.setWordWrap(True)
            layout.addWidget(contact_first_label)

        layout.addWidget(self._contact_public_key)

        public_key_scroll = QScrollArea()
        public_key_scroll.setObjectName('publicKeyEntryScroll')
        public_key_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        public_key_scroll.setStyleSheet(self._public_key_scroll_style())
        public_key_scroll.setWidgetResizable(True)
        public_key_scroll.setWidget(contents)

        return public_key_scroll

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to local key-exchange controls."""
        self._accent_color = accent_color
        self._public_key_scroll.setStyleSheet(self._public_key_scroll_style())
        apply_dark_theme(self._public_key_menu, accent_color)
        self._receiver_delivery_countdown.set_accent_color(accent_color)

    def _public_key_scroll_style(self) -> str:
        """Return accent-aware public-key scroll styling."""
        accent, accent_highlight, _accent_muted = accent_palette(self._accent_color)
        return f'''
            QScrollBar::handle:vertical:hover {{
                background: {accent};
            }}
            QScrollBar::handle:vertical:pressed {{
                background: {accent_highlight};
            }}
        '''

    def _configure_public_key_action_buttons(self) -> None:
        """Style and bind public-key action buttons."""
        self._public_key_menu_button.setIcon(text_icon('⋮', point_size=21))
        self._public_key_menu_button.setIconSize(QSize(28, 28))
        self._public_key_menu_button.setMinimumSize(44, 44)

        # Keep acceptance unavailable until backend validation confirms a complete key.
        self._public_key_ok_button.setText('OK')
        self._set_button_property(self._public_key_ok_button, 'role', 'send')
        self._set_button_property(self._public_key_ok_button, 'readyToSend', 'false')
        self._public_key_ok_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._public_key_ok_button.setEnabled(False)

        if not self._external_public_key_ok_control:
            self._public_key_ok_button.clicked.connect(self.accept_contact_public_key)
        self._set_public_key_controls_visible(True)

    def _set_public_key_controls_visible(self, visible: bool) -> None:
        """Show or hide the public-key page action buttons."""
        self._resend_button.setVisible(visible)
        self._resend_button.setEnabled(visible)
        self._public_key_menu_button.setVisible(visible)
        self._public_key_menu_button.setEnabled(visible)
        self._public_key_ok_button.setVisible(visible)
        if self._public_key_help_button is not None:
            self._public_key_help_button.setVisible(visible)
            self._public_key_help_button.setEnabled(visible)
        if not visible:
            self._public_key_menu.close()
            self._clear_public_key_popover.close()
            self._set_public_key_ok_enabled(False)

    def _build_receiver_page(self) -> QWidget:
        """Build the Receiver confirmation step."""
        # Keep both Receiver delivery steps centered in the same layout.
        page   = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(8)

        self._receiver_title = QLabel('Contact Key Delivery')
        self._receiver_title.setObjectName('pageTitle')
        self._receiver_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._receiver_title)

        # Bind the two-character code to Receiver's copy of the pending contact.
        confirmation_label = QLabel('Confirmation code (from Receiver)')
        confirmation_label.setObjectName('pageSubtitle')
        confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(confirmation_label)

        self._receiver_confirmation_code = ConfirmationCodeInput()
        self._receiver_confirmation_code.completed.connect(self._receiver_confirmation_code_completed)
        self._receiver_confirmation_code.textChanged.connect(self._receiver_confirmation_code_changed)
        layout.addWidget(self._receiver_confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        layout.addStretch(2)

        self._receiver_delivery_countdown = ResendCountdown(self, self._accent_color)
        self._receiver_delivery_countdown.resend_requested.connect(self._resend_receiver_contact_data)
        layout.addWidget(self._receiver_delivery_countdown)

        # Reserve a stable feedback row for delivery and confirmation results.
        self._receiver_status = QLabel('')
        self._receiver_status.setObjectName('mutedLabel')
        self._receiver_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._receiver_status.setTextFormat(Qt.TextFormat.PlainText)
        self._receiver_status.setWordWrap(True)
        self._receiver_status.setVisible(False)
        self._receiver_status.setMinimumHeight(self._receiver_status.fontMetrics().lineSpacing())
        layout.addWidget(self._receiver_status)
        layout.addStretch(1)

        return page

    def _resend_public_key(self) -> None:
        """Resend user's MLKEM1024-X448 public key."""
        if not self._exchange_is_current():
            return
        try:
            self._backend.resend_mlkem1024x448_public_key()
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error))
        else:
            self._set_status('')
            self._start_resend_countdown()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def hideEvent(self, event: QHideEvent) -> None:
        """Close window-owned overlays when leaving this exchange screen."""
        self._flush_public_key_input()
        self._save_public_key_input()
        self._clear_public_key_popover.close()
        self._public_key_menu.close()
        super().hideEvent(event)

    def _toggle_clear_public_key_confirmation(self) -> None:
        """Toggle the destructive clear confirmation beside its action button."""
        self._clear_public_key_popover.toggle(
            partial(PublicKeyClearPopover, self._public_key_menu_button.window(), self._clear_public_key_input),
            self._public_key_menu_button)

    def _clear_public_key_input(self) -> None:
        """Clear widgets, durable pending input, and Relay feedback as one action."""
        if not self._exchange_is_current():
            return
        # Clear backend-owned pending input before changing the visible fields.
        try:
            self._backend.clear_mlkem1024x448_public_key_input(self._contact_public_key.encoding)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error), caution=True)
            return

        # Reflect the confirmed clear and return keyboard focus to the first chunk.
        self._public_key_input_timer.stop()
        self._public_key_input_pending = False
        self._contact_public_key.set_public_key_text('')
        self._contact_public_key.set_validation_color(None)
        self._set_public_key_ok_enabled(False)
        self._set_status('Public key input cleared')
        self._contact_public_key.setFocus()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _exchange_is_current(self) -> bool:
        """Require the captured address/profile before any exchange callback acts."""
        if not self.isEnabled():
            return False
        try:
            self._backend.validate_mlkem1024x448_exchange(self._contact_address, self._user_address)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error), caution=True)
            return False
        return True

    def accept_contact_public_key(self) -> None:
        """Accept the contact key and begin Receiver-bound contact delivery."""
        if (self._stack.currentWidget() is not self._public_key_page
                or self._public_key_accepted or not self._exchange_is_current()):
            return

        self._flush_public_key_input()

        # Derive pending session keys before sending contact data to Receiver.
        try:
            self._backend.submit_contact_mlkem1024x448_public_key(
                self._contact_public_key.public_key_text(),
                self._contact_public_key.encoding)
            self._contact_key_delivery.queue_mlkem1024x448_contact_data(TrustLevel.TOFU)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error), caution=True)
            return

        # Freeze public-key entry and request Receiver's identity-bound confirmation code.
        self._public_key_accepted = True
        self._set_public_key_ok_enabled(False)
        self._set_public_key_controls_visible(False)
        self._closing_after_confirm = False
        self._stack.setCurrentWidget(self._receiver_page)
        self._receiver_delivery_countdown.start()

        self._receiver_confirmation_code.clear()
        self._receiver_confirmation_code.setEnabled(True)
        self._receiver_confirmation_code.setFocus()
        self._set_status('Contact data sent to Receiver; key trust level set to 0 (TOFU)')

    def _reject_public_key_input(self) -> None:
        """Keep the key draft and report a rejected whole-value or chunk edit."""
        self._set_public_key_ok_enabled(False)
        self._set_status('Check the length, characters, and checksum of the public key.', caution=True)

    def _partial_contact_public_key_changed(self, _partial_key: str) -> None:
        """Let Qt paint the edit before batching the latest input for the backend."""
        self._set_public_key_ok_enabled(False)
        self._contact_public_key.set_validation_color(None)
        self._public_key_input_pending = True
        if not self._public_key_input_timer.isActive():
            self._public_key_input_timer.start()

    def _flush_public_key_input(self) -> None:
        """Send the latest grid contents once for all edits in this timer interval."""
        if not self._public_key_input_pending:
            return
        self._public_key_input_timer.stop()
        if not self._exchange_is_current():
            return
        try:
            self._backend.queue_partial_mlkem1024x448_public_key(
                self._contact_public_key.partial_public_key_text(),
                self._contact_public_key.encoding)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error))
            return

        self._public_key_input_pending = False
        self._public_key_input_dirty   = True
        self._draft_save_timer.start()
        self._update_contact_public_key_state()

    def _save_public_key_input(self) -> None:
        """Save the in-memory draft after a pause or before leaving the page."""
        self._draft_save_timer.stop()
        if not self._public_key_input_dirty:
            return
        try:
            self._backend.save_mlkem1024x448_public_key_input()
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error), caution=True)
            return
        self._public_key_input_dirty = False

    def _sync_public_key_input(self) -> None:
        """Queue the entire current input to repair Relay comparison feedback."""
        self._flush_public_key_input()
        self._save_public_key_input()
        self._queue_current_partial_public_key()

    def _update_contact_public_key_state(self) -> None:
        """Update public-key page controls for the current key text."""
        if self._stack.currentWidget() is not self._public_key_page or not self._exchange_is_current():
            return
        self._set_public_key_ok_enabled(False)
        self._contact_public_key.set_validation_color(None)

        # Incomplete input is never eligible for backend validation or acceptance.
        if not self._contact_public_key.is_complete():
            self._set_status('')
            return

        # Let the backend validate the address-bound checksum and hybrid key roles.
        try:
            self._backend.validate_contact_mlkem1024x448_public_key(
                self._contact_public_key.public_key_text(),
                self._contact_public_key.encoding)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._contact_public_key.set_validation_color(TEXT_CAUTION)
            self._set_status(str(error), caution=True)
            return

        # Mark only backend-confirmed complete input as ready for acceptance.
        self._set_public_key_ok_enabled(True)
        self._contact_public_key.set_validation_color(TEXT_NEW)
        self._set_status('Public key complete', success=True)
        QTimer.singleShot(0, self, self._scroll_public_key_input_to_bottom)

    def _open_public_key_menu(self) -> None:
        """Show public-key actions below the header's menu button."""
        if self._public_key_accepted or not self._exchange_is_current():
            return
        self._public_key_menu.adjustSize()
        button   = self._public_key_menu_button
        position = button.mapToGlobal(QPoint(button.width() - self._public_key_menu.sizeHint().width(), button.height()))
        self._public_key_menu.popup(position)

    def _switch_public_key_encoding(self) -> None:
        """Convert the current input and offer the alternate encoding next time."""
        if self._public_key_accepted or not self._exchange_is_current():
            return
        if self._contact_public_key.encoding == bytes(PublicKeyEncoding.BASE32):
            self._contact_public_key.set_encoding(bytes(PublicKeyEncoding.BASE58))
            self._switch_encoding_button.setText('Switch to Base32')
        else:
            self._contact_public_key.set_encoding(bytes(PublicKeyEncoding.BASE32))
            self._switch_encoding_button.setText('Switch to Base58')
        self._contact_public_key.setFocus()

    def _public_key_input_clicked(self) -> None:
        """Select this contact's key on Relay when the input grid is empty."""
        if self._public_key_accepted or self._contact_public_key.public_key_text():
            return
        self._queue_current_partial_public_key()

    def _queue_current_partial_public_key(self) -> None:
        """Send the current partial public-key input to Relay."""
        if self._stack.currentWidget() is not self._public_key_page or not self._exchange_is_current():
            return
        self._set_public_key_ok_enabled(False)
        self._contact_public_key.set_validation_color(None)
        try:
            self._backend.queue_partial_mlkem1024x448_public_key(
                self._contact_public_key.partial_public_key_text(),
                self._contact_public_key.encoding,
                store = False,
                sync  = True)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error))
            return

        self._update_contact_public_key_state()

    def _start_resend_countdown(self) -> None:
        """Show resend feedback in the resend button."""
        self._resend_countdown = 2
        self._resend_button.setText('Resent (2)')
        self._resend_timer.start()

    def _resend_countdown_tick(self) -> None:
        """Update resend-button countdown text."""
        self._resend_countdown -= 1
        if self._resend_countdown > 0:
            self._resend_button.setText(f'Resent ({self._resend_countdown})')
            return

        self._resend_timer.stop()
        self._resend_button.setText('Resend Public Key')

    def _set_status(self,
                    message : str,
                    *,
                    caution : bool = False,
                    success : bool = False,
                    ) -> None:
        """Render transient key-exchange status text."""
        # Route feedback to the status row owned by the active workflow page.
        labels = (self._status, self._receiver_status)
        receiver_page_active = self._stack.currentWidget() is self._receiver_page
        target = self._receiver_status if receiver_page_active else self._status

        # Hide stale feedback on the inactive page and reset prior result colors.
        for label in labels:
            label.setVisible(label is target and bool(message))
            label.setStyleSheet('')

        # Use the warning or success color when requested.
        if caution:
            target.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        elif success:
            target.setStyleSheet(f'background: transparent; color: {TEXT_NEW};')
        target.setText(message)

    def _set_public_key_ok_enabled(self, enabled: bool) -> None:
        """Enable OK when enough public-key text is present."""
        self._public_key_ok_button.setEnabled(enabled)
        self._set_button_property(self._public_key_ok_button, 'readyToSend', 'true' if enabled else 'false')

    @staticmethod
    def _set_button_property(button: QPushButton, name: str, value: str) -> None:
        """Set a dynamic button property and refresh stylesheet matching."""
        if button.property(name) == value:
            return

        button.setProperty(name, value)
        button.style().unpolish(button)
        button.style().polish(button)
        button.update()

    def _scroll_public_key_input_to_bottom(self) -> None:
        """Scroll the public-key input to its bottom row."""
        scrollbar = self._public_key_scroll.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def _ensure_public_key_chunk_visible(self, field: QWidget) -> None:
        """Scroll the focused public-key input row into view."""
        self._public_key_scroll.ensureWidgetVisible(field, 8, 12)

    def _resend_contact_data(self) -> None:
        """Resend encrypted contact data to Receiver."""
        if not self._exchange_is_current():
            return
        try:
            if self._public_key_accepted:
                self._contact_key_delivery.resend_mlkem1024x448_contact_data()
            else:
                self._backend.resend_pending_contact()
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error))
        else:
            self._set_status('Contact data resent to Receiver')

    def _resend_receiver_contact_data(self) -> None:
        """Repeat contact creation or key delivery while awaiting Receiver confirmation."""
        if self._closing_after_confirm or self._stack.currentWidget() is not self._receiver_page:
            self._receiver_delivery_countdown.stop()
            return

        # Reuse the identity checks, encryption, and error reporting of manual delivery.
        self._resend_contact_data()

    def _receiver_confirmation_code_completed(self, _code: str) -> None:
        """Advance contact setup as soon as the Receiver code is present."""
        if self._closing_after_confirm:
            return

        self._complete_contact_add()

    def _receiver_confirmation_code_changed(self, text: str) -> None:
        """Clear confirmation status while the Receiver code is incomplete."""
        if len(text) != 2:
            self._set_status('')

    def _complete_contact_add(self) -> None:
        """Advance contact setup after Receiver confirms the current delivery."""
        if not self._exchange_is_current():
            return
        # Require the complete code before consulting backend-owned pending state.
        confirmation_code = self._receiver_confirmation_code.text()
        if len(confirmation_code) != 2:
            self._set_status('Enter the 2-character Receiver confirmation code')
            return

        # Confirm creation before key entry, and key installation after key entry.
        try:
            if self._public_key_accepted:
                completed = self._contact_key_delivery.complete_mlkem1024x448_contact_add(confirmation_code)
            else:
                completed = self._backend.confirm_pending_contact(confirmation_code)
        except PUBLIC_KEY_OPERATION_ERRORS as error:
            self._set_status(str(error))
            return

        # Keep a mismatching code editable for an immediate retry.
        if not completed:
            self._set_status('Incorrect Receiver confirmation code')
            self._receiver_confirmation_code.selectAll()
            self._receiver_confirmation_code.setFocus()
            return

        if not self._public_key_accepted:
            self._receiver_delivery_countdown.stop()
            self._stack.setCurrentWidget(self._public_key_page)
            self._receiver_title.setText('Contact Key Delivery')
            self._receiver_confirmation_code.clear()
            self._contact_public_key.setEnabled(True)
            self._set_public_key_controls_visible(True)
            self._set_status('')
            self._queue_current_partial_public_key()
            self._contact_public_key.setFocus()
            return

        # Prevent duplicate completion while the accepted dialog closes.
        self._closing_after_confirm = True
        self._receiver_confirmation_code.setEnabled(False)
        self.accept()
