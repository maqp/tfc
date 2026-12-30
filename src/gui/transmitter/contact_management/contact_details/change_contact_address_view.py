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
from typing import Optional as O

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QScrollArea, QStackedWidget, QVBoxLayout, QWidget

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import FieldLength
from src.common.utils.validators import validate_onion_addr
from src.gui.common.theme.colors import BG_0_CANVAS, TEXT_CAUTION, TEXT_DANGER, TEXT_NEW
from src.gui.common.theme.qss import scroll_area_transparent_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Panel
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.resend_countdown import ResendCountdown
from src.gui.transmitter.common import configure_round_help_button
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddressChunkInput


class ChangeContactAddressView(Panel):
    """Enter and validate a replacement contact address with Relay typing feedback."""
    address_input_changed = Signal(str)
    address_selected      = Signal()
    confirmation_entered  = Signal(str)
    resend_requested      = Signal()

    def __init__(self,
                 profile_pub_key  : OnionPublicKeyProfile,
                 existing_address : str,
                 cancel           : Callable[[], None],
                 open_help        : Callable[[], None],
                 accent_color     : str,
                 ) -> None:
        """Create the replacement-account form without changing contact or key state."""
        super().__init__()
        self.profile_pub_key  = profile_pub_key
        self.existing_address = existing_address

        self.selected_address : O[OnionPublicKeyContact] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        title = QLabel('Change Contact Address')
        title.setObjectName('pageTitle')
        title.setProperty('role', 'panelFill')

        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(cancel)

        self.ok_button = QPushButton('OK')
        self.ok_button.setProperty('role', 'send')
        self.ok_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ok_button.clicked.connect(self.submit)

        self.help_button = QPushButton('?')
        self.help_button.clicked.connect(open_help)

        header = QHBoxLayout()
        header.setSpacing(8)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.cancel_button)
        header.addWidget(self.ok_button)
        header.addWidget(self.help_button)
        layout.addLayout(header)

        self._pages = QStackedWidget()
        layout.addWidget(self._pages, stretch=1)

        self._scroll = QScrollArea()
        self._scroll.setObjectName('changeContactAddressScroll')
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        content = QWidget()
        form    = QVBoxLayout(content)
        form.setContentsMargins(18, 18, 18, 18)
        form.setSpacing(8)
        form.addWidget(QLabel('TFC address'))

        warning = QLabel('WARNING: ONLY type the address from Networked Computer.')
        warning.setWordWrap(True)
        warning.setStyleSheet(f'background: transparent; color: {TEXT_DANGER}; font-weight: 800;')
        form.addWidget(warning)

        self.address_input = AddressChunkInput()
        self.address_input.text_changed.connect(self._address_changed)
        self.address_input.full_address_paste_requested.connect(self._paste_address)
        self.address_input.input_rejected.connect(self._reject_address_input)
        self.address_input.focused_chunk_changed.connect(self._ensure_chunk_visible)
        form.addWidget(self.address_input)

        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setWordWrap(True)
        self._status.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        form.addWidget(self._status)
        form.addStretch(1)
        self._scroll.setWidget(content)
        self._pages.addWidget(self._scroll)

        confirmation_page = QWidget()
        confirmation_form = QVBoxLayout(confirmation_page)
        confirmation_form.setContentsMargins(18, 18, 18, 18)
        confirmation_form.setSpacing(12)

        self._instructions = QLabel()
        self._instructions.setTextFormat(Qt.TextFormat.PlainText)
        self._instructions.setWordWrap(True)
        self._instructions.setObjectName('mutedLabel')
        confirmation_form.addWidget(self._instructions)

        self._confirmation_label = QLabel()
        self._confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_form.addWidget(self._confirmation_label)

        self._confirmation_code = ConfirmationCodeInput()
        self._confirmation_code.completed.connect(self.confirmation_entered.emit)
        confirmation_form.addWidget(self._confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        self._confirmation_status = QLabel('Ready')
        self._confirmation_status.setTextFormat(Qt.TextFormat.PlainText)
        self._confirmation_status.setWordWrap(True)
        self._confirmation_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_form.addWidget(self._confirmation_status)

        self._resend_button = ActionButton('Resend Address Change')
        self._resend_button.clicked.connect(self.resend_requested.emit)
        confirmation_form.addWidget(self._resend_button, alignment=Qt.AlignmentFlag.AlignHCenter)
        self._receiver_delivery_countdown = ResendCountdown(self, accent_color)
        self._receiver_delivery_countdown.resend_requested.connect(self.resend_requested.emit)
        self.cancel_button.clicked.connect(self._receiver_delivery_countdown.stop)
        confirmation_form.addWidget(self._receiver_delivery_countdown)
        confirmation_form.addStretch(1)
        self._pages.addWidget(confirmation_page)
        self.set_accent_color(accent_color)
        self._address_changed('')

    @property
    def address(self) -> str:
        """Join the address text entered in the A-H fields."""
        return self.address_input.address_text()

    def _validation_error(self, address: str) -> O[str]:
        """Reject malformed addresses and the owning profile's identity."""
        try:
            validate_onion_addr(address, self.profile_pub_key.onion_address)
        except (CheckInputError, ValidationError) as error:
            return str(error)
        return None

    def _paste_address(self, address: str) -> None:
        """Validate the replacement against this profile before replacing the draft."""
        error = self._validation_error(address)
        if error is not None:
            self._status.setText(error)
            return
        self.address_input.set_address_text(address)

    def _reject_address_input(self) -> None:
        """Keep the address draft and report a rejected whole-value or chunk edit."""
        self.selected_address = None
        self.ok_button.setEnabled(False)
        self.ok_button.setProperty('readyToSend', 'false')
        self._status.setText('Error: Address input is too long or contains invalid characters.')

    def _address_changed(self, address: str) -> None:
        """Refresh validation and send input to the owning profile's migration cards."""
        self.selected_address = None

        error    = self._validation_error(address)
        complete = len(address) == FieldLength.ONION_ADDRESS
        color    = None

        if complete:
            color = TEXT_CAUTION if error else TEXT_NEW

        self.address_input.set_validation_color(color)
        self._status.setText(error if error and complete else '')
        self.ok_button.setEnabled(error is None)
        self.ok_button.setProperty('readyToSend', 'true' if error is None else 'false')
        self.ok_button.style().unpolish(self.ok_button)
        self.ok_button.style().polish(self.ok_button)
        self.address_input_changed.emit(address)

    def submit(self) -> None:
        """Submit the current address entry or delivery confirmation to the backend."""
        if self._pages.currentIndex() == 1:
            self.confirmation_entered.emit(self._confirmation_code.text())
            return
        error = self._validation_error(self.address)
        if error is not None:
            self._status.setText(error)
            return
        self.selected_address = OnionPublicKeyContact.from_onion_address(self.address)
        self.address_selected.emit()

    def set_status(self,
                   message            : str,
                   *,
                   focus_confirmation : bool = True,
                   ) -> None:
        """Display a backend failure without discarding the entered address."""
        if self._pages.currentIndex() == 1:
            self._confirmation_status.setText(message)
            if focus_confirmation:
                self._confirmation_code.selectAll()
                self._confirmation_code.setFocus()
        else:
            self._status.setText(message)

    def show_confirmation(self, *, from_receiver: bool) -> None:
        """Show the next program's code input after the backend starts that stage."""
        program = 'Receiver' if from_receiver else 'Relay'
        self._instructions.setText(f'Enter the confirmation code from {program} Program '
                                   'to confirm delivery of the contact address change.')
        self._confirmation_label.setText(f'Confirmation Code (from {program})')
        self._confirmation_status.setText('Ready')
        self._confirmation_code.clear()
        self._pages.setCurrentIndex(1)
        self.ok_button.setEnabled(True)
        self._confirmation_code.setFocus()
        self._resend_button.setVisible(not from_receiver)
        self._resend_button.setEnabled(not from_receiver)
        if from_receiver:
            self._receiver_delivery_countdown.start()
        else:
            self._receiver_delivery_countdown.stop()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop automatic delivery when the address-change form closes."""
        self._receiver_delivery_countdown.stop()
        super().closeEvent(event)

    def _ensure_chunk_visible(self, field: QWidget) -> None:
        """Keep the focused address chunk visible in a narrow right panel."""
        self._scroll.ensureWidgetVisible(field, 8, 12)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent to help and the form scrollbar."""
        configure_round_help_button(self.help_button, 'changeContactAddressHelpButton', accent_color)
        self._receiver_delivery_countdown.set_accent_color(accent_color)
        scroll_style = scroll_area_transparent_qss('QScrollArea#changeContactAddressScroll', accent_color)
        self._scroll.setStyleSheet(scroll_style + f'''
            QScrollArea#changeContactAddressScroll,
            QScrollArea#changeContactAddressScroll > QWidget,
            QScrollArea#changeContactAddressScroll > QWidget > QWidget {{
                background: {BG_0_CANVAS};
            }}
        ''')
