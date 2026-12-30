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

from typing import cast, Optional as O

from PySide6.QtCore import QRegularExpression, Qt, QTimer, Signal
from PySide6.QtGui import QFocusEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QComboBox, QDialog, QLabel, QLineEdit, QScrollArea, QVBoxLayout, QWidget

from src.common.exceptions import CheckInputError, SoftError, ValidationError
from src.common.statics import FieldLength, KexMethod, OnionAddress
from src.common.utils.validators import MAX_ONION_ADDRESS_INPUT_LENGTH, remove_onion_address_whitespace, validate_onion_addr
from src.gui.common.theme.colors import ACCENT, TEXT_DANGER, TEXT_MUTED
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.common.theme.qss import scroll_area_transparent_qss
from src.gui.common.widgets.chunked_input import ChunkBoxBase, ChunkGridInput
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.statics import ACCOUNT_CHUNK_SIZE, ADD_CONTACT_PLACEHOLDER_TITLE, CAUTION_TEXT_COLOR, NICK_MAX_LENGTH, SUCCESS_TEXT_COLOR


class AddressChunkBox(ChunkBoxBase):
    """One seven-character TFC address chunk input."""

    focus_received = Signal(object)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, validator: QRegularExpressionValidator) -> None:
        """Create an address chunk box."""
        super().__init__(ACCOUNT_CHUNK_SIZE, validator, max_paste_length=MAX_ONION_ADDRESS_INPUT_LENGTH)

        self.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.setFont(atkinson_mono_font(16))
        self.setStyleSheet(atkinson_mono_qss(16))

    def set_validation_color(self, color: O[str]) -> None:
        """Set address validation feedback color for the chunk text."""
        style = atkinson_mono_qss(16)
        if color is not None:
            style = f'{style} color: {color};'
        self.setStyleSheet(style)

    def focusInEvent(self, event: QFocusEvent) -> None:
        """Report the active field so the form can follow the caret."""
        super().focusInEvent(event)
        self.focus_received.emit(self)


class AddressChunkInput(ChunkGridInput):
    """Chunked Base32 TFC address input."""
    CHUNK_COUNT    = 8
    COLUMN_COUNT   = 2
    COLUMN_SPACING = 24

    text_changed                 = Signal(str)
    full_address_paste_requested = Signal(str)
    focused_chunk_changed        = Signal(object)

    def __init__(self) -> None:
        """Create the eight-chunk TFC address input grid."""
        super().__init__(ACCOUNT_CHUNK_SIZE, self.COLUMN_COUNT, horizontal_spacing=self.COLUMN_SPACING)

        self._allowed_chars: set[str] = set(OnionAddress.CHARSET)

        self.full_text_paste_requested.connect(self.full_address_paste_requested.emit)
        self.rebuild_fields(chunk_count       = self.CHUNK_COUNT,
                            validator_pattern = f'[a-zA-Z2-7]{{0,{ACCOUNT_CHUNK_SIZE}}}',
                            labels            = 'ABCDEFGH')

        for field in self._fields:
            # This grid's factory always constructs AccountChunkBox fields.
            cast(AddressChunkBox, field).focus_received.connect(self.focused_chunk_changed.emit)

    def address_text(self) -> str:
        """Return the TFC address as one address_text string."""
        return self.chunk_text().lower()

    def set_address_text(self, address: str) -> None:
        """Set chunk fields from full or partial address text."""
        try:
            address_text = remove_onion_address_whitespace(address).lower()
        except ValidationError:
            self.input_rejected.emit()
            return

        if len(address_text) > FieldLength.ONION_ADDRESS:
            self.input_rejected.emit()
            return
        self.set_chunk_text(address_text)

    def clear(self) -> None:
        """Clear all address chunk fields."""
        self.clear_chunks()

    def set_validation_color(self, color: O[str]) -> None:
        """Set validation feedback color for all address chunk fields."""
        for field in self._fields:
            cast(AddressChunkBox, field).set_validation_color(color)

    def setFocus(self, reason: Qt.FocusReason = Qt.FocusReason.OtherFocusReason) -> None:
        """Focus the first chunk input."""
        self.focus_first_chunk(reason)

    def _create_chunk_box(self, validator: QRegularExpressionValidator) -> AddressChunkBox:
        """Return a styled address chunk field."""
        return AddressChunkBox(validator)

    def _create_chunk_label(self, text: str) -> QLabel:
        """Return a styled address chunk label."""
        identifier_label = QLabel(text)
        identifier_label.setObjectName('mutedLabel')
        identifier_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        identifier_label.setFont(atkinson_mono_font(10, bold=True))
        identifier_label.setStyleSheet(f'color: {TEXT_MUTED}; {atkinson_mono_qss(10, bold=True)}')
        return identifier_label

    def _filter_chunk_text(self, text: str) -> str:
        """Return address input filtered to Base32 onion-address characters."""
        return ''.join(char.lower() for char in text if char.lower() in self._allowed_chars)

    def _changed_text(self) -> str:
        """Return the address_text address for text_changed."""
        return self.address_text()

    def _handle_full_text_paste(self, text: str) -> None:
        """Validate the complete address checksum before replacing any draft."""
        try:
            address = remove_onion_address_whitespace(text).lower()
            validate_onion_addr(address)
        except (CheckInputError, ValidationError):
            self.input_rejected.emit()
            return

        super()._handle_full_text_paste(address)


class AddContactDialog(QDialog):
    """Embedded form that collects a contact address, nick, and key-exchange type."""

    placeholder_changed = Signal(str, str)
    ok_enabled_changed  = Signal(bool)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent           : QWidget,
                 backend          : O[TransmitterBackend] = None,
                 initial_address  : str = '',
                 initial_nick     : str = '',
                 initial_kex_type : str = KexMethod.MLKEM1024_X448,
                 accent_color     : str = ACCENT,
                 profile_id_hex   : O[str] = None,
                 ) -> None:
        """Create the add-contact form and restore any saved draft values."""
        super().__init__(parent)

        self._backend        : O[TransmitterBackend] = backend
        self._profile_id_hex : O[str]                = profile_id_hex
        self._accent_color   : str                   = accent_color
        self._reveal_timer                           = QTimer(self)
        self._reveal_timer.setSingleShot(True)
        self._reveal_timer.timeout.connect(self._reveal_completed_address)

        self._add_contact_scroll : QScrollArea
        self._address            : AddressChunkInput
        self._address_status     : QLabel
        self._nick               : QLineEdit
        self._kex_type           : QComboBox

        self.setWindowTitle('Add Contact Address')
        self.setModal(False)
        self.setMinimumWidth(520)

        self._create_form()
        self._set_initial_values(initial_address, initial_nick, initial_kex_type)
        self._update_form_state()

    def _create_form(self) -> None:
        """Create the scrollable add-contact form."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self._add_contact_scroll = self._create_scroll_area()
        form_content = self._create_form_content()

        self._add_contact_scroll.setWidget(form_content)
        layout.addWidget(self._add_contact_scroll)

    def _create_scroll_area(self) -> QScrollArea:
        """Create the fixed-width form viewport and its accent-aware scrollbar."""
        scroll_area = QScrollArea()
        scroll_area.setObjectName('addContactScroll')
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll_area.setStyleSheet(self._scroll_style(self._accent_color))

        return scroll_area

    def _create_form_content(self) -> QWidget:
        """Create the address, nick, and key-exchange controls."""
        content     = QWidget()
        form_layout = QVBoxLayout(content)
        form_layout.setContentsMargins(18, 18, 18, 18)
        form_layout.setSpacing(8)

        self._add_address_fields(form_layout)
        self._add_nick_field(form_layout)
        self._add_key_exchange_field(form_layout)
        form_layout.addStretch(1)

        return content

    def _add_address_fields(self, form_layout: QVBoxLayout) -> None:
        """Add the security warning, chunked address input, and validation status."""
        form_layout.addWidget(QLabel('TFC address'))

        address_source_warning = QLabel('WARNING: ONLY type the address from Networked Computer.')
        address_source_warning.setWordWrap(True)
        address_source_warning.setStyleSheet(f'background: transparent; color: {TEXT_DANGER}; font-weight: 800;')
        form_layout.addWidget(address_source_warning)

        self._address = AddressChunkInput()
        self._address.text_changed.connect(self._address_changed)
        self._address.full_address_paste_requested.connect(self._paste_address)
        self._address.input_rejected.connect(self._reject_identity_input)
        self._address.focused_chunk_changed.connect(self._ensure_address_chunk_visible)
        form_layout.addWidget(self._address)

        self._address_status = QLabel('')
        self._address_status.setTextFormat(Qt.TextFormat.PlainText)
        self._address_status.setWordWrap(True)
        self._address_status.setStyleSheet(f'background: transparent; color: {CAUTION_TEXT_COLOR};')
        self._address_status.setVisible(False)
        form_layout.addWidget(self._address_status)

    def _add_nick_field(self, form_layout: QVBoxLayout) -> None:
        """Add the optional contact-nick input."""
        form_layout.addWidget(QLabel('Nick'))
        self._nick = QLineEdit()
        self._nick.setValidator(QRegularExpressionValidator(QRegularExpression(f'.{{0,{NICK_MAX_LENGTH}}}'), self._nick))
        self._nick.inputRejected.connect(self._reject_identity_input)
        self._nick.setPlaceholderText('Nick')
        self._nick.textChanged.connect(self._update_form_state)
        form_layout.addWidget(self._nick)

    def _add_key_exchange_field(self, form_layout: QVBoxLayout) -> None:
        """Add the supported key-exchange selector."""
        form_layout.addWidget(QLabel('Key exchange'))
        self._kex_type = QComboBox()
        self._kex_type.addItems([KexMethod.MLKEM1024_X448, KexMethod.PSK])
        self._kex_type.setFixedWidth(180)
        form_layout.addWidget(self._kex_type, alignment=Qt.AlignmentFlag.AlignLeft)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to Add Contact controls."""
        self._accent_color = accent_color
        self._add_contact_scroll.setStyleSheet(self._scroll_style(accent_color))

    @staticmethod
    def _scroll_style(accent_color: str) -> str:
        """Return accent-aware Add Contact scroll styling."""
        return scroll_area_transparent_qss('QScrollArea#addContactScroll', accent_color)

    @property
    def nick(self) -> str:
        """Return the dialog nick."""
        return self._nick.text().strip() or self.address[:FieldLength.ONION_ADDRESS_TRUNC]

    @property
    def entered_nick(self) -> str:
        """Return the user-entered nick without applying the address fallback."""
        return self._nick.text().strip()

    @property
    def placeholder_title(self) -> str:
        """Return the draft contact-list title for this contact."""
        return (self._nick.text().strip()
                or self.address[:FieldLength.ONION_ADDRESS_TRUNC]
                or ADD_CONTACT_PLACEHOLDER_TITLE)

    @property
    def address(self) -> str:
        """Return the dialog address."""
        return self._address.address_text()

    @property
    def kex_type(self) -> str:
        """Return the selected key exchange."""
        return self._kex_type.currentText()

    @property
    def can_submit(self) -> bool:
        """Return True when the current address can be submitted."""
        return self._address_validation_error(self.address) is None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _update_form_state(self) -> None:
        """Update address feedback, submit availability, and the draft list row."""
        validation_error = self._address_validation_error(self.address)
        status = ''
        if validation_error is not None and len(self.address) == FieldLength.ONION_ADDRESS:
            status = validation_error

        if len(self.address) != FieldLength.ONION_ADDRESS:
            self._address.set_validation_color(None)
        elif validation_error is not None:
            self._address.set_validation_color(CAUTION_TEXT_COLOR)
        else:
            self._address.set_validation_color(SUCCESS_TEXT_COLOR)

        self._set_address_status(status)
        self.ok_enabled_changed.emit(validation_error is None)
        self.placeholder_changed.emit(self.placeholder_title, self.address)

    def _set_initial_values(self, address: str, nick: str, kex_type: str) -> None:
        """Restore add-contact form values when returning from an intermediate view."""
        if address:
            self._address.set_address_text(address)
        if nick:
            self._nick.setText(nick)

        kex_index = self._kex_type.findText(kex_type)
        if kex_index >= 0:
            self._kex_type.setCurrentIndex(kex_index)

    def _address_changed(self, address: str) -> None:
        """Queue partial address feedback and update OK state."""
        self._update_form_state()
        if len(address) == FieldLength.ONION_ADDRESS:
            self._reveal_timer.start(0)
        if self._backend is None:
            return

        # A new profile has no public key until contact creation commits. Avoid
        # sending comparison feedback under the unrelated active sidebar profile.
        if self._profile_id_hex == '':
            return

        # Relay-side comparison feedback is best effort and never authorizes submission.
        try:
            if self._profile_id_hex is None:
                self._backend.queue_partial_tfc_address(address)
            else:
                self._backend.queue_partial_tfc_address(address, self._profile_id_hex)
        except (RuntimeError, ValueError, OSError, SoftError):
            return

    def _ensure_address_chunk_visible(self, field: QWidget) -> None:
        """Scroll the focused address input row into view."""
        margin = 12
        self._add_contact_scroll.ensureWidgetVisible(field, 8, margin)

        # Qt can leave a nested chunk field clipped by a pixel after the
        # focus change, so finish the scroll using viewport coordinates.
        viewport  = self._add_contact_scroll.viewport()
        scrollbar = self._add_contact_scroll.verticalScrollBar()
        top       = field.mapTo(viewport, field.rect().topLeft()).y()
        bottom    = field.mapTo(viewport, field.rect().bottomLeft()).y()
        if bottom >= viewport.height() - margin:
            scrollbar.setValue(scrollbar.value() + bottom - viewport.height() + margin + 1)
        elif top < margin:
            scrollbar.setValue(scrollbar.value() + top - margin)

    def _reveal_completed_address(self) -> None:
        """Reveal validation feedback or the remaining fields after address entry."""
        address = self.address
        if len(address) != FieldLength.ONION_ADDRESS:
            return

        if self._address_validation_error(address) is not None:
            self._add_contact_scroll.ensureWidgetVisible(self._address_status, 8, 12)
            return

        scrollbar = self._add_contact_scroll.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def _paste_address(self, address: str) -> None:
        """Replace the draft with a checksum-validated address allowed by this profile."""
        validation_error = self._address_validation_error(address)
        if validation_error is not None:
            self.ok_enabled_changed.emit(False)
            self._set_address_status(validation_error)
            return

        self._address.set_address_text(address)

    def _reject_identity_input(self) -> None:
        """Keep the draft and report a rejected address chunk or nickname edit."""
        self.ok_enabled_changed.emit(False)
        self._set_address_status('Error: Input is too long or contains invalid characters.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def submit(self) -> None:
        """Accept only when the address validates against the current backend state."""
        validation_error = self._address_validation_error(self.address)
        if validation_error is not None:
            self.ok_enabled_changed.emit(False)
            self._set_address_status(validation_error)
            self._address.setFocus()
            return

        self.accept()

    def _address_validation_error(self, address: str) -> O[str]:
        """Return validation error for the current address, if any."""
        own_address = self._backend.onion_service.onion_addr_user if self._backend is not None else None

        try:
            address_text = remove_onion_address_whitespace(address).lower()
            validate_onion_addr(address_text, own_address)
        except (CheckInputError, ValidationError) as error:
            return str(error)

        if (self._backend is not None
                and any(contact.address == address_text
                        for contact in self._backend.list_contacts())):
            return 'Error: This address is already a contact on the selected profile.'

        return None

    def _set_address_status(self, message: str) -> None:
        """Render address validation status."""
        self._address_status.setText(message)
        self._address_status.setVisible(bool(message))

    def focus_address(self) -> None:
        """Focus the first address chunk."""
        self._address.setFocus()
