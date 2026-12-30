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

from collections.abc import Callable
from datetime import datetime
from typing import Optional as O

from PySide6.QtCore import QRegularExpression, Qt, Signal
from PySide6.QtGui import QMouseEvent, QRegularExpressionValidator
from PySide6.QtWidgets import QApplication, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import FieldLength, OnionAddress
from src.common.utils.validators import validate_onion_addr
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_1_PANEL,
    STATUS_ONLINE,
    TEXT_CAUTION,
    TEXT_DANGER,
    TEXT_DISABLED,
    TEXT_ERROR,
    TEXT_NEW,
    TEXT_NORMAL,
)
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle, IconButton
from src.gui.common.widgets.chrome import Panel
from src.gui.common.widgets.confirmation import ConfirmationCodeLabel
from src.gui.common.widgets.popover import PopoverBase

MANUAL_CONTACT_REQUEST_INSTRUCTIONS = (
    'Relay Program helps you spot typos for addresses you manually type to Transmitter Program.\n'
    'To make this possible for externally added addresses (i.e. when there was no contact request)\n'
    'you can paste the address below and click it to get feedback when adding it to Transmitter.'
)

SHARED_CONTACT_IDENTITY_WARNING = (
    'WARNING: This address may not belong to the person your contact claims it belongs to. '
    'It could even belong to the contact. Verify the fingerprints over an authenticated channel '
    'with the new contact to ensure the address belongs to correct person.'
)
EXISTING_CONTACT_NOTICE = 'This TFC Address ({address} ?) is already a contact of this profile.'

ACCOUNT_CHUNK_SIZE     = 7
ACCOUNT_CHUNK_COUNT    = 8
INCORRECT_ACCOUNT_MARK = '&#816;'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    Backend connection: address feedback                   │
# └───────────────────────────────────────────────────────────────────────────┘

def filter_tfc_address(address: str) -> str:
    """Return lowercase Base32 TFC-address characters from editable GUI text."""
    allowed_chars = set(OnionAddress.CHARSET)
    return ''.join(char.lower() for char in address if char.lower() in allowed_chars)


def address_chunks(address: str) -> list[str]:
    """Return the eight fixed-width chunks used to display a TFC address."""
    filtered_address = filter_tfc_address(address)

    chunks = [filtered_address[index:index + ACCOUNT_CHUNK_SIZE]
              for index in range(0, FieldLength.ONION_ADDRESS, ACCOUNT_CHUNK_SIZE)]

    return chunks + [''] * (ACCOUNT_CHUNK_COUNT - len(chunks))


def partial_address_chunks(partial_address: str) -> list[str]:
    """Return fixed-width chunks from partial Transmitter address input."""
    partial = filter_tfc_address(partial_address)[:FieldLength.ONION_ADDRESS]
    chunks  = [partial[index:index + ACCOUNT_CHUNK_SIZE]
               for index in range(0, FieldLength.ONION_ADDRESS, ACCOUNT_CHUNK_SIZE)]
    return chunks + [''] * (ACCOUNT_CHUNK_COUNT - len(chunks))


def set_address_chunk_feedback(label         : QLabel,
                               chunk         : str,
                               partial_chunk : str,
                               has_feedback  : bool
                               ) -> None:
    """Highlight correct and incorrect characters in one address chunk."""
    if not has_feedback:
        label.setText(html.escape(chunk))
        return

    fragments: list[str] = []
    for index, char in enumerate(chunk):
        if index >= len(partial_chunk):    fragments.append(_address_feedback_fragment(char, TEXT_NORMAL))
        elif partial_chunk[index] == char: fragments.append(_address_feedback_fragment(char, STATUS_ONLINE))
        else:                              fragments.append(_address_feedback_fragment(char, TEXT_ERROR, incorrect=True))
    label.setText(''.join(fragments))


def _address_feedback_fragment(char: str, color: str, *, incorrect: bool = False) -> str:
    """Return one escaped address character with accessible error marking."""
    # Qt rich text anchors the combining mark to the following incorrect glyph.
    prefix = INCORRECT_ACCOUNT_MARK if incorrect else ''
    return f'<span style="color:{color};">{prefix}{html.escape(char)}</span>'


def contact_request_key(address: str, profile_address: str = '') -> tuple[str, str]:
    """Return the Relay GUI identity for one profile-scoped request."""
    return str(profile_address), filter_tfc_address(address)


def shift_is_held() -> bool:
    """Return True when Shift is currently pressed."""
    return bool(QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    Styling / presentation: request cards                  │
# └───────────────────────────────────────────────────────────────────────────┘

class ContactRequestListArea(QWidget):
    """Contact request list background that clears card selection."""

    background_clicked = Signal()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Clear the current contact request selection on empty background clicks."""
        if event.button() == Qt.MouseButton.LeftButton:
            self.background_clicked.emit()
            event.accept()
            return

        super().mouseReleaseEvent(event)


class ContactRequestCard(Panel):
    """TFC address card with optional live input feedback."""

    clicked = Signal()
    delete_requested = Signal()
    whois_requested = Signal(str)

    def __init__(self,
                 address                 : str,
                 timestamp               : O[datetime]         = None,
                 show_copy_button        : bool                = False,
                 title_text              : O[str]              = None,
                 accent_color            : str                 = ACCENT,
                 profile_address         : str                 = '',
                 source_address          : str                 = '',
                 show_identity_warning   : bool                = False,
                 existing_contact_notice : bool                = False,
                 confirmation_code       : O[ConfirmationCode] = None,
                 ) -> None:
        """Create a contact-request or existing-contact card."""
        super().__init__()
        self.setObjectName('contactRequestCard')
        self.confirmation_code = confirmation_code

        self.address         : str = address
        self.profile_address : str = profile_address
        self.source_address  : str = source_address

        self._accent_color                  : str            = accent_palette(accent_color)[0]
        self._selected                      : bool           = False
        self._existing_contact_notice       : bool           = existing_contact_notice
        self._chunk_labels                  : list[QLabel]   = []
        self._whois_button                  : O[QPushButton] = None
        self._existing_contact_whois_button : O[QPushButton] = None
        self._delete_button                 : IconButton

        self._confirmation_code_label : O[ConfirmationCodeLabel] = None
        self.setCursor(Qt.CursorShape.ArrowCursor if existing_contact_notice else Qt.CursorShape.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        # Present origin and card actions before identity warnings and address chunks.
        layout.addLayout(self._create_header(timestamp, title_text, show_copy_button))
        if existing_contact_notice:
            layout.addWidget(self._create_existing_contact_notice())
        if show_identity_warning:
            layout.addWidget(self._create_identity_warning())
        layout.addLayout(self._create_address_grid())
        if confirmation_code is not None:
            self.set_confirmation_code(confirmation_code)

        self.set_selected(False)
        self.render_feedback('')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Contact Request Card Content                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_confirmation_code(self, code: ConfirmationCode) -> None:
        """Add or refresh the delivery code while retaining this card and its selection."""
        code_label = self._confirmation_code_label
        if code_label is None:
            layout = self.layout()
            if layout is None:
                raise RuntimeError('Contact request card has no layout.')

            caption = QLabel('Confirmation code (to Transmitter)')
            caption.setObjectName('mutedLabel')
            caption.setStyleSheet('background: transparent;')
            caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(caption)

            code_label = ConfirmationCodeLabel()
            layout.addWidget(code_label)
            self._confirmation_code_label = code_label
        code_label.setText(code.hr_code)
        self.confirmation_code = code

    def _create_header(self,
                       timestamp        : O[datetime],
                       title_text       : O[str],
                       show_copy_button : bool,
                       ) -> QHBoxLayout:
        """Create request origin text and copy/delete actions."""
        header_layout = QHBoxLayout()
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        # Distinguish directly received requests from addresses shared by a contact.
        if self.source_address:
            header_layout.addWidget(self._shared_contact_title(timestamp), stretch=1)
        else:
            title = QLabel(title_text or self._title_text(timestamp))
            title.setTextFormat(Qt.TextFormat.PlainText)
            title.setObjectName('mutedLabel')
            title.setProperty('role', 'panelFill')
            title.setWordWrap(True)
            title.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            title.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            header_layout.addWidget(title, stretch=1)

        self._delete_button = IconButton('X', 'Delete contact request')
        self._delete_button.setProperty('variant', 'danger')
        self._delete_button.setFixedSize(self._delete_button.sizeHint())
        self._delete_button.setStyleSheet('QPushButton[role="icon"][variant="danger"] { font-size: 18px; }')
        self._delete_button.clicked.connect(self._request_deletion)

        if show_copy_button:
            copy_button = ActionButton('Copy')
            copy_button.setObjectName('contactRequestCopyButton')
            copy_button.setStyleSheet('''
                QPushButton#contactRequestCopyButton {
                    min-height: 26px;
                    max-height: 34px;
                    padding: 0 12px;
                }
            ''')
            copy_button.setFixedHeight(self._delete_button.sizeHint().height())
            copy_button.clicked.connect(self._copy_address)
            header_layout.addWidget(copy_button)

        header_layout.addWidget(self._delete_button)
        return header_layout

    def _create_existing_contact_notice(self) -> QWidget:
        """Create the warning that a shared address is already a known contact."""
        notice = QWidget()
        notice.setObjectName('contactRequestExistingNotice')
        notice.setProperty('role', 'panelFill')
        notice.setStyleSheet(f'QWidget#contactRequestExistingNotice QLabel {{ color: {TEXT_NEW}; }}')

        truncated_address = self.address[:FieldLength.ONION_ADDRESS_TRUNC]
        notice.setAccessibleName(EXISTING_CONTACT_NOTICE.format(address=truncated_address))

        notice_layout = QHBoxLayout(notice)
        notice_layout.setContentsMargins(0, 0, 0, 0)
        notice_layout.setSpacing(2)

        # Keep the WHOIS action inline so it clearly resolves the highlighted address.
        notice_prefix = QLabel('This TFC Address (')
        notice_prefix.setProperty('role', 'panelFill')
        notice_prefix.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        notice_layout.addWidget(notice_prefix)

        existing_address = QLabel(truncated_address)
        existing_address.setObjectName('contactRequestExistingAddress')
        existing_address.setProperty('role', 'panelFill')
        existing_address.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        notice_layout.addWidget(existing_address)

        existing_contact_whois_button = self._create_whois_button(
            'contactRequestExistingWhoisButton',
            'Ask Receiver Program to identify this address',
            self._request_existing_contact_whois)
        self._existing_contact_whois_button = existing_contact_whois_button
        notice_layout.addWidget(existing_contact_whois_button)

        notice_suffix = QLabel(') is already a contact of this profile.')
        notice_suffix.setProperty('role', 'panelFill')
        notice_suffix.setWordWrap(True)
        notice_suffix.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        notice_suffix.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        notice_layout.addWidget(notice_suffix, stretch=1)
        return notice

    @staticmethod
    def _create_identity_warning() -> QLabel:
        """Create the warning shown for an address shared by another contact."""
        warning = QLabel(SHARED_CONTACT_IDENTITY_WARNING)
        warning.setObjectName('contactRequestIdentityWarning')
        warning.setProperty('role', 'panelFill')
        warning.setWordWrap(True)
        warning.setStyleSheet(f'color: {TEXT_DANGER}; font-weight: 700;')
        warning.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        return warning

    def _create_address_grid(self) -> QGridLayout:
        """Create labeled address chunks used for Transmitter typing feedback."""
        chunk_grid = QGridLayout()
        chunk_grid.setHorizontalSpacing(24)
        chunk_grid.setVerticalSpacing(8)

        guide_font = atkinson_mono_font(10, bold=True)
        chunk_font = atkinson_mono_font(16)

        for index, identifier in enumerate('ABCDEFGH'):
            row    = (index // 2) * 2
            column = index % 2

            identifier_label = QLabel(identifier)
            identifier_label.setProperty('role', 'contactRequestGuide')
            identifier_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            identifier_label.setFont(guide_font)
            identifier_label.setStyleSheet(atkinson_mono_qss(10, bold=True))
            identifier_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            chunk_grid.addWidget(identifier_label, row, column)

            chunk_label = QLabel('')
            chunk_label.setProperty('role', 'contactRequestChunk')
            chunk_label.setFont(chunk_font)
            chunk_label.setStyleSheet(atkinson_mono_qss(16))
            chunk_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            chunk_label.setMinimumWidth(96)
            chunk_label.setTextFormat(Qt.TextFormat.RichText)
            chunk_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            chunk_grid.addWidget(chunk_label, row + 1, column)
            self._chunk_labels.append(chunk_label)

        for column in range(2):
            chunk_grid.setColumnStretch(column, 1)

        return chunk_grid

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_selected(self, selected: bool) -> None:
        """Show selected state with an accent dashed border."""
        self._selected = selected and not self._existing_contact_notice
        self._apply_selection_style()

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to the selected outline."""
        self._accent_color = accent_palette(accent_color)[0]
        self._apply_whois_button_style()
        self._apply_selection_style()

    def _shared_contact_title(self, timestamp: O[datetime]) -> QWidget:
        """Return an inline shared-contact title with sender WHOIS action."""
        title = QWidget()
        title.setProperty('role', 'panelFill')
        title_layout = QHBoxLayout(title)
        title_layout.setContentsMargins(0, 0, 0, 0)
        title_layout.setSpacing(2)

        timestamp_text = timestamp.strftime('%H:%M:%S') if timestamp is not None else 'Received'
        prefix = QLabel(f'{timestamp_text} - ')
        prefix.setObjectName('mutedLabel')
        prefix.setProperty('role', 'panelFill')
        prefix.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        title_layout.addWidget(prefix)

        sender = QLabel(self.source_address[:FieldLength.ONION_ADDRESS_TRUNC])
        sender.setObjectName('contactRequestSourceAddress')
        sender.setProperty('role', 'panelFill')
        sender.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        title_layout.addWidget(sender)

        whois_button = self._create_whois_button(
            'contactRequestWhoisButton',
            'Ask Receiver Program to identify this address',
            self._request_source_whois)
        self._whois_button = whois_button
        title_layout.addWidget(whois_button)

        shared = self.address[:FieldLength.ONION_ADDRESS_TRUNC]
        suffix = QLabel(f'shared you the TFC address of their contact ({shared}).')
        suffix.setObjectName('mutedLabel')
        suffix.setProperty('role', 'panelFill')
        suffix.setWordWrap(True)
        suffix.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        suffix.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        title_layout.addWidget(suffix, stretch=1)
        return title

    def _create_whois_button(self,
                             object_name : str,
                             tooltip     : str,
                             callback    : Callable[[bool], None],
                             ) -> QPushButton:
        """Create an inline question-mark WHOIS button for one address."""
        button = QPushButton('?')
        button.setObjectName(object_name)
        button.setProperty('role', 'contactRequestWhois')
        button.setToolTip(tooltip)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setFixedSize(20, 22)
        button.clicked.connect(callback)
        self._apply_whois_button_style(button)
        return button

    def _request_deletion(self, _checked: bool = False) -> None:
        """Forward deletion intent without exposing the card's button."""
        self.delete_requested.emit()

    def _request_source_whois(self, _checked: bool = False) -> None:
        """Request Receiver identification of the contact who shared an address."""
        self.whois_requested.emit(self.source_address)

    def _request_existing_contact_whois(self, _checked: bool = False) -> None:
        """Request Receiver identification of an already-known shared address."""
        self.whois_requested.emit(self.address)

    def _apply_whois_button_style(self, button: O[QPushButton] = None) -> None:
        """Apply the active accent to one or every inline WHOIS button."""
        if button is None:
            for whois_button in (self._whois_button, self._existing_contact_whois_button):
                if whois_button is not None:
                    self._apply_whois_button_style(whois_button)
            return
        accent, accent_highlight, _accent_muted = accent_palette(self._accent_color)
        button.setStyleSheet(f'''
            QPushButton[role="contactRequestWhois"] {{
                min-width: 20px;
                max-width: 20px;
                min-height: 22px;
                max-height: 22px;
                padding: 0;
                border: none;
                border-radius: 3px;
                background: transparent;
                color: {accent};
                font-size: 16px;
                font-weight: 700;
            }}
            QPushButton[role="contactRequestWhois"]:hover {{
                background: transparent;
                color: {accent_highlight};
            }}
            QPushButton[role="contactRequestWhois"]:pressed {{
                background: transparent;
                color: {accent};
            }}
        ''')

    def _apply_selection_style(self) -> None:
        """Render the selected-card outline."""
        if self._selected:
            self.setStyleSheet('QFrame#contactRequestCard {'
                               f'background: {BG_1_PANEL};'
                               f'border: 1px dashed {self._accent_color};'
                               'border-radius: 8px;'
                               '}')
        else:
            self.setStyleSheet('')

    def render_feedback(self, partial_address: str) -> None:
        """Render address chunks with optional partial-input feedback."""
        display_chunks = address_chunks(self.address)
        partial_chunks = partial_address_chunks(partial_address)
        has_feedback   = bool(partial_address)

        for index, chunk_label in enumerate(self._chunk_labels):
            set_address_chunk_feedback(chunk_label,
                                       display_chunks[index],
                                       partial_chunks[index],
                                       has_feedback)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Select this card on left-button release."""
        if not self._existing_contact_notice and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            event.accept()
            return

        super().mouseReleaseEvent(event)

    def _copy_address(self, _checked: bool = False) -> None:
        """Copy the contact request address to the clipboard."""
        QApplication.clipboard().setText(self.address)

    @property
    def delete_button(self) -> QPushButton:
        """Return the button used as deletion-popover anchor."""
        return self._delete_button

    @property
    def is_existing_contact_notice(self) -> bool:
        """Return True for a shared-account-already-known card."""
        return self._existing_contact_notice

    @staticmethod
    def _title_text(timestamp: O[datetime]) -> str:
        """Return the contact request title."""
        if timestamp is None:
            return 'Manual address'
        return f'Received {timestamp.strftime("%Y-%m-%d %H:%M:%S")}'


class ManualContactRequestCard(Panel):
    """Inline card for adding a contact-request address manually."""
    address_ready    = Signal(str)
    delete_requested = Signal()

    def __init__(self,
                 own_address     : str = '',
                 profile_address : str = '',
                 ) -> None:
        """Create the manual TFC-account input card."""
        super().__init__()
        self._address        : str = ''
        self._own_address    : str = filter_tfc_address(own_address)
        self.profile_address : str = profile_address

        self._delete_button : IconButton
        self._address_input : QLineEdit
        self._status        : QLabel

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        # Explain the manual workflow before collecting and validating the address.
        layout.addLayout(self._create_header())
        layout.addWidget(self._create_instructions())
        self._create_address_entry(layout)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Manual Account Entry Card                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_header(self) -> QHBoxLayout:
        """Create the manual-entry title and deletion action."""
        header_layout = QHBoxLayout()
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        title = QLabel('Add Address Manually')
        title.setObjectName('pageTitle')
        title.setProperty('role', 'panelFill')
        header_layout.addWidget(title)
        header_layout.addStretch(1)

        self._delete_button = IconButton('X', 'Delete manual contact request')
        self._delete_button.setProperty('variant', 'danger')
        self._delete_button.setFixedSize(self._delete_button.sizeHint())
        self._delete_button.setStyleSheet('QPushButton[role="icon"][variant="danger"] { font-size: 18px; }')
        self._delete_button.clicked.connect(self._request_deletion)
        header_layout.addWidget(self._delete_button)
        return header_layout

    @staticmethod
    def _create_instructions() -> QLabel:
        """Create guidance for addresses added outside a received request."""
        instructions = QLabel(MANUAL_CONTACT_REQUEST_INSTRUCTIONS)
        instructions.setObjectName('pageSubtitle')
        instructions.setProperty('role', 'panelFill')
        instructions.setWordWrap(True)
        instructions.setMinimumHeight(instructions.fontMetrics().lineSpacing() * 4)
        instructions.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        return instructions

    def _create_address_entry(self, layout: QVBoxLayout) -> None:
        """Create the validated address field and its status line."""
        self._address_input = QLineEdit()
        self._address_input.setMinimumWidth(560)
        self._address_input.setMaxLength(FieldLength.ONION_ADDRESS)
        self._address_input.setPlaceholderText('Contacts: 56-char TFC address')
        self._address_input.setValidator(QRegularExpressionValidator(
            QRegularExpression(f'[{OnionAddress.CHARSET}]{{0,{FieldLength.ONION_ADDRESS}}}'),
            self,
        ))
        self._address_input.textChanged.connect(self._validate)
        layout.addWidget(self._address_input)

        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setProperty('role', 'panelFill')
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        layout.addWidget(self._status)

    @property
    def address(self) -> str:
        """Return the accepted TFC address."""
        return self._address

    @property
    def delete_button(self) -> QPushButton:
        """Return the button used as deletion-popover anchor."""
        return self._delete_button

    @property
    def is_empty(self) -> bool:
        """Return True while no address characters have been entered."""
        return not filter_tfc_address(self._address_input.text())

    def focus_address_input(self) -> None:
        """Give keyboard focus to the manual TFC-account field."""
        self._address_input.setFocus(Qt.FocusReason.OtherFocusReason)

    def _request_deletion(self, _checked: bool = False) -> None:
        """Forward deletion intent without exposing the manual card's button."""
        self.delete_requested.emit()

    def _validate(self, text: str) -> None:
        """Accept automatically once the entered address is valid."""
        filtered_address = filter_tfc_address(text)

        if len(filtered_address) < FieldLength.ONION_ADDRESS:
            self._set_status(f'{len(filtered_address)}/{FieldLength.ONION_ADDRESS}')
            return

        try:
            validate_onion_addr(filtered_address)
        except (CheckInputError, ValidationError) as error:
            self._set_status(str(error), error=True)
            return

        if filtered_address == self._own_address:
            self._set_status('Can not add own TFC address.', error=True)
            return

        self._address = filtered_address
        self.address_ready.emit(filtered_address)

    def _set_status(self, message: str, *, error: bool = False) -> None:
        """Set manual address validation status."""
        self._status.setStyleSheet(f'color: {TEXT_CAUTION};' if error else '')
        self._status.setText(message)

    def set_status(self, message: str, *, error: bool = False) -> None:
        """Set externally produced validation status."""
        self._set_status(message, error=error)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Contact Request Deletion                         │
# └───────────────────────────────────────────────────────────────────────────┘

class ContactRequestDeletePopover(PopoverBase):
    """Confirmation popover for deleting a contact-request entry."""

    deletion_confirmed = Signal()

    def __init__(self,
                 parent  : QWidget,
                 title   : str,
                 message : str,
                 ) -> None:
        """Create the delete confirmation popover."""
        super().__init__(parent,
                         title       = title,
                         object_name = 'contactRequestDeletePopover',
                         arrow_tip_x = 0)

        # Keep the confirmation surface visually distinct from the card beneath it.
        self.setMinimumWidth(330)
        self.setStyleSheet(f'''
            QWidget#contactRequestDeletePopover,
            QWidget#contactRequestDeletePopover QWidget[role="deletePopoverActions"] {{
                background: transparent;
            }}
            QWidget#contactRequestDeletePopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#contactRequestDeletePopover QLabel#pageSubtitle {{
                color: {TEXT_DISABLED};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 18, 20, 18)
        layout.setSpacing(12)

        # Explain the destructive action before presenting its cancel/delete choices.
        title_label = QLabel(title)
        title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)

        message_label = QLabel(message)
        message_label.setTextFormat(Qt.TextFormat.PlainText)
        message_label.setObjectName('pageSubtitle')
        message_label.setWordWrap(True)
        layout.addWidget(message_label)

        buttons = QWidget()
        buttons.setProperty('role', 'deletePopoverActions')
        button_layout = QHBoxLayout(buttons)
        button_layout.setContentsMargins(0, 0, 0, 0)
        button_layout.setSpacing(8)
        button_layout.addStretch(1)

        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.close)
        button_layout.addWidget(cancel_button)

        delete_button = ActionButton('Delete', ButtonStyle.DESTRUCTIVE)
        delete_button.clicked.connect(self._confirm_deletion)
        button_layout.addWidget(delete_button)

        layout.addWidget(buttons)

    def _confirm_deletion(self, _checked: bool = False) -> None:
        """Close the popover before forwarding confirmed deletion intent."""
        self.close()
        self.deletion_confirmed.emit()
