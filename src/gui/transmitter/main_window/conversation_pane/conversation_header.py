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
from html import escape
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QEvent, QPoint, Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.statics import FieldLength
from src.gui.common.widgets.buttons import ActionButton, add_menu_button_action, IconButton, RoundedMenu
from src.gui.common.widgets.chrome import ClickableLabel, show_clipped_title_tooltip, truncate_name
from src.gui.common.widgets.icons import text_icon, traffic_masking_icon
from src.gui.transmitter.common import configure_round_help_button, trust_level_color
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.statics import (
    ADD_CONTACT_PLACEHOLDER_TITLE,
    BLOCKED_CONTACT_PLACEHOLDER,
    CONVERSATION_IDENTIFIER_SPACING,
)

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


def _as_transmitter_window(mixin: 'ConversationHeaderMixin') -> 'TransmitterMainWindow':
    """Narrow the header mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class ContactNameLabel(ClickableLabel):
    """Clickable title that opens contact or group details."""

    def __init__(self) -> None:
        """Create the conversation title label."""
        super().__init__('No contact selected')
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setObjectName('pageTitle')
        self.setProperty('role', 'panelFill')
        self.setCursor(Qt.CursorShape.ArrowCursor)

    def event(self, event: QEvent) -> bool:
        """Reveal a clipped conversation title when the user hovers over it."""
        if show_clipped_title_tooltip(self, event):
            return True

        return super().event(event)


class ConversationHeader(QWidget):
    """Header for selected contact, group, or embedded workflow."""

    search_requested       = Signal()
    load_history_requested = Signal()

    def __init__(self,
                 accent_color                   : str,
                 open_contact_details           : Callable[[], None],
                 go_back_from_psk_disclaimer    : Callable[[], None],
                 proceed_from_psk_disclaimer    : Callable[[], None],
                 cancel_add_contact             : Callable[[], None],
                 submit_add_contact             : Callable[[], None],
                 cancel_group_form              : Callable[[], None],
                 submit_group_form              : Callable[[], None],
                 open_add_contact_help          : Callable[[], None],
                 accept_key_exchange_public_key : Callable[[], None],
                 open_key_exchange_help         : Callable[[], None],
                 return_from_special_window     : Callable[[], None],
                 activate_key_header_button     : Callable[[], None],
                 toggle_traffic_masking         : Callable[[], None],
                 ) -> None:
        """Create the conversation header controls."""
        super().__init__()
        self.setProperty('role', 'panelFill')

        # Declare the controls shared with the composed conversation pane.
        self.conversation_title            : ContactNameLabel
        self.complete_migration_button     : ActionButton
        self.psk_disclaimer_go_back_button : ActionButton
        self.psk_disclaimer_proceed_button : ActionButton
        self.add_contact_cancel_button     : ActionButton
        self.add_contact_ok_button         : QPushButton
        self.group_cancel_button           : ActionButton
        self.group_submit_button           : ActionButton
        self.add_contact_help_button       : QPushButton
        self.key_exchange_menu_button      : IconButton
        self.key_exchange_ok_button        : QPushButton
        self.key_exchange_help_button      : QPushButton
        self.return_button                 : ActionButton
        self.verification_button           : IconButton
        self.traffic_masking_button        : IconButton

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(CONVERSATION_IDENTIFIER_SPACING)

        # Keep workflow actions beside the active conversation identity.
        title_row = QWidget()
        title_row.setProperty('role', 'panelFill')
        title_layout = QHBoxLayout(title_row)
        title_layout.setContentsMargins(0, 0, 0, 0)
        title_layout.setSpacing(8)

        self._add_conversation_title(title_layout, open_contact_details)

        self._add_psk_disclaimer_actions(title_layout,
                                         go_back_from_psk_disclaimer,
                                         proceed_from_psk_disclaimer)

        self._add_contact_actions(title_layout,
                                  cancel_add_contact,
                                  submit_add_contact,
                                  open_add_contact_help,
                                  accent_color)

        self._add_group_actions(title_layout, cancel_group_form, submit_group_form)

        self._add_key_exchange_actions(title_layout,
                                       accept_key_exchange_public_key,
                                       open_key_exchange_help,
                                       accent_color)

        self._add_conversation_actions(title_layout,
                                       return_from_special_window,
                                       activate_key_header_button,
                                       toggle_traffic_masking)

        layout.addWidget(title_row)

        # Reserve a stable second line for address, group, and workflow context.
        self.conversation_meta = QLabel('Add or select a contact')
        self.conversation_meta.setTextFormat(Qt.TextFormat.PlainText)
        self.conversation_meta.setObjectName('mutedLabel')
        self.conversation_meta.setProperty('role', 'panelFill')
        layout.addWidget(self.conversation_meta)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Header Control Construction                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _add_conversation_title(self,
                                layout               : QHBoxLayout,
                                open_contact_details : Callable[[], None],
                                ) -> None:
        """Add the clickable contact or group identity to the header."""
        self.conversation_title = ContactNameLabel()
        self.conversation_title.clicked.connect(open_contact_details)
        layout.addWidget(self.conversation_title)

        self.scheduled_title = QLabel()
        self.scheduled_title.setTextFormat(Qt.TextFormat.PlainText)
        self.scheduled_title.setObjectName('pageTitle')
        self.scheduled_title.setProperty('role', 'panelFill')
        self.scheduled_title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.scheduled_title.hide()
        layout.addWidget(self.scheduled_title, stretch=1)

        self.complete_migration_button = ActionButton('Complete Migration')
        self.complete_migration_button.setVisible(False)
        layout.addWidget(self.complete_migration_button)
        layout.addStretch()

    def _add_psk_disclaimer_actions(self,
                                    layout                  : QHBoxLayout,
                                    go_back_from_disclaimer : Callable[[], None],
                                    proceed_from_disclaimer : Callable[[], None],
                                    ) -> None:
        """Add the navigation actions shown while reviewing the PSK disclaimer."""
        self.psk_disclaimer_go_back_button = ActionButton('Go Back')
        self.psk_disclaimer_go_back_button.clicked.connect(go_back_from_disclaimer)
        self.psk_disclaimer_go_back_button.setVisible(False)
        layout.addWidget(self.psk_disclaimer_go_back_button)

        self.psk_disclaimer_proceed_button = ActionButton('Proceed')
        self.psk_disclaimer_proceed_button.clicked.connect(proceed_from_disclaimer)
        self.psk_disclaimer_proceed_button.setVisible(False)
        layout.addWidget(self.psk_disclaimer_proceed_button)

    def _add_contact_actions(self,
                             layout             : QHBoxLayout,
                             cancel_add_contact : Callable[[], None],
                             submit_add_contact : Callable[[], None],
                             open_contact_help  : Callable[[], None],
                             accent_color       : str,
                             ) -> None:
        """Add contact-form submission and help actions."""
        self.add_contact_cancel_button = ActionButton('Cancel')
        self.add_contact_cancel_button.clicked.connect(cancel_add_contact)
        self.add_contact_cancel_button.setVisible(False)
        layout.addWidget(self.add_contact_cancel_button)

        self.add_contact_ok_button = QPushButton('OK')
        self.add_contact_ok_button.setProperty('role', 'send')
        self.add_contact_ok_button.setProperty('readyToSend', 'false')
        self.add_contact_ok_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_contact_ok_button.clicked.connect(submit_add_contact)
        self.add_contact_ok_button.setVisible(False)
        self.add_contact_ok_button.setEnabled(False)
        layout.addWidget(self.add_contact_ok_button)

        self.add_contact_help_button = QPushButton('?')
        configure_round_help_button(self.add_contact_help_button, 'addContactHelpButton', accent_color)
        self.add_contact_help_button.clicked.connect(open_contact_help)
        self.add_contact_help_button.setVisible(False)
        layout.addWidget(self.add_contact_help_button)

    def _add_group_actions(self,
                           layout            : QHBoxLayout,
                           cancel_group_form : Callable[[], None],
                           submit_group_form : Callable[[], None],
                           ) -> None:
        """Add group-form cancellation and submission actions."""
        self.group_cancel_button = ActionButton('Cancel')
        self.group_cancel_button.clicked.connect(cancel_group_form)
        self.group_cancel_button.setVisible(False)
        layout.addWidget(self.group_cancel_button)

        self.group_submit_button = ActionButton('Create Group')
        self.group_submit_button.clicked.connect(submit_group_form)
        self.group_submit_button.setVisible(False)
        self.group_submit_button.setEnabled(False)
        layout.addWidget(self.group_submit_button)

    def _add_key_exchange_actions(self,
                                  layout                 : QHBoxLayout,
                                  accept_public_key      : Callable[[], None],
                                  open_key_exchange_help : Callable[[], None],
                                  accent_color           : str,
                                  ) -> None:
        """Add public-key acceptance and key-exchange help actions."""
        self.key_exchange_menu_button = IconButton('', 'Public key actions', icon=text_icon('⋮'))
        self.key_exchange_menu_button.setVisible(False)
        layout.addWidget(self.key_exchange_menu_button)

        self.key_exchange_ok_button = QPushButton('OK')
        self.key_exchange_ok_button.setProperty('role', 'send')
        self.key_exchange_ok_button.setProperty('readyToSend', 'false')
        self.key_exchange_ok_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.key_exchange_ok_button.clicked.connect(accept_public_key)
        self.key_exchange_ok_button.setVisible(False)
        self.key_exchange_ok_button.setEnabled(False)
        layout.addWidget(self.key_exchange_ok_button)

        self.key_exchange_help_button = QPushButton('?')
        configure_round_help_button(self.key_exchange_help_button, 'keyExchangeHelpButton', accent_color)
        self.key_exchange_help_button.clicked.connect(open_key_exchange_help)
        self.key_exchange_help_button.setVisible(False)
        layout.addWidget(self.key_exchange_help_button)

    def _add_conversation_actions(self,
                                  layout                     : QHBoxLayout,
                                  return_from_special_window : Callable[[], None],
                                  activate_key_header_button : Callable[[], None],
                                  toggle_traffic_masking     : Callable[[], None],
                                  ) -> None:
        """Add special-window return, verification, and traffic-masking actions."""
        self.return_button = ActionButton('Return')
        self.return_button.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.return_button.clicked.connect(return_from_special_window)
        self.return_button.setVisible(False)
        layout.addWidget(self.return_button)

        self.verification_button = IconButton('', 'Key verification')
        self.verification_button.setObjectName('keyVerificationButton')
        self.verification_button.clicked.connect(activate_key_header_button)
        layout.addWidget(self.verification_button)

        self.traffic_masking_button = IconButton('', 'Enable Traffic Masking', icon=traffic_masking_icon())
        self.traffic_masking_button.setObjectName('trafficMaskingButton')
        self.traffic_masking_button.setProperty('trafficMaskingActive', 'false')
        self.traffic_masking_button.clicked.connect(toggle_traffic_masking)
        self.traffic_masking_button.setVisible(False)
        self.traffic_masking_button.setEnabled(False)
        layout.addWidget(self.traffic_masking_button)

        self.conversation_menu   = RoundedMenu(self)
        self.search_button       = add_menu_button_action(self.conversation_menu, 'Search', self.search_requested.emit)
        self.load_history_button = add_menu_button_action(self.conversation_menu, 'Load History',
                                                         self.load_history_requested.emit)
        self.load_history_button.setEnabled(False)
        self.conversation_menu_button = IconButton('', 'Conversation actions', icon=text_icon('⋮'))
        self.conversation_menu_button.setObjectName('conversationMenuButton')
        self.conversation_menu_button.clicked.connect(self.open_conversation_menu)
        self.conversation_menu_button.setVisible(False)
        layout.addWidget(self.conversation_menu_button)

        self.scheduled_back_button = ActionButton('Back')
        self.scheduled_back_button.hide()
        layout.addWidget(self.scheduled_back_button)

    def show_scheduled_messages(self, recipient_name: O[str]) -> None:
        """Use the conversation title row for the scheduled view while it is open."""
        visible = recipient_name is not None
        if recipient_name is not None:
            self.scheduled_title.setText(f'Scheduled messages - {truncate_name(recipient_name)}')
            self.scheduled_title.setToolTip(f'<qt>Scheduled messages - {escape(recipient_name)}</qt>')
        self.conversation_title.setVisible(not visible)
        self.scheduled_title.setVisible(visible)
        self.scheduled_back_button.setVisible(visible)

    def open_conversation_menu(self) -> None:
        """Show conversation actions below the rightmost header button."""
        self.conversation_menu.adjustSize()
        button   = self.conversation_menu_button
        position = button.mapToGlobal(QPoint(button.width() - self.conversation_menu.sizeHint().width(), button.height()))
        self.conversation_menu.popup(position)


class ConversationHeaderMixin:
    """Conversation title, secondary metadata, and key-action header controls."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient Headers                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def render_selected_contact(self, contact: ContactDisplay) -> None:
        """Render selected contact header controls."""
        window = _as_transmitter_window(self)
        title  = window.conversation_title

        # Bind the visible identity and address suffix to the same contact display.
        name = truncate_name(contact.nick)
        title.setText(f'🛇 {name}' if contact.is_blocked else name)
        title.setToolTip(contact.nick if len(contact.nick) > FieldLength.DISPLAY_NAME_TRUNC else 'Contact settings')
        title.setCursor(Qt.CursorShape.PointingHandCursor)
        self.set_conversation_meta(
            window.truncated_address(contact)
            if window.display_settings.show_truncated_address_in.shows_conversation_header()
            else '')

        placeholder = BLOCKED_CONTACT_PLACEHOLDER if contact.is_blocked else 'Message'
        window.set_message_input_placeholder(placeholder, muted=contact.is_blocked)
        self.update_verification_button(contact)

    def render_selected_group(self, group: GroupDisplay) -> None:
        """Render selected group header controls."""
        window = _as_transmitter_window(self)
        title  = window.conversation_title

        # Keep the group name and optional identifier from one backend-confirmed row.
        title.setText(truncate_name(group.name))
        title.setToolTip(group.name if len(group.name) > FieldLength.DISPLAY_NAME_TRUNC else 'Group details')
        title.setCursor(Qt.CursorShape.PointingHandCursor)
        self.set_conversation_meta(
            group.group_id
            if window.display_settings.show_group_id_in.shows_conversation_header()
            else '')

        window.set_message_input_placeholder('Message')
        self.hide_verification_button()
        window.set_traffic_masking_button_visible(False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Embedded Workflow Headers                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def render_key_exchange_header(self, contact: ContactDisplay) -> None:
        """Render the pending-contact key exchange header."""
        window = _as_transmitter_window(self)
        address_suffix = ''
        if window.display_settings.show_truncated_address_in.shows_conversation_header():
            address_suffix = f' ({window.truncated_address(contact)})'

        # Label the pending exchange with identity data from its contact display.
        title = window.conversation_title
        title.setText(f'Key Exchange with {truncate_name(contact.nick)}{address_suffix}')
        title.setToolTip(contact.nick if len(contact.nick) > FieldLength.DISPLAY_NAME_TRUNC else 'Contact settings')
        title.setCursor(Qt.CursorShape.PointingHandCursor)
        self.set_conversation_meta('')

        window.set_message_input_placeholder('Message')
        self.hide_verification_button()
        window.set_traffic_masking_button_visible(False)

    def render_add_contact_header(self) -> None:
        """Render the add-contact draft header."""
        window      = _as_transmitter_window(self)
        placeholder = window.add_contact_placeholder
        title       = placeholder.title
        address     = placeholder.address

        # Distinguish key generation from the ordinary add-contact form.
        conversation_title = window.conversation_title
        if isinstance(window.active_key_exchange_dialog, (PSKDisclaimerDialog, PSKKeyExchangeDialog)):
            conversation_title.setText(self._psk_creation_title(title, address))
            meta = ''
        elif window.active_add_contact_dialog is None and window.active_profile_selection_dialog is not None:
            conversation_title.setText('Select Profile For New Contact')
            meta = ''
        else:
            conversation_title.setText('Add Contact Address')
            meta = (title
                    if title and title != ADD_CONTACT_PLACEHOLDER_TITLE
                    else address[:FieldLength.ONION_ADDRESS_TRUNC])

        conversation_title.setToolTip('')
        conversation_title.setCursor(Qt.CursorShape.ArrowCursor)
        self.set_conversation_meta(meta)
        window.conversation_pane.add_contact_cancel_button.setText(
            'Go Back' if window.active_add_contact_dialog is not None else 'Cancel')
        window.set_message_input_placeholder('Message')
        self.hide_verification_button()
        window.set_traffic_masking_button_visible(False)

    def render_group_form_header(self) -> None:
        """Render the embedded group creation/join header."""
        window = _as_transmitter_window(self)
        dialog = window.active_group_dialog
        if dialog is None:
            return

        title = window.conversation_title
        title.setText(dialog.windowTitle())
        title.setToolTip('')
        title.setCursor(Qt.CursorShape.ArrowCursor)
        self.set_conversation_meta(dialog.header_description)

        window.set_message_input_placeholder('Message')
        self.hide_verification_button()
        window.set_traffic_masking_button_visible(False)

    @staticmethod
    def _psk_creation_title(nick: str, address: str) -> str:
        """Return the conversation title for PSK contact creation."""
        truncated_address = address[:FieldLength.ONION_ADDRESS_TRUNC]
        display_nick      = nick or truncated_address
        return f'Create PSK for {display_nick} ({truncated_address})'

    def set_conversation_meta(self, text: str) -> None:
        """Show or hide the muted secondary line below the conversation title."""
        meta_label = _as_transmitter_window(self).conversation_pane.conversation_meta
        meta_label.setText(text)
        meta_label.setVisible(bool(text))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Key Action State                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def update_verification_button(self, contact: ContactDisplay) -> None:
        """Update the verification shortcut button."""
        window = _as_transmitter_window(self)
        if window.scheduled_messages.is_view_open:
            self.hide_verification_button()
            return

        button = window.verification_button

        # Contacts without established key material have no verification action.
        if not contact.uses_psk and not contact.fingerprints_visible:
            button.setText('')
            button.setToolTip('No key verification level')
            button.setStyleSheet('')
            self.hide_verification_button()
            return

        # An incomplete PSK exchange opens Receiver-side import instead of verification.
        if contact.uses_psk and not contact.psk_available:
            button.setText('Start Contact PSK Import')
            button.setToolTip('Start contact PSK import on Receiver')
            button.setStyleSheet('')
            window.set_widget_property(button, 'role', 'neutralAction')
            button.setVisible(True)
            button.setEnabled(True)
            return

        # Established keys expose their backend-confirmed trust level.
        trust_level = contact.trust_level
        button.setText(str(int(trust_level)))
        window.set_widget_property(button, 'role', 'icon')
        window.set_verification_button_style(trust_level_color(trust_level))
        button.setToolTip(f'Key trust level {int(trust_level)}: {contact.trust_label}')
        button.setVisible(True)
        button.setEnabled(True)

    def hide_verification_button(self) -> None:
        """Hide the key verification shortcut and close any anchored popover."""
        window = _as_transmitter_window(self)
        window.close_key_header_popovers()
        window.verification_button.setVisible(False)
        window.verification_button.setEnabled(False)

    def activate_key_header_button(self) -> None:
        """Run the current conversation-header key action."""
        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if (selected_address is None
                or window.is_special_window_address(selected_address)
                or window.is_group_selector(selected_address)):
            return

        contact = window.contact_for_address(selected_address)
        if contact is None:
            return

        if contact.uses_psk and not contact.psk_available:
            window.start_contact_psk_import_from_header()
            return

        window.open_key_verification()
