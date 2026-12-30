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

from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QListWidgetItem

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import KexStatus, KexMethod
from src.gui.transmitter.statics import CLICK_FLASH_MS, SYSTEM_LOG_ACCOUNT, SYSTEM_LOG_TITLE

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


CONTACT_SELECTION_ERRORS = (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError)


def _as_transmitter_window(mixin: 'ContactSelectionMixin') -> 'TransmitterMainWindow':
    """Narrow the contact-selection mixin to its concrete Transmitter host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class ContactSelectionMixin:
    """Contact selection, special windows, and contact-list flash state."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Selection Routing                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Own the restartable timer for contact-row click feedback."""
        super().__init__()
        self._contact_flash_timer: QTimer = QTimer(_as_transmitter_window(self))
        self._contact_flash_timer.setSingleShot(True)
        self._contact_flash_timer.setInterval(CLICK_FLASH_MS)
        self._contact_flash_timer.timeout.connect(self._clear_contact_selection_flash)

    def select_contact(self, current: O[QListWidgetItem], _previous: O[QListWidgetItem]) -> None:
        """Select and render the backend recipient bound to a contact-list row."""
        window = _as_transmitter_window(self)
        if current is None:
            self._clear_recipient_selection(window)
            return

        selected_address = str(current.data(Qt.ItemDataRole.UserRole))
        self._dismiss_stale_recipient_surfaces(window, selected_address)
        window.set_selected_recipient(selected_address)
        window.refresh_message_completions()

        if window.is_add_contact_placeholder_address(selected_address):
            self._select_draft_workflow(window)
            return

        self._close_draft_workflows_for_recipient(window)
        if window.is_system_log_address(selected_address):
            window.clear_embedded_key_exchange()
            self.select_system_log()
            return

        if window.is_group_selector(selected_address):
            self._select_group(window, selected_address)
            return

        self._select_contact_recipient(window, selected_address)

    @staticmethod
    def _clear_recipient_selection(window: 'TransmitterMainWindow') -> None:
        """Clear recipient-owned surfaces and return to the empty conversation state."""
        window.close_contact_settings_card()
        window.close_share_contact_popover()
        window.close_complete_migration_popover()
        window.dismiss_traffic_masked_file_confirmation_popover()
        window.set_selected_recipient(None)
        window.refresh_message_completions()

        window.clear_embedded_group_form(remove_placeholder=True)
        window.clear_embedded_add_contact_form(remove_placeholder=True)
        window.clear_profile_selection()
        window.clear_embedded_key_exchange(remove_add_placeholder=True)
        window.update_conversation_state()

    @staticmethod
    def _dismiss_stale_recipient_surfaces(window           : 'TransmitterMainWindow',
                                          selected_address : str,
                                          ) -> None:
        """Close popovers whose identity binding belongs to another recipient."""
        if selected_address == window.selected_address:
            return

        window.close_contact_settings_card()
        window.close_share_contact_popover()
        window.close_complete_migration_popover()
        window.dismiss_traffic_masking_confirmation_popover()
        window.dismiss_traffic_masked_file_confirmation_popover()

        # Retire the old entry before a new recipient selection can fail.
        if window.active_key_exchange_dialog is not None:
            window.clear_embedded_key_exchange()

    @staticmethod
    def _select_draft_workflow(window: 'TransmitterMainWindow') -> None:
        """Render the header for the workflow represented by the draft row."""
        if window.active_group_dialog is not None:
            window.render_group_form_header()
        else:
            window.render_add_contact_header()
        window.update_conversation_state()

    @staticmethod
    def _close_draft_workflows_for_recipient(window: 'TransmitterMainWindow') -> None:
        """Keep address drafts but retire incompatible recipient workflows."""
        if window.active_group_dialog is not None:
            window.clear_embedded_group_form(remove_placeholder=True)

        if window.active_add_contact_dialog is not None:
            # Selecting another conversation only hides the address draft. Its
            # row remains available under the profile chosen for that draft.
            return
        if window.active_profile_selection_dialog is not None:
            window.clear_profile_selection()
            window.remove_add_contact_placeholder()
        elif window.add_contact_placeholder_visible and window.active_key_exchange_dialog is not None:
            window.clear_embedded_key_exchange(remove_add_placeholder=True)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient Activation                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _select_group(window           : 'TransmitterMainWindow',
                      selected_address : str,
                      ) -> None:
        """Render a group and ask the backend to bind it as the active recipient."""
        window.clear_embedded_key_exchange()
        group_id = window.group_id_from_selector(selected_address)
        group    = window.group_for_id(group_id)
        if group is None:
            window.set_status(f"Group '{group_id}' is no longer available")
            window.update_conversation_state()
            return

        # Render only identity data from the same backend-confirmed group snapshot.
        window.render_selected_group(group)
        window.render_message_history(selected_address)

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            window.update_conversation_state()
            return

        try:
            selected_group = backend.select_group(
                group_id,
                queue_receiver=window.queue_receiver_selection_for_recipient(group_id))
        except CONTACT_SELECTION_ERRORS as error:
            window.set_status(str(error))
        else:
            window.apply_group_display(selected_group)
            window.render_selected_group(selected_group)
            window.set_selected_contact_ready(True)
            window.set_status(f"Selected group '{selected_group.name}'")

        window.update_conversation_state()

    def _select_contact_recipient(self,
                                  window          : 'TransmitterMainWindow',
                                  address_address : str,
                                  ) -> None:
        """Render a contact or resume its incomplete public-key exchange."""
        contact = window.contact_for_address(address_address)
        if contact is None:
            window.set_status(f"Contact '{address_address}' is no longer available")
            window.update_conversation_state()
            return

        if contact.kex_status == KexStatus.PUB_KEY_PENDING:
            window.render_key_exchange_header(contact)
            # Pending conversations use the exchange workflow, but still select their Receiver window.
            backend = window.backend
            if backend is not None:
                try:
                    backend.select_receiver_contact_window(
                        address_address,
                        queue_receiver=window.queue_receiver_selection_for_recipient(address_address))
                except CONTACT_SELECTION_ERRORS as error:
                    window.set_status(str(error))
                    window.update_conversation_state()
                    return
            if window.traffic_masking_enabled():
                self._show_masking_blocked_pending_exchange(window, contact)
                return
            self._resume_mlkem1024x448_contact_add(window, contact)
            return

        window.clear_embedded_key_exchange()
        window.render_selected_contact(contact)
        window.render_message_history(address_address)

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            window.update_conversation_state()
            return

        try:
            selected_contact = backend.select_contact(
                address_address,
                queue_receiver=window.queue_receiver_selection_for_recipient(address_address))
        except CONTACT_SELECTION_ERRORS as error:
            window.set_status(str(error))
        else:
            window.apply_contact_display(selected_contact)
            window.set_selected_contact_ready(True)
            window.set_status(f'Selected {selected_contact.nick}')

        window.update_conversation_state()

    @staticmethod
    def _show_masking_blocked_pending_exchange(window  : 'TransmitterMainWindow',
                                               contact : ContactDisplay,
                                               ) -> None:
        """Show a pending contact without starting a masking-incompatible exchange."""
        window.clear_embedded_key_exchange()
        window.render_selected_contact(contact)
        window.render_message_history(contact.address)
        window.set_status('Pending key exchange is disabled during Traffic Masking.')
        window.update_conversation_state()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Selection Feedback and Resume                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def flash_contact_selection(self, _item: QListWidgetItem) -> None:
        """Briefly show the selected contact row with the light accent color."""
        window = _as_transmitter_window(self)
        window.set_contacts_property('contactFlash', 'true')
        self._contact_flash_timer.start()

    def _clear_contact_selection_flash(self) -> None:
        """Clear contact-row feedback after the most recent click."""
        _as_transmitter_window(self).set_contacts_property('contactFlash', 'false')

    @staticmethod
    def _resume_mlkem1024x448_contact_add(window : 'TransmitterMainWindow',
                                         contact : ContactDisplay,
                                         ) -> None:
        """Resume the MLKEM1024-X448 setup dialog for a pending contact."""
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            window.update_conversation_state()
            return

        try:
            public_key = backend.begin_mlkem1024x448_contact_add(contact.address,
                                                                 contact.nick,
                                                                 KexMethod.MLKEM1024_X448,
                                                                 queue_receiver_pending=False)
        except CONTACT_SELECTION_ERRORS as error:
            window.set_status(str(error))
            window.refresh_contacts(select_address='')
            return

        window.show_mlkem1024x448_key_exchange(public_key, select_address=contact.address)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         System Window Navigation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def select_system_log(self) -> None:
        """Render and select the Receiver system-message window."""
        window = _as_transmitter_window(self)
        if window.is_system_log_address(window.selected_address):
            window.system_log_button.setChecked(True)
            window.focus_special_window_return_button()
            return

        window.close_contact_settings_card()
        window.close_share_contact_popover()
        window.dismiss_traffic_masking_confirmation_popover()
        window.dismiss_traffic_masked_file_confirmation_popover()
        if window.is_add_contact_placeholder_address(window.selected_address):
            window.clear_embedded_group_form(remove_placeholder=True)
            window.clear_embedded_add_contact_form(remove_placeholder=True)
            window.clear_embedded_key_exchange(remove_add_placeholder=True)
        else:
            window.remember_special_window_return_target()

        # Clear the physical row selection before installing the log pseudo-account.
        window.clear_embedded_group_form(remove_placeholder=True)
        window.clear_embedded_key_exchange()
        contacts = window.contacts_widget
        contacts.blockSignals(True)
        contacts.setCurrentRow(-1)
        contacts.clearSelection()
        contacts.blockSignals(False)

        window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        window.refresh_message_completions()
        title = window.conversation_title
        title.setText(SYSTEM_LOG_TITLE)
        title.setToolTip('')
        title.setCursor(Qt.CursorShape.ArrowCursor)
        window.set_conversation_meta('')
        window.set_message_input_placeholder('Message')
        window.render_system_log()

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            window.update_conversation_state()
            return

        try:
            backend.select_system_log(queue_receiver=True)
        except CONTACT_SELECTION_ERRORS as error:
            window.set_status(str(error))
        else:
            window.set_status('Opened System Log')

        window.update_conversation_state()

    def return_from_special_window(self) -> None:
        """Return from a special window to the previously selected contact or group."""
        window = _as_transmitter_window(self)
        if not window.is_system_log_address(window.selected_address):
            return

        address = window.special_window_return_address
        if address is None:
            window.set_status('No previous conversation to return to')
            return

        if not window.select_contact_address(address):
            window.clear_special_window_return_target()
            window.update_conversation_state()

    def click_return_button(self) -> None:
        """Click the special-window Return button from the Enter shortcut."""
        return_button = _as_transmitter_window(self).conversation_pane.return_button
        if not return_button.isHidden() and return_button.isEnabled():
            return_button.click()
