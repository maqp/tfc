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
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import Qt, QTimer, SignalInstance
from PySide6.QtWidgets import QDialog, QMenu, QPushButton, QSizePolicy, QStackedWidget, QWidget

from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import KexMethod
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.contact_creation_flow import ContactCreationFlow
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice, SelectProfileDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_exchange_flow import PSKExchangeFlow
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import MLKEM1024X448KeyExchangeDialog
from src.gui.transmitter.group_management.create_group_flow import CreateGroupFlow
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog
from src.gui.transmitter.group_management.join_group_flow import JoinGroupFlow
from src.gui.transmitter.help.help_files import (
    TRANSMITTER_HELP_KEY_EXCHANGE_PAGE,
    TRANSMITTER_HELP_NEW_ACCOUNT_PAGE,
    TRANSMITTER_HELP_PROFILES_PAGE,
)
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu
from src.gui.transmitter.statics import CLICK_FLASH_MS

if TYPE_CHECKING:
    from src.backend.transmitter.commands.management.group_models import GroupDisplay
    from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


CONTACT_CREATION_ERRORS = (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError)


def _as_transmitter_window(mixin: 'ContactCreationMixin') -> 'TransmitterMainWindow':
    """Narrow the contact-creation mixin to its concrete Transmitter host."""
    return cast('TransmitterMainWindow', mixin)


class EmbeddedWorkflowStack(QStackedWidget):
    """Stack for embedded feature-owned workflow screens."""

    def __init__(self, default_widget: QWidget) -> None:
        """Create a stack with the conversation transcript as its default view."""
        super().__init__()
        self._default_widget = default_widget
        self.addWidget(default_widget)

    def show_default(self) -> None:
        """Show the default conversation transcript view."""
        self.setCurrentWidget(self._default_widget)

    def show_workflow(self, widget: QWidget) -> None:
        """Add the workflow widget if needed and make it current."""
        if self.indexOf(widget) < 0:
            self.addWidget(widget)
        self.setCurrentWidget(widget)

    def show_widget(self, widget: O[QWidget]) -> None:
        """Show a workflow widget or fall back to the default transcript."""
        if widget is None:
            self.show_default()
            return

        self.show_workflow(widget)

    def remove_workflow(self,
                        widget       : QWidget,
                        *,
                        show_default : bool = False,
                        ) -> None:
        """Remove a workflow widget and restore the transcript when needed."""
        was_current = self.currentWidget() is widget
        self.removeWidget(widget)
        if was_current or show_default:
            self.show_default()


class EmbeddedWorkflowHeaderActions:
    """Delegates active workflow buttons into the conversation header row."""

    def __init__(self,
                 add_contact_cancel_button     : QPushButton,
                 add_contact_ok_button         : QPushButton,
                 add_contact_help_button       : QPushButton,
                 group_cancel_button           : QPushButton,
                 group_submit_button           : QPushButton,
                 psk_disclaimer_go_back_button : QPushButton,
                 psk_disclaimer_proceed_button : QPushButton,
                 key_exchange_ok_button        : QPushButton,
                 key_exchange_help_button      : QPushButton,
                 key_exchange_menu_button      : QPushButton,
                 ) -> None:
        """Bind conversation-header buttons used by embedded workflows."""
        self._add_contact_cancel_button     = add_contact_cancel_button
        self._add_contact_ok_button         = add_contact_ok_button
        self._add_contact_help_button       = add_contact_help_button
        self._group_cancel_button           = group_cancel_button
        self._group_submit_button           = group_submit_button
        self._psk_disclaimer_go_back_button = psk_disclaimer_go_back_button
        self._psk_disclaimer_proceed_button = psk_disclaimer_proceed_button
        self._key_exchange_ok_button        = key_exchange_ok_button
        self._key_exchange_help_button      = key_exchange_help_button
        self._key_exchange_menu_button      = key_exchange_menu_button

    def set_add_contact_actions_visible(self,
                                        visible             : bool,
                                        *,
                                        show_submit_actions : bool = True,
                                        ) -> None:
        """Show or hide add-contact action buttons in the conversation header."""
        self._add_contact_cancel_button.setVisible(visible)
        self._add_contact_cancel_button.setEnabled(visible)
        self._add_contact_ok_button.setVisible(visible and show_submit_actions)
        self._add_contact_ok_button.setEnabled(
            visible and show_submit_actions and self._add_contact_ok_button.property('readyToSend') == 'true')
        self._add_contact_help_button.setVisible(visible and show_submit_actions)
        self._add_contact_help_button.setEnabled(visible and show_submit_actions)

    def set_group_form_actions_visible(self, visible: bool) -> None:
        """Show or hide group-form action buttons in the conversation header."""
        self._group_cancel_button.setVisible(visible)
        self._group_cancel_button.setEnabled(visible)
        self._group_submit_button.setVisible(visible)
        self._group_submit_button.setEnabled(visible and self._group_submit_button.property('readyToSend') == 'true')

    def set_group_form_submit_enabled(self, enabled: bool) -> None:
        """Refresh group-form submit button availability."""
        self._set_ready_button_enabled(self._group_submit_button, enabled)

    def set_psk_disclaimer_actions_visible(self, visible: bool) -> None:
        """Show or hide PSK disclaimer actions in the conversation header."""
        self._psk_disclaimer_go_back_button.setVisible(visible)
        self._psk_disclaimer_go_back_button.setEnabled(visible)
        self._psk_disclaimer_proceed_button.setVisible(visible)
        self._psk_disclaimer_proceed_button.setEnabled(visible)

    def set_key_exchange_actions_visible(self, visible: bool) -> None:
        """Show or hide public-key exchange action buttons in the conversation header."""
        self._key_exchange_ok_button.setVisible(visible)
        self._key_exchange_menu_button.setVisible(visible)
        self._key_exchange_menu_button.setEnabled(visible)
        self._key_exchange_help_button.setVisible(visible)
        self._key_exchange_help_button.setEnabled(visible)
        if not visible:
            self._key_exchange_ok_button.setEnabled(False)

    def set_add_contact_ok_enabled(self, enabled: bool) -> None:
        """Refresh add-contact OK button readiness using the Send button theme."""
        self._set_ready_button_enabled(self._add_contact_ok_button, enabled)

    @staticmethod
    def _set_ready_button_enabled(button: QPushButton, enabled: bool) -> None:
        """Update a send-themed button and repolish dynamic-property styling."""
        button.setEnabled(enabled)
        button.setProperty('readyToSend', 'true' if enabled else 'false')
        button.style().unpolish(button)
        button.style().polish(button)
        button.update()


class EmbeddedWorkflowHost:
    """Mounts feature screens without making ConversationPane own them."""

    def __init__(self,
                 default_widget : QWidget,
                 header_actions : EmbeddedWorkflowHeaderActions,
                 ) -> None:
        """Create the embedded workflow host."""
        self.stack = EmbeddedWorkflowStack(default_widget)
        self.header_actions = header_actions

    def show_workflow(self, widget: QWidget) -> None:
        """Show a feature-owned workflow widget."""
        self.stack.show_workflow(widget)

    def show_widget(self, widget: O[QWidget]) -> None:
        """Show a feature-owned workflow widget or the default transcript."""
        self.stack.show_widget(widget)

    def remove_workflow(self,
                        widget       : QWidget,
                        *,
                        show_default : bool = False,
                        ) -> None:
        """Remove a feature-owned workflow widget."""
        self.stack.remove_workflow(widget, show_default=show_default)


class ContactCreationMixin:
    """Add-contact, group creation, and embedded key-exchange workflows."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Add Menu and Contact Form                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Initialize the open dialogs and drafts for contact and group creation."""
        super().__init__()

        self._add_contact_dialog         : O[AddContactDialog]     = None
        self._profile_selection_dialog   : O[SelectProfileDialog]  = None
        self._contact_profile_choice     : O[ContactProfileChoice] = None
        self._created_draft_profile_id   : O[str]                  = None
        self._created_draft_profile_name : O[str]                  = None
        self._previous_profile_id        : O[str]                  = None
        self._saved_contact_fields       : tuple[str, str, str]    = ('', '', KexMethod.MLKEM1024_X448)
        self._group_dialog               : O[GroupFormDialog]      = None
        self._key_exchange_dialog        : O[QDialog]              = None
        self._add_menu                   : O[QMenu]                = None

        self._add_contact_flash_generation = 0

    @property
    def contact_profile_choice(self) -> O[ContactProfileChoice]:
        """Return the profile bound to the current contact-creation draft."""
        return self._contact_profile_choice

    def open_add_menu(self) -> None:
        """Open the menu for contact, profile, and group creation."""
        window = _as_transmitter_window(self)
        menu   = AddContactProfileOrGroupMenu(window,
                                              self._flash_add_contact_button,
                                              window.create_profile,
                                              self._flash_create_group_button,
                                              self._flash_join_group_button)
        if window.traffic_masking_enabled():
            for button in (menu.add_contact_button,
                           menu.create_profile_button,
                           menu.create_group_button,
                           menu.join_group_button):
                button.setEnabled(False)
                button.setToolTip('Disabled during Traffic Masking')

        self._add_menu = menu
        window.apply_popup_menu_theme(menu)
        menu.aboutToHide.connect(partial(self._clear_add_menu_reference, menu))
        menu.popup_from(window.add_menu_button)

    def _clear_add_menu_reference(self, menu: QMenu) -> None:
        """Release the menu only when the closing instance is still active."""
        if self._add_menu is menu:
            self._add_menu = None

    def _flash_add_contact_button(self, button: QPushButton) -> None:
        """Flash the add-contact menu button before opening the dialog."""
        window = _as_transmitter_window(self)
        self._add_contact_flash_generation += 1
        generation = self._add_contact_flash_generation
        window.set_widget_property(button, 'clickFlash', 'true')
        QTimer.singleShot(CLICK_FLASH_MS,
                          window,
                          partial(self._open_add_contact_dialog_after_flash, button, generation))

    def _open_add_contact_dialog_after_flash(self, button: QPushButton, generation: int) -> None:
        """Clear the menu flash and authenticate before starting contact creation."""
        if generation != self._add_contact_flash_generation:
            return

        window = _as_transmitter_window(self)
        window.set_widget_property(button, 'clickFlash', 'false')
        if self._add_menu is not None:
            self._add_menu.close()

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.traffic_masking_enabled():
            window.set_status('Adding contacts is disabled during Traffic Masking.')
            return

        if backend.settings.auth_start_key_exchange or backend.settings.auth_create_profile:
            window.open_action_authentication(
                owner            = window,
                anchor           = window.add_menu_button,
                on_authenticated = self.open_select_profile_dialog,
                arrow_edge       = 'top',
                arrow_alignment  = 'right',
                description      = 'Add a new contact, choose or create its profile, and start a key exchange.',
                on_rejected      = partial(window.set_status, 'Key exchange authentication canceled.'),
            )
            return

        self.open_select_profile_dialog()

    def open_select_profile_dialog(self) -> None:
        """Start contact creation with an explicit profile choice."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.traffic_masking_enabled():
            window.set_status('Adding contacts is disabled during Traffic Masking.')
            return
        if self._profile_selection_dialog is not None:
            window.select_add_contact_placeholder()
            return

        self.clear_embedded_group_form(remove_placeholder=True)
        self.clear_embedded_key_exchange()

        dialog = SelectProfileDialog(window, backend.list_profiles(), window.display_settings.accent_color)
        dialog.setWindowFlags(Qt.WindowType.Widget)
        dialog.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        dialog.ok_enabled_changed.connect(window.conversation_pane.embedded_workflow_header_actions.set_add_contact_ok_enabled)
        dialog.accepted.connect(self._accept_profile_selection)
        dialog.rejected.connect(self._cancel_embedded_add_contact_form)

        self._profile_selection_dialog = dialog
        self._contact_profile_choice   = None
        self._saved_contact_fields     = ('', '', KexMethod.MLKEM1024_X448)

        window.show_add_contact_placeholder('', '')
        window.conversation_pane.embedded_workflow_host.show_workflow(dialog)
        window.select_add_contact_placeholder()
        window.conversation_pane.embedded_workflow_header_actions.set_add_contact_ok_enabled(False)
        window.update_conversation_state()

    def _accept_profile_selection(self) -> None:
        """Advance with the chosen identity; retain the first screen for Go Back."""
        # The retained selection form emits accepted only after validating its choice.
        dialog = cast(SelectProfileDialog, self._profile_selection_dialog)
        choice = cast(ContactProfileChoice, dialog.choice)
        if self._created_draft_profile_id is not None:
            if choice.new_profile_name == self._created_draft_profile_name:
                choice = ContactProfileChoice(existing_profile_id=self._created_draft_profile_id)
            else:
                self._discard_unused_draft_profile()
                if self._created_draft_profile_id is not None:
                    window = _as_transmitter_window(self)
                    window.conversation_pane.embedded_workflow_host.show_workflow(dialog)
                    window.update_conversation_state()
                    return

        self._contact_profile_choice = choice

        try:
            self._bind_contact_profile()
        except CONTACT_CREATION_ERRORS as error:
            self._discard_unused_draft_profile()
            window = _as_transmitter_window(self)
            window.set_status(str(error))
            window.conversation_pane.embedded_workflow_host.show_workflow(dialog)
            window.update_conversation_state()
            return

        dialog.dismiss_info()
        self._close_profile_selection_help()
        self.open_add_contact_dialog(*self._saved_contact_fields)

    def _return_to_profile_selection(self) -> None:
        """Restore the first step without losing either screen's draft values."""
        window    = _as_transmitter_window(self)
        dialog    = self._add_contact_dialog
        selection = self._profile_selection_dialog

        if dialog is None or selection is None:
            self._cancel_embedded_add_contact_form()
            return

        self._saved_contact_fields   = (dialog.address, dialog.entered_nick, dialog.kex_type)
        self._contact_profile_choice = selection.choice
        self.clear_embedded_add_contact_form(remove_placeholder=False)
        window.conversation_pane.embedded_workflow_host.show_workflow(selection)
        window.show_add_contact_placeholder('', '')
        window.select_add_contact_placeholder()
        window.conversation_pane.embedded_workflow_header_actions.set_add_contact_ok_enabled(selection.can_submit)
        window.update_conversation_state()

    def clear_profile_selection(self, *, committed: bool = False) -> None:
        """Release the profile step and its help popover."""
        window = _as_transmitter_window(self)
        if not committed:
            self._discard_unused_draft_profile()

        self._created_draft_profile_id   = None
        self._created_draft_profile_name = None
        self._previous_profile_id        = None
        self._close_profile_selection_help()

        dialog                         = self._profile_selection_dialog
        self._profile_selection_dialog = None
        self._contact_profile_choice   = None

        if dialog is not None:
            dialog.dismiss_info()
            dialog.blockSignals(True)
            window.conversation_pane.embedded_workflow_host.remove_workflow(dialog)
            dialog.deleteLater()

    def _discard_unused_draft_profile(self) -> None:
        """Remove a newly created, still-empty profile when its draft is abandoned."""
        window     = _as_transmitter_window(self)
        backend    = window.backend
        profile_id = self._created_draft_profile_id
        if backend is None or profile_id is None:
            return
        try:
            backend.delete_empty_profile(profile_id)
            self._created_draft_profile_id   = None
            self._created_draft_profile_name = None
            if self._previous_profile_id is not None:
                backend.select_profile(self._previous_profile_id)
        except CONTACT_CREATION_ERRORS as error:
            window.set_status(f'Could not remove unused profile: {error}')
            return
        self._previous_profile_id = None
        # A newly created draft retains its chooser until cleanup has completed.
        self._contact_profile_choice = cast(SelectProfileDialog, self._profile_selection_dialog).choice
        window.refresh_contacts(emit_selection=False)

    def _bind_contact_profile(self) -> None:
        """Create or activate the chosen profile before showing the address form."""
        window  = _as_transmitter_window(self)
        backend = cast('TransmitterBackend', window.backend)
        choice  = cast(ContactProfileChoice, self._contact_profile_choice)
        if choice.new_profile_name is not None:
            self._previous_profile_id = next((profile.profile_pub_key for profile in backend.list_profiles()
                                              if profile.active), None)
            created = backend.create_profile(choice.new_profile_name)
            self._created_draft_profile_id = created.profile_pub_key
            self._created_draft_profile_name = choice.new_profile_name
            choice = ContactProfileChoice(existing_profile_id=created.profile_pub_key)
            self._contact_profile_choice = choice
        backend.select_profile(cast(str, choice.existing_profile_id))
        window.refresh_contacts(emit_selection=False)

    def open_add_contact_dialog(self,
                                initial_address  : str = '',
                                initial_nick     : str = '',
                                initial_kex_type : str = KexMethod.MLKEM1024_X448,
                                ) -> None:
        """Open the add-contact form in the conversation pane."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.traffic_masking_enabled():
            window.set_status('Adding contacts is disabled during Traffic Masking.')
            return

        if self._add_contact_dialog is not None:
            window.select_add_contact_placeholder()
            QTimer.singleShot(0, self._add_contact_dialog, self._add_contact_dialog.focus_address)
            return

        if window.add_contact_placeholder_visible and self._key_exchange_dialog is not None:
            window.select_add_contact_placeholder()
            return

        self.clear_embedded_group_form(remove_placeholder=True)
        self.clear_embedded_key_exchange()

        # Create one dialog and bind every callback to that same workflow instance.
        flow       = ContactCreationFlow(initial_address, initial_nick, initial_kex_type)
        choice     = self._contact_profile_choice
        profile_id = (choice.existing_profile_id or '') if choice is not None else None
        dialog     = flow.create_dialog(window, backend, window.display_settings.accent_color,
                                        profile_id_hex=profile_id)
        dialog.setWindowFlags(Qt.WindowType.Widget)
        dialog.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        dialog.placeholder_changed.connect(window.update_add_contact_placeholder)
        dialog.ok_enabled_changed.connect(window.conversation_pane.embedded_workflow_header_actions.set_add_contact_ok_enabled)
        dialog.accepted.connect(partial(self._begin_contact_add, dialog))
        dialog.rejected.connect(self._return_to_profile_selection
                                if self._profile_selection_dialog is not None
                                else self._cancel_embedded_add_contact_form)

        self._add_contact_dialog = dialog
        actions = window.conversation_pane.embedded_workflow_header_actions
        actions.set_add_contact_ok_enabled(dialog.can_submit)
        window.show_add_contact_placeholder(dialog.placeholder_title, dialog.address)
        window.conversation_pane.embedded_workflow_host.show_workflow(dialog)
        window.select_add_contact_placeholder()
        window.set_status('Enter the contact TFC address')
        window.update_conversation_state()
        QTimer.singleShot(0, dialog, dialog.focus_address)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Header Delegation and Help                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _cancel_embedded_add_contact_form(self) -> None:
        """Cancel the embedded add-contact form."""
        window = _as_transmitter_window(self)
        self.clear_embedded_add_contact_form(remove_placeholder=True)
        self.clear_profile_selection()
        window.set_status('Add address cancelled')
        window.update_conversation_state()

    def cancel_add_contact_from_header(self) -> None:
        """Cancel the active add-contact form from the conversation header."""
        if self._add_contact_dialog is not None:
            self._return_to_profile_selection()
            return

        if isinstance(self._key_exchange_dialog, PSKKeyExchangeDialog):
            self._key_exchange_dialog.reject()
            return

        if self._profile_selection_dialog is not None:
            self._profile_selection_dialog.reject()

    def submit_add_contact_from_header(self) -> None:
        """Submit the active add-contact form from the conversation header."""
        if self._add_contact_dialog is not None:
            self._add_contact_dialog.submit()
        elif self._profile_selection_dialog is not None:
            self._profile_selection_dialog.submit()

    def go_back_from_psk_disclaimer_header(self) -> None:
        """Return from the active PSK disclaimer to the add-contact form."""
        if isinstance(self._key_exchange_dialog, PSKDisclaimerDialog):
            self._key_exchange_dialog.reject()

    def proceed_from_psk_disclaimer_header(self) -> None:
        """Proceed from the active PSK disclaimer to PSK setup."""
        if isinstance(self._key_exchange_dialog, PSKDisclaimerDialog):
            self._key_exchange_dialog.accept()

    def cancel_group_form_from_header(self) -> None:
        """Cancel the active embedded group form from the conversation header."""
        if self._group_dialog is not None:
            self._group_dialog.reject()

    def submit_group_form_from_header(self) -> None:
        """Authenticate before submitting the current create/join group form."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        dialog  = self._group_dialog
        if dialog is None or backend is None:
            return
        if not dialog.can_submit:
            dialog.submit()
            return

        group_form: GroupFormDialog = dialog
        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key

        def submit_group() -> None:
            """Submit the unchanged form only within its captured profile."""
            current_backend = window.backend
            if group_form is not self._group_dialog or current_backend is None:
                return
            if current_backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
                window.set_status('Group submission canceled: the active profile changed.')
                return
            group_form.submit()

        if backend.settings.auth_create_join_group:
            window.open_action_authentication(
                owner            = window,
                anchor           = window.conversation_pane.group_submit_button,
                on_authenticated = submit_group,
                arrow_edge       = 'top',
                arrow_alignment  = 'right',
                description      = f'{dialog.action_text}: {dialog.placeholder_title}.',
                blocked_widget   = dialog,
                on_rejected      = partial(window.set_status, 'Group submission canceled.'),
            )
            return

        submit_group()

    def open_add_contact_help(self) -> None:
        """Open add-contact help in the shared transmitter help overlay."""
        if self._add_contact_dialog is not None:
            _as_transmitter_window(self).open_transmitter_help(TRANSMITTER_HELP_NEW_ACCOUNT_PAGE)
        elif self._profile_selection_dialog is not None:
            _as_transmitter_window(self).open_transmitter_help(TRANSMITTER_HELP_PROFILES_PAGE)

    def _close_profile_selection_help(self) -> None:
        """Close the help page owned by the active profile-selection step."""
        _as_transmitter_window(self).close_transmitter_help_page(TRANSMITTER_HELP_PROFILES_PAGE)

    def _close_add_contact_help(self) -> None:
        """Close add-contact help if that page is open."""
        _as_transmitter_window(self).close_transmitter_help_page(TRANSMITTER_HELP_NEW_ACCOUNT_PAGE)

    def open_key_exchange_help(self) -> None:
        """Open public-key input help in the shared transmitter help overlay."""
        if self._key_exchange_dialog is None:
            return
        _as_transmitter_window(self).open_transmitter_help(TRANSMITTER_HELP_KEY_EXCHANGE_PAGE)

    def _close_key_exchange_help(self) -> None:
        """Close public-key input help if that page is open."""
        _as_transmitter_window(self).close_transmitter_help_page(TRANSMITTER_HELP_KEY_EXCHANGE_PAGE)

    def accept_key_exchange_public_key(self) -> None:
        """Accept the active MLKEM1024-X448 public key from the conversation header."""
        if isinstance(self._key_exchange_dialog, MLKEM1024X448KeyExchangeDialog):
            self._key_exchange_dialog.accept_contact_public_key()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Group Creation and Join                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _flash_create_group_button(self, button: QPushButton) -> None:
        """Flash the create-group menu button before opening the dialog."""
        window = _as_transmitter_window(self)
        self._add_contact_flash_generation += 1
        generation = self._add_contact_flash_generation
        window.set_widget_property(button, 'clickFlash', 'true')
        QTimer.singleShot(CLICK_FLASH_MS,
                          window,
                          partial(self._open_create_group_dialog_after_flash, button, generation))

    def _open_create_group_dialog_after_flash(self, button: QPushButton, generation: int) -> None:
        """Clear add-menu flash and continue to the group-creation dialog."""
        if generation != self._add_contact_flash_generation:
            return

        _as_transmitter_window(self).set_widget_property(button, 'clickFlash', 'false')
        if self._add_menu is not None:
            self._add_menu.close()

        self._open_create_group_dialog()

    def _open_create_group_dialog(self) -> None:
        """Open the group-creation form in the conversation pane."""
        self._open_group_form(CreateGroupFlow())

    def _flash_join_group_button(self, button: QPushButton) -> None:
        """Flash the join-group menu button before opening the dialog."""
        window = _as_transmitter_window(self)
        self._add_contact_flash_generation += 1
        generation = self._add_contact_flash_generation
        window.set_widget_property(button, 'clickFlash', 'true')
        QTimer.singleShot(CLICK_FLASH_MS,
                          window,
                          partial(self._open_join_group_dialog_after_flash, button, generation))

    def _open_join_group_dialog_after_flash(self, button: QPushButton, generation: int) -> None:
        """Clear add-menu flash and continue to the group-join dialog."""
        if generation != self._add_contact_flash_generation:
            return

        _as_transmitter_window(self).set_widget_property(button, 'clickFlash', 'false')
        if self._add_menu is not None:
            self._add_menu.close()

        self._open_join_group_dialog()

    def _open_join_group_dialog(self) -> None:
        """Open the join-existing-group form in the conversation pane."""
        self._open_group_form(JoinGroupFlow())

    def _open_group_form(self, flow: CreateGroupFlow | JoinGroupFlow) -> None:
        """Embed a group creation/join form in the conversation pane."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.traffic_masking_enabled():
            window.set_status('Creating and joining groups is disabled during Traffic Masking.')
            return

        if self._group_dialog is not None:
            if self._group_dialog.join_existing == flow.join_existing:
                window.select_add_contact_placeholder()
                QTimer.singleShot(0, self._group_dialog, self._group_dialog.focus_name)
                return
            self.clear_embedded_group_form(remove_placeholder=True)

        self.clear_embedded_add_contact_form(remove_placeholder=True)
        self.clear_profile_selection()
        self.clear_embedded_key_exchange(remove_add_placeholder=True)

        # Bind placeholder and completion callbacks to this exact form instance.
        dialog = flow.create_dialog(window, backend, window.display_settings.accent_color)
        dialog.setWindowFlags(Qt.WindowType.Widget)
        dialog.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        dialog.placeholder_changed.connect(partial(self._update_group_placeholder, dialog))
        dialog.action_enabled_changed.connect(
            window.conversation_pane.embedded_workflow_header_actions.set_group_form_submit_enabled)
        finished = cast(SignalInstance, cast(object, dialog.finished))
        finished.connect(partial(self._finish_embedded_group_form, dialog))

        self._group_dialog = dialog
        pane = window.conversation_pane
        pane.group_submit_button.setText(dialog.action_text)
        pane.embedded_workflow_header_actions.set_group_form_submit_enabled(dialog.can_submit)
        window.show_add_contact_placeholder(dialog.placeholder_title, '', 'Draft group')
        pane.embedded_workflow_host.show_workflow(dialog)
        window.select_add_contact_placeholder()
        window.render_group_form_header()
        window.set_status('Enter group details')
        window.update_conversation_state()
        QTimer.singleShot(0, dialog, dialog.focus_name)

    def _finish_embedded_group_form(self, dialog: GroupFormDialog, result: int) -> None:
        """Complete or cancel the exact group form that emitted its result."""
        if result == QDialog.DialogCode.Accepted.value:
            self._embedded_group_form_accepted(dialog)
        else:
            self.cancel_embedded_group_form(dialog)

    def _embedded_group_form_accepted(self, dialog: GroupFormDialog) -> None:
        """Finish the accepted embedded group creation/join form."""
        # GroupFormDialog accepts only after the backend returned its created group.
        group = cast('GroupDisplay', dialog.created_group)

        window = _as_transmitter_window(self)
        flow   = JoinGroupFlow() if dialog.join_existing else CreateGroupFlow()
        self.clear_embedded_group_form(remove_placeholder=True)
        window.refresh_contacts(select_address=window.group_selector(group.group_id))
        window.set_status(flow.success_status(group))

    def _update_group_placeholder(self, dialog: GroupFormDialog, title: str) -> None:
        """Refresh the draft group row while the embedded form is active."""
        if self._group_dialog is not dialog:
            return

        window = _as_transmitter_window(self)
        window.show_add_contact_placeholder(title, '', 'Draft group')
        if window.is_add_contact_placeholder_address(window.selected_address):
            window.render_group_form_header()

    def cancel_embedded_group_form(self, dialog: O[GroupFormDialog] = None) -> None:
        """Cancel the embedded group form."""
        window = _as_transmitter_window(self)
        active_dialog = dialog if dialog is not None else self._group_dialog
        flow = JoinGroupFlow() if bool(active_dialog is not None and active_dialog.join_existing) else CreateGroupFlow()
        self.clear_embedded_group_form(remove_placeholder=True)
        window.set_status(flow.cancel_status(active_dialog))
        window.update_conversation_state()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Contact Key Exchange                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _begin_contact_add(self, dialog: AddContactDialog) -> None:
        """Start the authorized exchange only while its original form is active."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if dialog is not self._add_contact_dialog or backend is None:
            return

        if ContactCreationFlow.uses_psk(dialog):
            self._show_psk_disclaimer(dialog.address, dialog.nick, dialog.entered_nick)
            return

        try:
            public_key = ContactCreationFlow.begin_public_key_exchange(backend, dialog)
        except CONTACT_CREATION_ERRORS as error:
            window.refresh_contacts()
            window.set_status(str(error))
            window.conversation_pane.embedded_workflow_host.show_workflow(dialog)
            window.update_conversation_state()
            return

        self.clear_embedded_add_contact_form(remove_placeholder=True)
        self.clear_profile_selection(committed=True)
        self.show_mlkem1024x448_key_exchange(public_key, select_address=public_key.contact_address)

    def _show_psk_disclaimer(self, address: str, nick: str, entered_nick: str) -> None:
        """Embed the PSK disclaimer before starting PSK contact creation."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        flow = PSKExchangeFlow(address, nick, entered_nick)
        self.clear_embedded_add_contact_form(remove_placeholder=False)
        self.clear_embedded_key_exchange()
        window.show_add_contact_placeholder(flow.placeholder_title, flow.address)
        window.select_add_contact_placeholder()
        window.render_add_contact_header()

        # Keep the address and the appropriate nickname for each continuation.
        disclaimer = flow.create_disclaimer(window, window.display_settings.accent_color)
        disclaimer.setWindowFlags(Qt.WindowType.Widget)
        disclaimer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        disclaimer.go_back_requested.connect(partial(self._return_to_psk_add_contact_form, flow.address, flow.entered_nick))
        disclaimer.proceed_requested.connect(partial(self.open_psk_key_exchange, flow.address, flow.nick))

        window.conversation_pane.embedded_workflow_host.show_workflow(disclaimer)
        self._key_exchange_dialog = disclaimer
        window.render_add_contact_header()
        window.set_status('Review the PSK disclaimer before proceeding')
        window.update_conversation_state()

    def _return_to_psk_add_contact_form(self, address: str, entered_nick: str) -> None:
        """Return from the PSK disclaimer to the add-contact form."""
        self.clear_embedded_key_exchange()
        self.open_add_contact_dialog(initial_address = address,
                                     initial_nick    = entered_nick)

    def open_psk_key_exchange(self, address: str, nick: str) -> None:
        """Embed the PSK contact-add workflow in the conversation pane."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        flow = PSKExchangeFlow(address, nick)
        self.clear_embedded_add_contact_form(remove_placeholder=False)
        self.clear_embedded_key_exchange()
        window.show_add_contact_placeholder(flow.placeholder_title, flow.address)
        window.select_add_contact_placeholder()
        window.render_add_contact_header()

        key_exchange_dialog = flow.create_setup(window, backend)
        key_exchange_dialog.setWindowFlags(Qt.WindowType.Widget)
        key_exchange_dialog.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        window.conversation_pane.embedded_workflow_host.show_workflow(key_exchange_dialog)
        self._key_exchange_dialog = key_exchange_dialog
        window.render_add_contact_header()

        def refresh_after_psk(_result: int) -> None:
            """Refresh contacts after this identity-bound PSK exchange closes."""
            selected_address = flow.selected_address_after_finish(key_exchange_dialog)
            self.clear_embedded_key_exchange(remove_add_placeholder=True)
            self.clear_profile_selection(
                committed=key_exchange_dialog.result() == QDialog.DialogCode.Accepted)
            if key_exchange_dialog.result() == QDialog.DialogCode.Accepted:
                window.refresh_contacts(select_address=selected_address)
            else:
                window.refresh_contacts()

        key_exchange_dialog.finished.connect(refresh_after_psk)
        window.set_status('Generate the pre-shared key material')
        window.update_conversation_state()

    def show_mlkem1024x448_key_exchange(self,
                                        public_key     : MLKEM1024X448PublicKeyDisplay,
                                        select_address : str,
                                        ) -> None:
        """Embed the public-key contact-add workflow in the conversation pane."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        self.clear_embedded_key_exchange()
        window.refresh_contacts(select_address=select_address, emit_selection=False)
        window.set_selected_recipient(select_address)

        # Resolve the header identity from the address captured by the backend result.
        contact = window.contact_for_address(select_address)
        if contact is not None:
            window.render_key_exchange_header(contact)

        pane = window.conversation_pane
        key_exchange_dialog = MLKEM1024X448KeyExchangeDialog(window,
                                                             backend,
                                                             public_key,
                                                             pane.key_exchange_ok_button,
                                                             pane.key_exchange_help_button,
                                                             menu_button  = pane.key_exchange_menu_button,
                                                             accent_color = window.display_settings.accent_color)

        key_exchange_dialog.setWindowFlags(Qt.WindowType.Widget)
        key_exchange_dialog.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        pane.embedded_workflow_host.show_workflow(key_exchange_dialog)
        self._key_exchange_dialog = key_exchange_dialog

        def refresh_after_mlkem1024x448(_result: int) -> None:
            """Refresh the captured address after its hybrid exchange closes."""
            selected_address = select_address if key_exchange_dialog.result() == QDialog.DialogCode.Accepted else ''
            self.clear_embedded_key_exchange(remove_add_placeholder=True)
            window.refresh_contacts(select_address=selected_address)

        key_exchange_dialog.finished.connect(refresh_after_mlkem1024x448)
        window.set_status('Complete contact setup')
        window.update_conversation_state()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Workflow Cleanup                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def clear_embedded_add_contact_form(self, *, remove_placeholder: bool) -> None:
        """Remove the embedded add-contact form, if present."""
        window  = _as_transmitter_window(self)
        actions = window.conversation_pane.embedded_workflow_header_actions
        self._close_add_contact_help()
        actions.set_add_contact_actions_visible(False)
        if self._add_contact_dialog is None:
            if remove_placeholder:
                window.remove_add_contact_placeholder()
            return

        dialog = self._add_contact_dialog
        self._add_contact_dialog = None
        window.dismiss_action_authentication_for_owner(window.conversation_pane.add_contact_ok_button)
        # Block terminal signals before removing the exact widget from the shared stack.
        dialog.blockSignals(True)
        window.conversation_pane.embedded_workflow_host.remove_workflow(dialog)
        dialog.deleteLater()

        if remove_placeholder:
            window.remove_add_contact_placeholder()

    def clear_embedded_group_form(self, *, remove_placeholder: bool) -> None:
        """Remove the embedded group creation/join form, if present."""
        window = _as_transmitter_window(self)
        window.dismiss_action_authentication_for_owner(window.conversation_pane.group_submit_button)
        window.conversation_pane.embedded_workflow_header_actions.set_group_form_actions_visible(False)
        if self._group_dialog is None:
            if remove_placeholder and self._add_contact_dialog is None and self._key_exchange_dialog is None:
                window.remove_add_contact_placeholder()
            return

        dialog = self._group_dialog
        self._group_dialog = None
        # Prevent a programmatic teardown from re-entering accepted/rejected handlers.
        dialog.blockSignals(True)
        window.conversation_pane.embedded_workflow_host.remove_workflow(
            dialog,
            show_default=self._add_contact_dialog is None and self._key_exchange_dialog is None)
        dialog.deleteLater()

        if remove_placeholder:
            window.remove_add_contact_placeholder()

    def clear_embedded_key_exchange(self, *, remove_add_placeholder: bool = False) -> None:
        """Remove the embedded key-exchange view, if present."""
        window  = _as_transmitter_window(self)
        pane    = window.conversation_pane
        actions = pane.embedded_workflow_header_actions
        self._close_key_exchange_help()
        actions.set_add_contact_actions_visible(False)
        actions.set_psk_disclaimer_actions_visible(False)
        if self._key_exchange_dialog is None:
            actions.set_key_exchange_actions_visible(False)
            if self._add_contact_dialog is None:
                pane.embedded_workflow_host.show_widget(None)
            if remove_add_placeholder:
                window.remove_add_contact_placeholder()
            return

        actions.set_key_exchange_actions_visible(False)
        key_exchange_dialog       = self._key_exchange_dialog
        self._key_exchange_dialog = None

        # Teardown must not invoke the workflow completion callback a second time.
        key_exchange_dialog.setEnabled(False)
        key_exchange_dialog.blockSignals(True)
        pane.embedded_workflow_host.remove_workflow(key_exchange_dialog, show_default=self._add_contact_dialog is None)
        key_exchange_dialog.deleteLater()
        if remove_add_placeholder:
            window.remove_add_contact_placeholder()
