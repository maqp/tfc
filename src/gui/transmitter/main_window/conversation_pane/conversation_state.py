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

from dataclasses import dataclass
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QListWidgetItem, QWidget

from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.statics import BLOCKED_CONTACT_PLACEHOLDER, PSK_IMPORT_PENDING_PLACEHOLDER

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


def _as_transmitter_window(mixin: 'ConversationStateMixin') -> 'TransmitterMainWindow':
    """Narrow the state mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


@dataclass(slots=True)
class ConversationState:
    """State model for selected recipient and current conversation mode."""
    selected_address              : O[str] = None
    special_window_return_address : O[str] = None
    selected_contact_ready        : bool   = False


@dataclass(frozen=True, slots=True)
class ConversationViewState:
    """Derived visibility and interactivity state for one conversation render."""
    system_log_selected     : bool
    add_contact_selected    : bool
    special_window_selected : bool
    has_contact             : bool
    add_contact_active      : bool
    profile_selection_active: bool
    group_form_active       : bool
    psk_disclaimer_active   : bool
    psk_contact_active      : bool
    empty_group_selected    : bool
    psk_import_pending      : bool
    traffic_masking_blocked : bool
    contact_is_blocked      : bool
    embedded_widget         : O[QWidget]

    @property
    def conversation_selected(self) -> bool:
        """Return True when a transcript or special window is selected."""
        return self.has_contact or self.special_window_selected

    @property
    def composer_visible(self) -> bool:
        """Return True when the normal message composer should be shown."""
        return not self.special_window_selected and self.embedded_widget is None

    @property
    def recipient_ready(self) -> bool:
        """Return True when outbound message actions may target the recipient."""
        return (self.has_contact
                and not self.special_window_selected
                and not self.empty_group_selected
                and not self.psk_import_pending
                and not self.contact_is_blocked
                and not self.traffic_masking_blocked)


class ConversationStateMixin:
    """Conversation-wide input, transcript, and button enabled state."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Selection State                                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the selection state shared by conversation mixins."""
        super().__init__()
        self._conversation_state: ConversationState = ConversationState()

    @property
    def selected_address(self) -> O[str]:
        """Return the currently selected recipient selector."""
        return self._conversation_state.selected_address

    def set_selected_recipient(self,
                               address : O[str],
                               *,
                               ready   : bool = False,
                               ) -> None:
        """Store the active recipient and its backend-selection readiness together."""
        previous = self._conversation_state.selected_address
        if previous != address:
            _as_transmitter_window(self).close_message_search()
            _as_transmitter_window(self).history_date_picker.close()
            _as_transmitter_window(self).conversation_pane.composer.close_emoji_picker()
            _as_transmitter_window(self).cancel_message_edit()
            if previous is not None:
                _as_transmitter_window(self).remember_conversation_scroll_position(previous)

        self._conversation_state.selected_address       = address
        self._conversation_state.selected_contact_ready = ready

    def set_selected_contact_ready(self, ready: bool) -> None:
        """Record whether the backend has confirmed the active recipient."""
        self._conversation_state.selected_contact_ready = ready

    @property
    def _selected_address(self) -> O[str]:
        """Return the currently selected recipient selector."""
        return self._conversation_state.selected_address

    @_selected_address.setter
    def _selected_address(self, selected_address: O[str]) -> None:
        """Set the currently selected recipient selector."""
        self._conversation_state.selected_address = selected_address

    @property
    def _special_window_return_address(self) -> O[str]:
        """Return the recipient to restore after a special window."""
        return self._conversation_state.special_window_return_address

    @_special_window_return_address.setter
    def _special_window_return_address(self, address: O[str]) -> None:
        """Set the recipient to restore after a special window."""
        self._conversation_state.special_window_return_address = address

    @property
    def special_window_return_address(self) -> O[str]:
        """Return the recipient to restore after a special window."""
        return self._conversation_state.special_window_return_address

    def set_special_window_return_target(self, address: str) -> None:
        """Remember the conversation to restore after leaving a special window."""
        self._conversation_state.special_window_return_address = address

    def clear_special_window_return_target(self) -> None:
        """Forget a special-window return target that is no longer visible."""
        self._conversation_state.special_window_return_address = None

    @property
    def selected_contact_ready(self) -> bool:
        """Return whether backend selection has enabled outbound operations."""
        return self._conversation_state.selected_contact_ready

    @property
    def _selected_contact_ready(self) -> bool:
        """Return True when backend selection for the recipient has completed."""
        return self._conversation_state.selected_contact_ready

    @_selected_contact_ready.setter
    def _selected_contact_ready(self, ready: bool) -> None:
        """Set backend selection readiness for the active recipient."""
        self._conversation_state.selected_contact_ready = ready

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Derived Conversation State                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def update_conversation_state(self) -> None:
        """Enable message controls when a contact is selected."""
        window     = _as_transmitter_window(self)
        view_state = self._derive_conversation_view_state(window)

        self._sync_embedded_workflow_actions(window, view_state)
        self._sync_composer_controls(window, view_state)
        self._sync_conversation_header(window, view_state)

    def _derive_conversation_view_state(self,
                                        window: 'TransmitterMainWindow',
                                        ) -> ConversationViewState:
        """Derive one consistent UI snapshot from selection and workflow state."""
        selected_address         = self._conversation_state.selected_address
        system_log_selected      = window.is_system_log_address(selected_address)
        add_contact_selected     = window.is_add_contact_placeholder_address(selected_address)
        special_window_selected  = system_log_selected or add_contact_selected
        add_contact_dialog       = window.active_add_contact_dialog
        profile_selection_dialog = window.active_profile_selection_dialog
        group_dialog             = window.active_group_dialog
        key_exchange_dialog      = window.active_key_exchange_dialog
        add_contact_active       = add_contact_dialog is not None
        group_form_active        = group_dialog       is not None

        # Only one embedded workflow can replace the transcript at a time.
        embedded_widget: O[QWidget]
        if window.active_contact_settings_card is not None:                 embedded_widget = window.active_contact_settings_card
        elif key_exchange_dialog is not None:                               embedded_widget = key_exchange_dialog
        elif add_contact_selected and add_contact_active:                   embedded_widget = add_contact_dialog
        elif add_contact_selected and profile_selection_dialog is not None: embedded_widget = profile_selection_dialog
        else:                                                               embedded_widget = group_dialog if add_contact_selected else None

        empty_group_selected = window.selected_group_is_empty()
        psk_import_pending   = (selected_address is not None
                                and not special_window_selected
                                and not window.is_group_selector(selected_address)
                                and window.contact_waiting_for_receiver_psk(selected_address))

        contact            = window.contact_for_address(selected_address or '')
        contact_is_blocked = contact is not None and contact.is_blocked

        # Lock state is refreshed before deriving whether the active recipient is writable.
        window.ensure_traffic_masking_lock()
        traffic_masking_blocked = window.traffic_masking_blocks_recipient(
            window.selected_backend_recipient())

        embedded_widget = window.scheduled_messages.refresh_conversation(embedded_widget)
        current_item    = cast(O[QListWidgetItem], window.contacts_widget.currentItem())

        return ConversationViewState(
            system_log_selected      = system_log_selected,
            add_contact_selected     = add_contact_selected,
            special_window_selected  = special_window_selected,
            has_contact              = current_item is not None,
            add_contact_active       = add_contact_active,
            profile_selection_active = (profile_selection_dialog is not None and not add_contact_active and key_exchange_dialog is None),
            group_form_active        = group_form_active,
            psk_disclaimer_active    = isinstance(key_exchange_dialog, PSKDisclaimerDialog),
            psk_contact_active       = isinstance(key_exchange_dialog, PSKKeyExchangeDialog),
            empty_group_selected     = empty_group_selected,
            psk_import_pending       = psk_import_pending,
            traffic_masking_blocked  = traffic_masking_blocked,
            contact_is_blocked       = contact_is_blocked,
            embedded_widget          = embedded_widget)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         View Synchronization                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _sync_embedded_workflow_actions(window     : 'TransmitterMainWindow',
                                        view_state : ConversationViewState,
                                        ) -> None:
        """Show only the header actions belonging to the active embedded form."""
        actions = window.conversation_pane.embedded_workflow_header_actions

        actions.set_psk_disclaimer_actions_visible(view_state.psk_disclaimer_active and view_state.add_contact_selected)
        actions.set_add_contact_actions_visible((view_state.add_contact_active or view_state.profile_selection_active or view_state.psk_contact_active)
                                                and view_state.add_contact_selected,
                                                show_submit_actions=view_state.add_contact_active or view_state.profile_selection_active)
        actions.set_group_form_actions_visible(view_state.group_form_active and view_state.add_contact_selected)

    def _sync_composer_controls(self,
                                window     : 'TransmitterMainWindow',
                                view_state : ConversationViewState,
                                ) -> None:
        """Apply composer visibility, placeholder, focus, and enabled state."""
        blocked = (view_state.empty_group_selected
                   or view_state.contact_is_blocked
                   or view_state.traffic_masking_blocked)

        pane = window.conversation_pane
        if window.is_editing_message and (blocked or not view_state.composer_visible or view_state.psk_import_pending):
            window.cancel_message_edit()
        if blocked:
            pane.message_input.clear()

        window.set_message_input_placeholder(self._message_placeholder(window, view_state),
                                             muted=view_state.contact_is_blocked or view_state.psk_import_pending)

        for widget in (pane.composer, pane.message_input, pane.file_button, pane.send_button):
            widget.setVisible(view_state.composer_visible)
        pane.composer.set_editing_message(window.is_editing_message)

        return_enabled = (view_state.system_log_selected
                          and window.special_window_return_available())
        pane.return_button.setVisible(view_state.system_log_selected)
        pane.return_button.setEnabled(return_enabled)
        for shortcut in window.return_shortcuts:
            shortcut.setEnabled(return_enabled)
        if return_enabled:
            self.focus_special_window_return_button()

        pane.header.setVisible(window.active_contact_settings_card is None)
        pane.embedded_workflow_host.show_widget(view_state.embedded_widget)
        input_interactive = (window.backend is not None
                             and view_state.has_contact
                             and view_state.composer_visible
                             and not view_state.psk_import_pending
                             and not blocked)
        self._set_message_input_interactive(window, input_interactive)
        self._set_messages_interactive(window, view_state.conversation_selected)

        outbound_enabled = view_state.recipient_ready and self._conversation_state.selected_contact_ready
        pane.file_button.setEnabled(outbound_enabled and not window.is_editing_message)
        pane.composer.submit_edit_button.setEnabled(outbound_enabled)
        pane.send_button.setEnabled(outbound_enabled
                                    or (view_state.psk_import_pending and not view_state.contact_is_blocked))
        window.update_send_button_style()

    @staticmethod
    def _message_placeholder(window     : 'TransmitterMainWindow',
                             view_state : ConversationViewState,
                             ) -> str:
        """Return the composer placeholder explaining the current write state."""
        if view_state.contact_is_blocked:      return BLOCKED_CONTACT_PLACEHOLDER
        if view_state.empty_group_selected:    return 'Add members to this group first'
        if view_state.psk_import_pending:      return PSK_IMPORT_PENDING_PLACEHOLDER
        if view_state.traffic_masking_blocked: return window.traffic_masking_block_message()
        if window.is_editing_message:          return 'Editing message'
        return 'Message'

    def _sync_conversation_header(self,
                                  window     : 'TransmitterMainWindow',
                                  view_state : ConversationViewState,
                                  ) -> None:
        """Render header actions and empty-state content for the active selection."""
        window.system_log_button.setChecked(view_state.system_log_selected)

        schedule_open       = window.scheduled_messages.is_view_open
        scheduled_recipient = window.selected_recipient_name() if schedule_open else None

        header = window.conversation_pane.header
        header.show_scheduled_messages(scheduled_recipient)
        header.conversation_menu_button.setVisible(view_state.has_contact and not view_state.special_window_selected
                                                   and view_state.embedded_widget is None)

        if header.conversation_menu_button.isHidden():
            header.conversation_menu.close()
            window.close_message_search()
            window.history_date_picker.close()

        migration_button = window.conversation_pane.header.complete_migration_button
        migration_button.setVisible(False)

        contact = window.contact_for_address(self._conversation_state.selected_address or '')
        backend = window.backend

        if (view_state.has_contact and not view_state.special_window_selected
                and contact is not None and backend is not None):
            migration_button.setVisible(backend.get_pending_migration(contact.address) is not None)
            migration_button.setEnabled(not window.traffic_masking_enabled())

        if migration_button.isHidden():
            window.close_complete_migration_popover()

        if view_state.special_window_selected:
            if view_state.group_form_active:
                window.render_group_form_header()
            elif view_state.add_contact_selected:
                window.render_add_contact_header()
            window.hide_verification_button()
            window.set_traffic_masking_button_visible(False)
            return

        selected_address = self._conversation_state.selected_address
        if view_state.has_contact:
            if window.is_group_selector(selected_address):
                window.hide_verification_button()
            else:
                window.update_verification_button(window.contacts_by_address[cast(str, selected_address)])
            window.set_traffic_masking_button_visible(
                not schedule_open and window.current_selection_allows_traffic_masking())
            return

        window.hide_verification_button()
        window.set_traffic_masking_button_visible(False)
        window.set_message_input_placeholder('Select contact first', muted=True)
        window.conversation_title.setText('No contact selected')
        window.conversation_title.setToolTip('')
        window.conversation_title.setCursor(Qt.CursorShape.ArrowCursor)
        window.set_conversation_meta('Add or select a contact')
        window.set_messages_html(window.no_conversation_selected_html())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Focus and Interaction                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _set_message_input_interactive(window      : 'TransmitterMainWindow',
                                       interactive : bool,
                                       ) -> None:
        """Enable or disable the composer input for the current selection."""
        message_input = window.message_input
        message_input.setEnabled(interactive)
        message_input.setFocusPolicy(
            Qt.FocusPolicy.StrongFocus if interactive else Qt.FocusPolicy.NoFocus)
        window.conversation_pane.composer.emoji_button.setEnabled(interactive)
        if not interactive:
            window.conversation_pane.composer.close_emoji_picker()

    def focus_special_window_return_button(self) -> None:
        """Keep keyboard activation on Return while a special window is open."""
        window = _as_transmitter_window(self)
        return_button = window.conversation_pane.return_button
        if not return_button.isVisible() or not return_button.isEnabled():
            return

        return_button.setFocus(Qt.FocusReason.OtherFocusReason)
        QTimer.singleShot(0, self._restore_special_window_return_focus)

    def _restore_special_window_return_focus(self) -> None:
        """Restore Return focus after Qt has applied pending visibility changes."""
        return_button = _as_transmitter_window(self).conversation_pane.return_button
        if return_button.isVisible() and return_button.isEnabled():
            return_button.setFocus(Qt.FocusReason.OtherFocusReason)

    @staticmethod
    def _set_messages_interactive(window      : 'TransmitterMainWindow',
                                  interactive : bool,
                                  ) -> None:
        """Enable or disable transcript focus, mouse events, and text selection."""
        messages = window.message_view
        messages.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, not interactive)
        messages.setFocusPolicy(Qt.FocusPolicy.StrongFocus if interactive else Qt.FocusPolicy.NoFocus)

        interaction_flags = (Qt.TextInteractionFlag(Qt.TextInteractionFlag.TextSelectableByMouse.value
                                                    | Qt.TextInteractionFlag.LinksAccessibleByMouse.value)
                             if interactive else Qt.TextInteractionFlag.NoTextInteraction)

        messages.setTextInteractionFlags(interaction_flags)
        if not interactive and messages.hasFocus():
            messages.clearFocus()
