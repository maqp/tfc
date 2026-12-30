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

import time

from functools import partial
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, QStringListModel, Qt, Signal
from PySide6.QtGui import QKeySequence, QResizeEvent, QShortcut, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCompleter,
    QDialog,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPushButton,
    QSplitter,
    QWidget,
    QWidgetAction,
)

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.profile import ProfileScheduleRow
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.datagrams.tx_rp.migration_request import MigrationRequestRecord
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle, show_top_left_anchored_popover
from src.gui.common.widgets.buttons import IconButton, PrimaryButton
from src.gui.common.widgets.chrome import Page
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.complete_migration_popover import CompleteMigrationPopover
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import SelectProfileDialog
from src.gui.transmitter.contact_management.contact_details.change_contact_address_view import ChangeContactAddressView
from src.gui.transmitter.contact_management.contact_details.contact_details_mixin import ContactDetailsMixin
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_mixin import KeyVerificationMixin
from src.gui.transmitter.contact_management.contact_sharing.contact_sharing_mixin import ContactSharingMixin
from src.gui.transmitter.create_profile_popover import CreateProfilePopover
from src.gui.transmitter.delete_profile_popover import DeleteProfilePopover
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog
from src.gui.transmitter.help.help_files import (
    TRANSMITTER_HELP_CONTACT_ADDRESS_CHANGE_PAGE,
    TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE,
)
from src.gui.transmitter.main_window.conversation_pane.contact_selection import ContactSelectionMixin
from src.gui.transmitter.main_window.conversation_pane.conversation_header import ContactNameLabel, ConversationHeaderMixin
from src.gui.transmitter.main_window.conversation_pane.conversation_pane import ConversationPane
from src.gui.transmitter.main_window.conversation_pane.conversation_state import ConversationStateMixin
from src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host import (
    ContactCreationMixin,
    EmbeddedWorkflowHeaderActions,
    EmbeddedWorkflowHost,
    EmbeddedWorkflowStack,
)
from src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog, EphemeralMsgLogMixin
from src.gui.transmitter.main_window.conversation_pane.forward_message_panel import FORWARD_SELECTION_ERRORS, ForwardMessagePanel
from src.gui.transmitter.main_window.conversation_pane.message_composer import MessageComposer, MessageInput
from src.gui.transmitter.main_window.conversation_pane.message_composer_actions import ComposerActionsMixin
from src.gui.transmitter.main_window.conversation_pane.message_composer_commands import COMPOSER_COMMAND_ERRORS, ComposerCommandsMixin
from src.gui.transmitter.main_window.conversation_pane.message_composer_completion import ComposerCompleter, ComposerCompletionMixin
from src.gui.transmitter.main_window.conversation_pane.message_search_popover import MessageSearchPopover
from src.gui.transmitter.main_window.conversation_pane.scheduled_messages import ScheduledMessagesUI
from src.gui.transmitter.main_window.header_bar import HeaderBar
from src.gui.transmitter.main_window.navigation_pane.contact_list import ContactList, ProfileListWidget, RecipientListDelegate
from src.gui.transmitter.main_window.navigation_pane.navigation_pane import NavigationPane
from src.gui.transmitter.main_window.navigation_pane.system_windows import SystemLog
from src.gui.transmitter.onion_service_setup.onion_service_restart import OnionServiceSetupRestart
from src.gui.transmitter.profile_migration_view import ProfileMigrationView
from src.gui.transmitter.profile_settings_dialog import ProfileSettingsDialog
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationMixin
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from src.gui.transmitter.shared_ui_infrastructure.display_appearance import AppearanceMixin
from src.gui.transmitter.shared_ui_infrastructure.shared_popovers import PopoverMixin
from src.gui.transmitter.traffic_masking.traffic_masking_mixin import TrafficMaskingMixin

if TYPE_CHECKING:
    from src.gui.common.widgets.dialogs import AboutPopover
    from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover


PROFILE_ACTION_ERRORS = (OSError, RuntimeError, SoftError, ValidationError, ValueError)


class TransmitterMainWindow(AppearanceMixin,
                            ContactListMixin,
                            ContactCreationMixin,
                            ContactSharingMixin,
                            ContactDetailsMixin,
                            KeyVerificationMixin,
                            ComposerCompletionMixin,
                            ComposerActionsMixin,
                            ComposerCommandsMixin,
                            ContactSelectionMixin,
                            ConversationHeaderMixin,
                            EphemeralMsgLogMixin,
                            ConversationStateMixin,
                            TrafficMaskingMixin,
                            PopoverMixin,
                            ActionAuthenticationMixin,
                            Page):
    """Primary transmitter main screen."""

    exit_requested = Signal()
    lock_requested = Signal()
    local_key_setup_requested = Signal()
    connection_view_requested = Signal()
    accent_color_changed = Signal(str)
    block_contact_requested = Signal(str, bool)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Main Window Composition                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the main conversation page."""
        super().__init__()

        # Declare the long-lived application and workflow state in one inventory.
        self._backend                 : O[TransmitterBackend]    = None
        self._profile_settings_dialog : O[ProfileSettingsDialog] = None
        self._create_profile_popover  : O[CreateProfilePopover]  = None
        self._delete_profile_popover  : O[DeleteProfilePopover]  = None
        self._profile_migration_view  : O[ProfileMigrationView]  = None
        self._forward_message_panel   : O[ForwardMessagePanel]   = None
        self._onion_service_restart   : OnionServiceSetupRestart = OnionServiceSetupRestart()

        self._contact_address_change_view : O[ChangeContactAddressView] = None

        self.block_contact_requested.connect(self.set_contact_blocked)

        self._complete_migration_handle = AnchoredPopoverHandle(self, partial(show_top_left_anchored_popover, self))
        self._message_search_handle     = AnchoredPopoverHandle(self)

        # Construction helpers populate these widgets before initialization ends.
        self._header_logo                      : QLabel
        self._lock_button                      : IconButton
        self._info_button                      : IconButton
        self._main_menu_button                 : IconButton

        self._body                             : QSplitter
        self._right_pane                       : EmbeddedWorkflowStack
        self._system_log_button                : SystemLog
        self._add_button                       : IconButton
        self._contacts                         : ContactList
        self._profiles                         : ProfileListWidget
        self._status                           : QLabel

        self._chat_panel                       : ConversationPane
        self._conversation_title               : ContactNameLabel
        self._psk_disclaimer_go_back_button    : QPushButton
        self._psk_disclaimer_proceed_button    : QPushButton
        self._add_contact_cancel_button        : QPushButton
        self._add_contact_ok_button            : QPushButton
        self._group_cancel_button              : QPushButton
        self._group_submit_button              : QPushButton
        self._add_contact_help_button          : QPushButton
        self._key_exchange_ok_button           : QPushButton
        self._key_exchange_help_button         : QPushButton
        self._return_button                    : QPushButton
        self._verification_button              : IconButton
        self._traffic_masking_button           : QPushButton
        self._conversation_meta                : QLabel

        self._embedded_workflow_header_actions : EmbeddedWorkflowHeaderActions
        self._messages                         : EphemeralMsgLog
        self._messages_viewport                : QWidget
        self._embedded_workflow_host           : EmbeddedWorkflowHost
        self._conversation_stack               : EmbeddedWorkflowStack
        self._composer                         : MessageComposer
        self._message_input                    : MessageInput
        self._file_button                      : IconButton
        self._send_button                      : PrimaryButton

        self._message_completion_model         : QStringListModel
        self._message_completer                : ComposerCompleter
        self._return_shortcuts                 : list[QShortcut]
        self._next_contact_shortcut            : QShortcut
        self._previous_contact_shortcut        : QShortcut

        self.apply_accent_theme(self._display_settings.accent_color)

        self._create_header()
        navigation_pane   = self._create_navigation_pane()
        conversation_pane = self._create_conversation_pane()
        self._bind_conversation_widgets(conversation_pane)
        self.scheduled_messages = ScheduledMessagesUI(self)
        self._configure_message_completion()
        self._create_navigation_shortcuts()
        self._assemble_page(navigation_pane, conversation_pane)

        # Apply appearance only after every theme-dependent control exists.
        self.mark_appearance_controls_ready()
        self.apply_message_text_contrast()
        self.update_conversation_state()

    def _create_header(self) -> None:
        """Create the program identity and global action row."""
        header = HeaderBar()
        header.about_requested     .connect(self.toggle_about)
        header.lock_requested      .connect(self.lock_requested.emit)
        header.connection_requested.connect(self.connection_view_requested.emit)
        header.menu_requested      .connect(self.open_main_menu)

        self._header_logo      = header.logo_label
        self._lock_button      = header.lock_button
        self._info_button      = header.connection_button
        self._main_menu_button = header.menu_button
        self._page_layout.addWidget(header)

    def _create_navigation_pane(self) -> NavigationPane:
        """Create profile, contact, and system-log navigation controls."""
        self._body = QSplitter(Qt.Orientation.Horizontal)
        self._body.setChildrenCollapsible(False)

        navigation_pane = NavigationPane(self.active_accent_color)

        # Global navigation actions stay owned by the window, not the visual pane.
        system_log_button = navigation_pane.system_log_button
        system_log_button.clicked.connect(self.select_system_log)

        add_button = navigation_pane.add_button
        add_button.clicked.connect(self.open_add_menu)

        self._system_log_button = system_log_button
        self._add_button = add_button

        # Recipient rows drive conversation selection and identity-bound menus.
        self._contacts = navigation_pane.contacts
        self._contacts.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self._contacts.setDefaultDropAction(Qt.DropAction.MoveAction)
        self._contacts.setDropIndicatorShown(False)
        self._contacts.conversation_moved        .connect(self._move_conversation_to_index)
        self._contacts.itemClicked               .connect(self.flash_contact_selection)
        self._contacts.currentItemChanged        .connect(self.select_contact)
        self._contacts.customContextMenuRequested.connect(self.open_contact_context_menu)

        # Profile rows change the active Source identity independently of recipients.
        self._profiles = navigation_pane.profiles
        self._profiles.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self._profiles.setDefaultDropAction(Qt.DropAction.MoveAction)
        self._profiles.setDropIndicatorShown(False)
        self._profiles.conversation_moved.connect(self._move_profile_to_index)
        self._profiles.currentItemChanged.connect(self._select_profile_row)
        self._profiles.customContextMenuRequested.connect(self._open_profile_context_menu)

        # Keep transient backend feedback below the navigation controls.
        self._status = QLabel('', self)
        self._status.setObjectName('mutedLabel')
        self._status.setWordWrap(True)
        self._status.setVisible(False)

        return navigation_pane

    def _move_conversation_to_index(self,
                                    selector : str,
                                    index    : int,
                                    ) -> None:
        """Save the new conversation order and rebuild the list from backend state."""
        backend = self.backend
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return

        try:
            try:
                # Resolve the row's selector without changing the active conversation.
                if self.is_group_selector(selector):
                    group_id = GroupID.from_string(self.group_id_from_selector(selector))
                    group    = backend.group_list.get_group_by_id(group_id)
                    uid      = WindowUID.for_group(group)
                    pinned   = group.order_no_pinned > 0
                else:
                    contact = backend.contact_list.get_contact_by_address_or_nick(selector)
                    uid     = WindowUID.for_contact(contact)
                    pinned  = contact.order_no_pinned > 0
                backend.move_conversation_to_index(uid, index, pinned=pinned)
            finally:
                # Also discard the preview if the backend rejects a move.
                self.refresh_contacts(emit_selection=False)
        except (KeyError, *PROFILE_ACTION_ERRORS) as error:
            self.set_status(str(error))

    def _create_conversation_pane(self) -> ConversationPane:
        """Create the transcript, embedded workflows, and message composer."""
        return ConversationPane(
            self._display_settings.accent_color,
            self.open_contact_details,
            self.go_back_from_psk_disclaimer_header,
            self.proceed_from_psk_disclaimer_header,
            self.cancel_add_contact_from_header,
            self.submit_add_contact_from_header,
            self.cancel_group_form_from_header,
            self.submit_group_form_from_header,
            self.open_add_contact_help,
            self.accept_key_exchange_public_key,
            self.open_key_exchange_help,
            self.return_from_special_window,
            self.activate_key_header_button,
            self.toggle_traffic_masking,
            self._send_message,
            partial(self._send_message, whisper=True),
            self.send_file,
            self._open_send_context_menu,
            self.update_send_button_style)

    def _bind_conversation_widgets(self, conversation_pane: ConversationPane) -> None:
        """Expose conversation-pane controls to the cooperating feature mixins."""
        # Preserve one shared widget instance for every mixin-facing capability.
        self._chat_panel                       = conversation_pane
        self._conversation_title               = conversation_pane.conversation_title
        self._psk_disclaimer_go_back_button    = conversation_pane.psk_disclaimer_go_back_button
        self._psk_disclaimer_proceed_button    = conversation_pane.psk_disclaimer_proceed_button
        self._add_contact_cancel_button        = conversation_pane.add_contact_cancel_button
        self._add_contact_ok_button            = conversation_pane.add_contact_ok_button
        self._group_cancel_button              = conversation_pane.group_cancel_button
        self._group_submit_button              = conversation_pane.group_submit_button
        self._add_contact_help_button          = conversation_pane.add_contact_help_button
        self._key_exchange_ok_button           = conversation_pane.key_exchange_ok_button
        self._key_exchange_help_button         = conversation_pane.key_exchange_help_button
        self._return_button                    = conversation_pane.return_button
        self._verification_button              = conversation_pane.verification_button
        self._traffic_masking_button           = conversation_pane.traffic_masking_button
        self._conversation_meta                = conversation_pane.conversation_meta
        self._embedded_workflow_header_actions = conversation_pane.embedded_workflow_header_actions
        self._messages                         = conversation_pane.messages

        conversation_pane.header.load_history_requested.connect(self.load_selected_message_history)
        self._messages.edit_requested     .connect(self.begin_message_edit)
        self._messages.delete_requested   .connect(self.delete_sent_message)
        self._messages.forward_requested  .connect(self.open_message_forwarding)
        self._messages.revisions_requested.connect(self.show_message_revisions)

        conversation_pane.composer.cancel_edit_button.clicked.connect(self.cancel_message_edit)
        conversation_pane.composer.submit_edit_button.clicked.connect(self.submit_message_edit)

        conversation_pane.header.complete_migration_button.clicked.connect(self._request_complete_migration)
        conversation_pane.header.search_requested.connect(self.open_message_search)

        self._messages_viewport = conversation_pane.messages_viewport
        self._messages_viewport.setMouseTracking(True)

        self._embedded_workflow_host = conversation_pane.embedded_workflow_host
        self._conversation_stack     = conversation_pane.conversation_stack
        self._composer               = conversation_pane.composer
        self._composer.favorite_error.connect(self.set_status)
        self._message_input = conversation_pane.message_input
        self.set_message_input_placeholder ('Message')

        self._file_button = conversation_pane.file_button
        self._send_button = conversation_pane.send_button

    def _configure_message_completion(self) -> None:
        """Connect command completion to the shared message input."""
        self._message_completion_model = QStringListModel(self)
        self._message_completer        = ComposerCompleter(self._message_completion_model, self)

        self._message_completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._message_completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self._message_completer.setWidget(self._message_input)
        self._message_completer.activated.connect(self._insert_message_completion)
        self._message_input.textChanged.connect(lambda: self.update_message_completion_context(self._message_input.toPlainText()))

        completion_popup = cast(QAbstractItemView, self._message_completer.popup())
        completion_popup.installEventFilter(self)

        self.apply_completion_popup_theme()
        self._message_input.installEventFilter(self)
        self._messages_viewport.installEventFilter(self)

    def _create_navigation_shortcuts(self) -> None:
        """Create keyboard shortcuts for workflows and adjacent conversations."""
        # Enter returns from whichever embedded workflow currently owns the header.
        self._return_shortcuts = [QShortcut(QKeySequence('Return'), self),
                                  QShortcut(QKeySequence('Enter'),  self)]

        for shortcut in self._return_shortcuts:
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(self.click_return_button)
            shortcut.setEnabled(False)

        self._next_contact_shortcut = QShortcut(QKeySequence('Ctrl+Tab'), self)
        self._next_contact_shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        self._next_contact_shortcut.activated.connect(partial(self._select_adjacent_contact, 1))

        self._previous_contact_shortcut = QShortcut(QKeySequence('Ctrl+Shift+Tab'), self)
        self._previous_contact_shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        self._previous_contact_shortcut.activated.connect(partial(self._select_adjacent_contact, -1))

    def _assemble_page(self,
                       navigation_pane   : NavigationPane,
                       conversation_pane : ConversationPane,
                       ) -> None:
        """Place navigation and conversation panes in the resizable page body."""
        self._right_pane = EmbeddedWorkflowStack(conversation_pane)
        self._body.addWidget(navigation_pane)
        self._body.addWidget(self._right_pane)
        self._body.setSizes([300, 760])
        self._page_layout.addWidget(self._body, stretch=1)

        self._contacts.itemClicked       .connect(self._close_profile_migration)
        self._contacts.currentItemChanged.connect(self._close_profile_migration)
        self._profiles.itemClicked       .connect(self._close_profile_migration)
        self._profiles.currentItemChanged.connect(self._close_profile_migration)
        self._add_button.clicked         .connect(self._close_profile_migration)
        self._system_log_button.clicked  .connect(self._close_profile_migration)

        self._contacts.itemClicked       .connect(self._close_contact_address_change)
        self._contacts.currentItemChanged.connect(self._close_contact_address_change)
        self._profiles.itemClicked       .connect(self._close_contact_address_change)
        self._profiles.currentItemChanged.connect(self._close_contact_address_change)
        self._add_button.clicked         .connect(self._close_contact_address_change)
        self._system_log_button.clicked  .connect(self._close_contact_address_change)

        self._contacts.itemClicked       .connect(self._close_forward_message_panel)
        self._contacts.currentItemChanged.connect(self._close_forward_message_panel)
        self._contacts.currentItemChanged.connect(conversation_pane.header.conversation_menu.close)
        self._profiles.itemClicked       .connect(self._close_forward_message_panel)
        self._profiles.currentItemChanged.connect(self._close_forward_message_panel)
        self._profiles.currentItemChanged.connect(conversation_pane.header.conversation_menu.close)
        self._add_button.clicked         .connect(self._close_forward_message_panel)
        self._system_log_button.clicked  .connect(self._close_forward_message_panel)

    def open_message_search(self) -> None:
        """Toggle the search form anchored to the conversation menu button."""
        button = self.conversation_pane.header.conversation_menu_button
        if button.isHidden():
            return
        popover = self._message_search_handle.toggle(lambda: MessageSearchPopover(self), button)
        if isinstance(popover, MessageSearchPopover):
            address = self.selected_address
            popover.set_history_enabled(address is not None and self.has_stored_message_history(address))
            popover.history_toggle.set_accent_color(self.active_accent_color())
            popover.submitted             .connect(self.submit_message_search)
            popover.message_selected      .connect(self.jump_to_message)
            popover.history_toggle.toggled.connect(self.toggle_message_search_history)
            # Cancel this search's password prompt when the search closes or changes.
            search_popover: MessageSearchPopover = popover
            popover.finished.connect(lambda _result: self.dismiss_action_authentication_for_owner(search_popover))
            popover.search_input.setFocus()

    def search_loaded_messages(self, query: str) -> None:
        """Populate the open search with matches from the visible conversation."""
        popover = self._message_search_handle.popover
        address = self.selected_address
        if address is None or not isinstance(popover, MessageSearchPopover):
            return
        popover.show_results(self.search_message_history(address, query,
                                                       include_history=popover.history_toggle.isChecked()))
        self._message_search_handle.position()

    def submit_message_search(self, query: str) -> None:
        """Show local matches and send the exact query and scope to Receiver."""
        self.search_loaded_messages(query)
        popover = self._message_search_handle.popover
        address = self.selected_address
        backend = self.backend
        if address is None or not isinstance(popover, MessageSearchPopover):
            return
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return
        try:
            backend.search_messages(self.backend_recipient(address), query,
                                    include_history=popover.history_toggle.isChecked())
        except COMPOSER_COMMAND_ERRORS as error:
            self.set_status(str(error))

    def toggle_message_search_history(self, checked: bool) -> None:
        """Use loaded history or load it under the saved log-access policy."""
        popover = self._message_search_handle.popover
        address = self.selected_address
        if address is None or not isinstance(popover, MessageSearchPopover):
            return
        if not checked or self.has_stored_message_history(address):
            self.submit_message_search(popover.search_input.text())
            return

        # Leave history excluded until loading and any required authentication succeed.
        popover.set_history_enabled(False)
        backend = self.backend
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return

        history_backend : TransmitterBackend   = backend
        history_address : str                  = address
        search_popover  : MessageSearchPopover = popover

        def load_history() -> None:
            """Load the authenticated conversation without clearing its draft."""
            if self._message_search_handle.popover is not search_popover or self.selected_address != history_address:
                return
            try:
                result = history_backend.access_message_log(self.backend_recipient(history_address), 0, False)
            except COMPOSER_COMMAND_ERRORS as error:
                self.set_status(str(error))
                return
            self.store_message_history(history_address, list(result.messages))
            self.render_message_history(history_address, preserve_scroll=True)
            search_popover.set_history_enabled(True)
            self.submit_message_search(search_popover.search_input.text())
            self.set_status(result.message)

        if not backend.settings.ask_password_for_log_access:
            load_history()
            return

        self.open_action_authentication(owner            = self,
                                        anchor           = popover.history_toggle,
                                        on_authenticated = load_history,
                                        arrow_edge       = 'top',
                                        arrow_alignment  = 'left',
                                        description      = 'Search in stored message history.',
                                        blocked_widget   = popover.history_toggle)

    def close_message_search(self) -> None:
        """Close the search form when leaving its conversation."""
        self._message_search_handle.close()

    def open_message_forwarding(self,
                                text      : str,
                                delete_at : int,
                                ) -> None:
        """Open the right-hand recipient chooser for the pointed-to message text."""
        backend = self._backend
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return
        if delete_at and delete_at <= int(time.time()):
            self.set_status('The message to forward has expired.')
            return

        # Replace any workflow already occupying the right pane.
        self._close_forward_message_panel()
        self._close_profile_migration()
        self._close_contact_address_change()
        try:
            panel = ForwardMessagePanel(backend, self._display_settings, self.active_accent_color, text,
                                        delete_at=delete_at)
        except FORWARD_SELECTION_ERRORS as error:
            self.set_status(str(error))
            return
        self._forward_message_panel = panel
        panel.canceled.connect(self._close_forward_message_panel)
        panel.expired.connect(partial(self._expire_forward_message, panel))
        panel.recipient_selected.connect(partial(self._accept_forward_recipient, panel))
        self._right_pane.show_workflow(panel)

    def _accept_forward_recipient(self,
                                  panel      : ForwardMessagePanel,
                                  profile_id : str,
                                  selector   : str,
                                  ) -> None:
        """Select the confirmed destination and place the exact forwarded text in its composer."""
        backend = self._backend
        if self._forward_message_panel is not panel or backend is None:
            return
        if panel.delete_at and panel.delete_at <= int(time.time()):
            self._expire_forward_message(panel)
            return
        try:
            # Confirm the destination still belongs to the chosen profile.
            profile = backend.get_profile_public_key(profile_id)
            if self.is_group_selector(selector):
                available = any(self.group_selector(group.group_id) == selector for group in backend.list_groups(profile))
            else:
                available = any(contact.address == selector for contact in backend.list_contacts(profile))
            if not available:
                panel.show_notice('The selected contact or group is no longer available.')
                return

            # Activate the confirmed profile and conversation.
            if not any(row.active and row.profile_pub_key == profile_id for row in backend.list_profiles()):
                backend.select_profile(profile_id)
                self.dismiss_action_authentication_for_owner(self)
                self.set_selected_recipient(None)

            # Suppress navigation signals so selecting the destination keeps the chooser open.
            self.refresh_contacts(select_address=selector, emit_selection=False)
            if not self.select_contact_address(selector) or not self.selected_contact_ready:
                panel.show_notice(self.status_text)
                return
        except FORWARD_SELECTION_ERRORS as error:
            panel.show_notice(str(error))
            self.set_status(str(error))
            return

        # Copy into the ready composer for review before sending.
        if self.message_input.isEnabled() and not self.conversation_pane.composer.isHidden():
            # Conversation selection may have outlasted the source message.
            if panel.delete_at and panel.delete_at <= int(time.time()):
                self._expire_forward_message(panel)
                return
            text = panel.message_text
            self._close_forward_message_panel()
            self.message_input.set_forwarded_text(text)
            self.update_message_completion_context(self.message_input.toPlainText())
            self.message_input.setFocus()
            self.message_input.moveCursor(QTextCursor.MoveOperation.End)
        else:
            panel.show_notice('The selected conversation is currently unavailable for messages.')

    def _expire_forward_message(self, panel: ForwardMessagePanel) -> None:
        """Release an expired forwarding draft and return to the conversation."""
        if self._forward_message_panel is panel:
            self._close_forward_message_panel()
            self.set_status('The message to forward has expired.')

    def _close_forward_message_panel(self) -> None:
        """Close forwarding, discard its captured text, and restore the conversation pane."""
        panel = self._forward_message_panel
        if panel is None:
            return
        self._forward_message_panel = None
        panel.dismiss()
        self._right_pane.remove_workflow(panel)
        panel.deleteLater()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Backend Attachment                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_backend(self, backend: TransmitterBackend) -> None:
        """Attach backend and load contacts."""
        # Restore trusted display preferences before rendering backend-owned rows.
        self._backend = backend
        self._composer.set_favorite_callbacks(backend.get_emoji_favorites,
                                              backend.set_emoji_favorite,
                                              backend.move_emoji_favorite)
        self.set_display_settings(self.load_display_settings(backend.settings))
        self.apply_accent_theme(       self._display_settings.accent_color)
        self.accent_color_changed.emit(self._display_settings.accent_color)

        self.apply_message_text_contrast()
        self.refresh_contacts()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile List and Selection                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def refresh_profiles(self) -> None:
        """Reload Source-authoritative profile rows without firing selection commands."""
        # Suppress selection commands while replacing the Source-owned snapshot.
        signals_were_blocked = self._profiles.blockSignals(True)
        try:
            self._profiles.clear()
            active_row = -1
            if self._backend is not None:
                show_address = self._display_settings.show_truncated_profile_address_in.shows_profile_list()
                for row, profile in enumerate(self._backend.list_profiles()):
                    self._profiles.addItem(self._create_profile_item(profile, show_address=show_address))
                    if profile.active:
                        active_row = row

            self._profiles.setCurrentRow(active_row)
        finally:
            self._profiles.blockSignals(signals_were_blocked)

        self.refresh_traffic_masking_indicators()

    def _move_profile_to_index(self,
                               profile_id : str,
                               index      : int,
                               ) -> None:
        """Save the new profile order within its section and rebuild the rows."""
        backend = self.backend
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return

        try:
            try:
                profile_pub_key = backend.get_profile_public_key(profile_id)
                profile         = backend.onion_service.profiles.get_profile(profile_pub_key)
                backend.move_profile_to_index(profile_pub_key, index, pinned=profile.order_no_pinned > 0)
            finally:
                # Keep the active profile and discard the preview even after a rejected move.
                self.refresh_profiles()
        except (KeyError, *PROFILE_ACTION_ERRORS) as error:
            self.set_status(str(error))

    @staticmethod
    def _create_profile_item(profile: ProfileDisplay, *, show_address: bool) -> QListWidgetItem:
        """Create a profile row that shows the requested online state."""
        item = QListWidgetItem()
        item.setData(Qt.ItemDataRole.UserRole,          profile.profile_pub_key)
        item.setData(RecipientListDelegate.TITLE_ROLE,  profile.name)
        item.setData(RecipientListDelegate .META_ROLE,  profile.truncated_address if show_address else '')
        item.setData(RecipientListDelegate.STATUS_ROLE, profile.desired_online)
        item.setData(RecipientListDelegate.PINNED_ROLE, profile.order_no_pinned > 0)

        # Accessibility text retains the state conveyed visually by the status dot.
        desired_state   = 'online' if profile.desired_online else 'offline'
        accessible_text = (f'{profile.name}, {profile.truncated_address}, last requested {desired_state}'
                           if show_address else f'{profile.name}, last requested {desired_state}')
        item.setData(Qt.ItemDataRole.AccessibleTextRole, accessible_text)
        item.setToolTip(f'Last requested state: {desired_state}')

        return item

    def _select_profile_row(self,
                            current   : O[QListWidgetItem],
                            _previous : O[QListWidgetItem],
                            ) -> None:
        """Select a profile locally and make Receiver follow encrypted selection."""
        if current is None or self._backend is None:
            return
        # An active key exchange still owns its profile. The address form can be
        # left under its chosen profile while the user browses another one.
        if self._contact_profile_choice is not None and self._key_exchange_dialog is not None:
            self.refresh_profiles()
            self.set_status('Finish or cancel adding the contact before changing profiles.')
            return

        # Resumed exchanges can be reopened from their owning profile's pending contact.
        if self.active_key_exchange_dialog is not None:
            self.clear_embedded_key_exchange()

        previous_profile = self._backend.onion_service.profiles.active_profile_pub_key
        try:
            self._backend.select_profile(str(current.data(Qt.ItemDataRole.UserRole)))
        except PROFILE_ACTION_ERRORS as exc:
            self.set_status(str(exc))
            # Receiver queueing can fail after the Source profile has already changed.
            if self._backend.onion_service.profiles.active_profile_pub_key != previous_profile:
                self.dismiss_action_authentication_for_owner(self)
                self.close_contact_settings_card()
                self.set_selected_recipient(None)
                self.refresh_contacts(refresh_profiles=False)
            self.refresh_profiles()
            return

        # Editors and pending authorization belong to the profile being left.
        self.dismiss_action_authentication_for_owner(self)
        self.close_contact_settings_card()
        self.set_selected_recipient(None)
        # Keep the pressed profile row alive so Qt can drag it on this first press.
        self.refresh_contacts(refresh_profiles=False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Profile Menus and Availability                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_profile_context_menu(self, position: QPoint) -> None:
        """Offer profile settings, removal, and retryable online or offline actions."""
        if self._backend is None:
            return
        item = self._profiles.itemAt(position)
        if item is None:
            return
        profile_pub_key = str(item.data(Qt.ItemDataRole.UserRole))
        profile         = next((row for row in self._backend.list_profiles() if row.profile_pub_key == profile_pub_key), None)
        if profile is None:
            return

        menu = self._build_profile_context_menu(profile)
        menu.popup(self._profiles.viewport().mapToGlobal(position))

    def _build_profile_context_menu(self, profile: ProfileDisplay) -> QMenu:
        """Put the online or offline action first, followed by profile management."""
        menu = QMenu(self)

        # Offer only the transition opposite the current requested state.
        masking_active = self.traffic_masking_enabled()
        online = not profile.desired_online
        self._add_profile_online_action(menu,
                                        profile.profile_pub_key,
                                        'Bring Profile Online' if online else 'Take Profile Offline',
                                        online,
                                        'positive' if online else 'gray',
                                        enabled=not masking_active)

        pinned     = profile.order_no_pinned > 0
        pin_action = menu.addAction('Unpin Profile' if pinned else 'Pin Profile')
        pin_action.setEnabled(not masking_active)
        pin_action.triggered.connect(partial(self._set_profile_pinned, profile.profile_pub_key, not pinned))

        # Group profile settings and deletion separately from online and offline actions.
        menu.addSeparator()
        settings_action = menu.addAction('Rename Profile' if masking_active else 'Profile Settings')
        settings_action.triggered.connect(partial(self._open_profile_administration,
                                                  profile,
                                                  masking_active))

        migrate_action = menu.addAction('Migrate Profile')
        migrate_action.setEnabled(not masking_active)
        migrate_action.triggered.connect(partial(self._open_profile_migration, profile))

        delete_action = QWidgetAction(menu)
        delete_button = QPushButton('Delete Profile', menu)
        delete_button.setProperty('role', 'menuAction')
        delete_button.setProperty('variant', 'danger')
        delete_button.setEnabled(not masking_active)
        delete_button.clicked.connect(partial(self._request_profile_deletion, menu, profile))
        delete_action.setDefaultWidget(delete_button)
        menu.addAction(delete_action)

        return menu

    def _set_profile_pinned(self,
                            profile_id : str,
                            pinned     : bool,
                            ) -> None:
        """Pin or unpin a profile while keeping the current profile active."""
        backend = self.backend
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return

        try:
            try:
                profile_pub_key = backend.get_profile_public_key(profile_id)
                backend.set_profile_pinned(profile_pub_key, pinned=pinned)
            finally:
                self.refresh_profiles()
        except (KeyError, *PROFILE_ACTION_ERRORS) as error:
            self.set_status(str(error))

    def _add_profile_online_action(self,
                                   menu            : QMenu,
                                   profile_pub_key : str,
                                   text            : str,
                                   online          : bool,
                                   variant         : str,
                                   *,
                                   enabled         : bool,
                                   ) -> None:
        """Add the online or offline action, respecting traffic masking restrictions."""
        action = QWidgetAction(menu)
        button = QPushButton(text, menu)
        button.setProperty('role', 'menuAction')
        button.setProperty('variant', variant)
        button.setEnabled(enabled)
        if not enabled:
            button.setToolTip('Disabled during Traffic Masking')

        button.clicked.connect(partial(self._request_profile_online, menu, profile_pub_key, online))
        action.setDefaultWidget(button)
        menu.addAction(action)

    def _request_profile_online(self,
                                menu            : QMenu,
                                profile_pub_key : str,
                                online          : bool,
                                _checked        : bool = False,
                                ) -> None:
        """Close the menu and request the selected profile state."""
        menu.close()
        self._change_profile_online(profile_pub_key, online)

    def _open_profile_administration(self,
                                     profile        : ProfileDisplay,
                                     masking_active : bool,
                                     _checked       : bool = False,
                                     ) -> None:
        """Open the profile operation permitted by the current masking state."""
        if masking_active:
            self._rename_profile(profile)
        else:
            self._open_profile_settings(profile)

    def _request_profile_deletion(self,
                                  menu     : QMenu,
                                  profile  : ProfileDisplay,
                                  _checked : bool = False,
                                  ) -> None:
        """Close the context menu before opening destructive confirmation."""
        menu.close()
        self._delete_profile(profile)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile Administration                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_profile_migration(self,
                                profile  : ProfileDisplay,
                                _checked : bool = False,
                                ) -> None:
        """Show selectable contacts owned by the right-clicked profile."""
        if self._backend is None:
            return
        try:
            contacts         = self._backend.get_profile_contacts(profile.profile_pub_key)
            existing_profile = self._backend.get_profile_public_key(profile.profile_pub_key)
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))
            return

        self._close_profile_migration()
        self._close_forward_message_panel()
        self._close_contact_address_change()
        view = ProfileMigrationView(self._close_profile_migration,
                                    partial(self.open_transmitter_help, TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE),
                                    contacts,
                                    existing_profile,
                                    self._display_settings.accent_color)
        view.contacts_selected.connect(self._select_migration_profile)
        view.profile_selected.connect(self._confirm_migration_profile)
        self.accent_color_changed.connect(view.set_accent_color)
        self._profile_migration_view = view
        self._right_pane.show_workflow(view)

    def open_contact_address_change(self, address: str) -> None:
        """Open replacement-account entry after any required authentication."""
        backend = self._backend
        if backend is None:
            self.set_status('Transmitter backend is not ready')
            return
        if self.traffic_masking_enabled():
            self.set_status('Changing addresses is disabled during Traffic Masking.')
            return
        try:
            profile  = backend.onion_service.profiles.active_profile_pub_key
            contacts = backend.get_profile_contacts(profile.public_bytes_raw.hex())
            if not any(contact.onion_address == address for contact in contacts):
                raise ValidationError('Contact no longer belongs to the selected profile.')
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))
            return

        self.close_contact_settings_card()
        self._close_profile_migration()
        self._close_forward_message_panel()
        self._close_contact_address_change()
        view = ChangeContactAddressView(profile,
                                        address,
                                        self._close_contact_address_change,
                                        partial(self.open_transmitter_help, TRANSMITTER_HELP_CONTACT_ADDRESS_CHANGE_PAGE),
                                        self._display_settings.accent_color)
        view.address_input_changed.connect(partial(self._queue_contact_address_change_input, view))
        view.address_selected.connect(partial(self._change_contact_address, view))
        view.confirmation_entered.connect(partial(self._confirm_contact_address_change, view))
        view.resend_requested.connect(partial(self._resend_contact_address_change, view))
        self.accent_color_changed.connect(view.set_accent_color)
        self._contact_address_change_view = view
        self._right_pane.show_workflow(view)
        view.address_input.setFocus()
        self._queue_contact_address_change_input(view, '')
        try:
            contact_key = OnionPublicKeyContact.from_onion_address(address)
            if backend.awaits_relay_address_code(profile, contact_key):
                backend.resend_address_change(profile, contact_key)
                view.show_confirmation(from_receiver=False)
        except PROFILE_ACTION_ERRORS as error:
            view.set_status(str(error))
            self.set_status(str(error))

    def _change_contact_address(self, view: ChangeContactAddressView) -> None:
        """Start Receiver delivery while preserving the existing local address."""
        selected_address = view.selected_address
        if (self._backend is None or selected_address is None
                or view is not self._contact_address_change_view):
            return
        try:
            self._backend.change_contact_address(
                view.profile_pub_key,
                OnionPublicKeyContact.from_onion_address(view.existing_address),
                selected_address)
        except PROFILE_ACTION_ERRORS as error:
            view.set_status(str(error))
            self.set_status(str(error))
            return
        view.show_confirmation(from_receiver=True)

    def _confirm_contact_address_change(self,
                                        view      : ChangeContactAddressView,
                                        code_text : str,
                                        ) -> None:
        """Advance the address change only after the backend verifies delivery."""
        backend = self._backend
        if backend is None or view is not self._contact_address_change_view:
            return
        try:
            address = OnionPublicKeyContact.from_onion_address(view.existing_address)
            if backend.awaits_relay_address_code(view.profile_pub_key, address):
                if not backend.confirm_relay_address_change(view.profile_pub_key, address, code_text):
                    view.set_status('Incorrect confirmation code')
                    return
                self._close_contact_address_change()
                self.set_status('Contact address change confirmed by Receiver and Relay.')
            else:
                contact = backend.confirm_receiver_address_change(view.profile_pub_key, address, code_text)
                if contact is None:
                    view.set_status('Incorrect confirmation code')
                    return
                old_uid = WindowUID.for_profile_contact(view.profile_pub_key, address)
                new_uid = WindowUID.for_profile_contact(view.profile_pub_key,
                                                        OnionPublicKeyContact.from_onion_address(contact.address))
                self.move_message_history(old_uid, new_uid)
                view.existing_address = contact.address
                self.refresh_contacts(select_address=contact.address, emit_selection=False)
                self.select_contact(self._contacts.currentItem(), None)
                view.show_confirmation(from_receiver=False)
        except PROFILE_ACTION_ERRORS as error:
            view.set_status(str(error))
            self.set_status(str(error))

    def _resend_contact_address_change(self, view: ChangeContactAddressView) -> None:
        """Resend this contact's current Receiver or Relay delivery stage."""
        if self._backend is None or view is not self._contact_address_change_view:
            return
        try:
            self._backend.resend_address_change(view.profile_pub_key,
                                                OnionPublicKeyContact.from_onion_address(view.existing_address))
        except PROFILE_ACTION_ERRORS as error:
            view.set_status(str(error), focus_confirmation=False)
            self.set_status(str(error))
            return
        view.set_status('Address change sent', focus_confirmation=False)

    def _queue_contact_address_change_input(self,
                                            view    : ChangeContactAddressView,
                                            address : str,
                                            ) -> None:
        """Send replacement-account input without crossing the form's owning profile."""
        if self._backend is None:
            return
        try:
            self._backend.queue_address_change_input(view.profile_pub_key, address)
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))

    def _close_contact_address_change(self) -> None:
        """Clear Relay input, close help, and restore the conversation pane."""
        view = self._contact_address_change_view
        if view is None:
            return
        self._queue_contact_address_change_input(view, '')
        self.close_transmitter_help_page(TRANSMITTER_HELP_CONTACT_ADDRESS_CHANGE_PAGE)
        self._contact_address_change_view = None
        self._right_pane.remove_workflow(view)
        view.deleteLater()

    def _select_migration_profile(self) -> None:
        """Authenticate before opening a destination chooser that can create profiles."""
        view = self._profile_migration_view
        if view is None or self._backend is None:
            return
        if self._backend.settings.auth_create_profile:
            self.open_action_authentication(owner            = self,
                                            anchor           = view.ok_button,
                                            on_authenticated = partial(self._show_migration_profiles, view),
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'right',
                                            description      = 'Open the migration profile chooser, including new profile creation.',
                                            blocked_widget   = view,
                                            on_rejected      = partial(self.set_status, 'Profile selection canceled.'))
            return

        self._show_migration_profiles(view)

    def _show_migration_profiles(self, view: ProfileMigrationView) -> None:
        """Open the authorized profile chooser only for its original migration view."""
        if view is not self._profile_migration_view or self._backend is None:
            return
        try:
            profiles = self._backend.list_profiles()
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))
            return
        view.show_profile_selection(profiles)

    def _confirm_migration_profile(self) -> None:
        """Authenticate before creating a destination or sending migration requests."""
        view = self._profile_migration_view
        if view is None or self._backend is None:
            return
        if view.profile_choice is None:
            return

        if self._backend.settings.auth_migrate_profile:
            self.open_action_authentication(owner            = self,
                                            anchor           = view.ok_button,
                                            on_authenticated = partial(self._send_profile_migration, view),
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'right',
                                            description      = 'Migrate the selected contacts to another profile.',
                                            blocked_widget   = view,
                                            on_rejected      = partial(self.set_status, 'Profile migration canceled.'))
            return

        self._send_profile_migration(view)

    def _send_profile_migration(self, view: ProfileMigrationView) -> None:
        """Create the chosen profile and send the authorized migration request."""
        if view is not self._profile_migration_view or self._backend is None:
            return
        choice = view.profile_choice
        if choice is None:
            return

        try:
            if choice.new_profile_name is not None:
                created = self._backend.create_profile(choice.new_profile_name)
                new_profile_id = created.profile_pub_key
                self.refresh_profiles()
            else:
                new_profile_id = cast(str, choice.existing_profile_id)
            new_profile = self._backend.get_profile_public_key(new_profile_id)

            record = MigrationRequestRecord(existing_profile    = view.existing_profile,
                                            new_profile         = new_profile,
                                            contacts_to_migrate = view.selected_contacts)
            self._backend.send_migration_request(record)
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))
            return
        self._close_profile_migration()
        self.update_conversation_state()

    def _close_profile_migration(self) -> None:
        """Close profile migration and return to the conversation pane."""
        view = self._profile_migration_view
        if view is None:
            return

        self.dismiss_action_authentication_for_owner(view)
        self.close_transmitter_help_page(TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE)
        view.dismiss_info()
        self._profile_migration_view = None
        self._right_pane.remove_workflow(view)
        view.deleteLater()

    def _request_complete_migration(self) -> None:
        """Authenticate access to the selected contact's migration completion."""
        backend = self._backend
        address = self.selected_address
        if backend is None or address is None:
            return

        button = self._chat_panel.header.complete_migration_button
        if self._complete_migration_handle.is_open_for(button):
            self.close_complete_migration_popover()
            return

        migration_backend: TransmitterBackend = backend
        profile = migration_backend.onion_service.profiles.active_profile_pub_key

        def open_selected_migration() -> None:
            """Open only the contact and profile captured before authentication."""
            if (self.selected_address == address
                    and migration_backend.onion_service.profiles.active_profile_pub_key == profile):
                self._open_complete_migration()

        if backend.settings.auth_migrate_profile:
            self.open_action_authentication(owner            = self,
                                            anchor           = button,
                                            on_authenticated = open_selected_migration,
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'right',
                                            description      = "Complete this contact's profile migration.",
                                            on_rejected      = partial(self.set_status, 'Profile migration canceled.'))
            return

        open_selected_migration()

    def _open_complete_migration(self) -> None:
        """Open the selected contact's migration confirmation and resend controls."""
        backend = self._backend
        contact = self.contact_for_address(self.selected_address or '')
        if backend is None or contact is None:
            return

        button = self._chat_panel.header.complete_migration_button
        if self._complete_migration_handle.is_open_for(button):
            self.close_complete_migration_popover()
            return

        try:
            request = backend.get_pending_migration(contact.address)
            if request is None:
                self.update_conversation_state()
                return
            old_profile = request.migration_request.existing_profile
            contact_key = request.pub_key_contact
            if backend.awaits_receiver_migration_code(old_profile, contact_key):
                self._show_receiver_migration_confirmation(old_profile, contact_key, contact.nick,
                                                           request.migration_request.new_profile)
                return

            popover = CompleteMigrationPopover(self,
                                               partial(backend.resend_migration_request, contact.address),
                                               partial(backend.begin_contact_migration, old_profile, contact_key),
                                               contact.nick,
                                               request.migration_request.new_profile,
                                               self._display_settings.accent_color)
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))
            return

        self._complete_migration_handle.open(popover, button)
        self.accent_color_changed.connect(popover.set_accent_color)
        popover.confirmation_accepted.connect(partial(self._show_receiver_migration_confirmation,
                                                       old_profile, contact_key, contact.nick,
                                                       request.migration_request.new_profile))

    def _show_receiver_migration_confirmation(self,
                                              old_profile : OnionPublicKeyProfile,
                                              contact_key : OnionPublicKeyContact,
                                              nick        : str,
                                              new_profile : OnionPublicKeyProfile,
                                              ) -> None:
        """Open a separate popover for the encrypted command's Receiver confirmation."""
        backend = self._backend
        if backend is None:
            return
        if (self.selected_address != contact_key.onion_address
                or backend.onion_service.profiles.active_profile_pub_key != old_profile):
            return
        try:
            popover = CompleteMigrationPopover(self,
                                               partial(backend.resend_contact_migration, old_profile, contact_key),
                                               partial(backend.complete_contact_migration, old_profile, contact_key),
                                               nick,
                                               new_profile,
                                               self._display_settings.accent_color,
                                               from_receiver=True)
            self._complete_migration_handle.open(popover, self._chat_panel.header.complete_migration_button)
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))
            return
        self.accent_color_changed.connect(popover.set_accent_color)
        popover.confirmation_accepted.connect(partial(self._finish_contact_migration, new_profile, contact_key))

    def _finish_contact_migration(self,
                                  new_profile : OnionPublicKeyProfile,
                                  contact_key : OnionPublicKeyContact,
                                  ) -> None:
        """Refresh the completed contact under its backend-confirmed destination profile."""
        backend = self._backend
        if backend is None or self.selected_address != contact_key.onion_address:
            return
        try:
            old_uid = self.message_history_uid(contact_key.onion_address)
            new_uid = WindowUID.for_profile_contact(new_profile, contact_key)
            self.remember_conversation_scroll_position(contact_key.onion_address)
            backend.select_profile(new_profile.public_bytes_raw.hex())
            self.move_message_history(old_uid, new_uid)
            self.refresh_profiles()
            self.refresh_contacts(select_address=contact_key.onion_address)
            self.set_status('Contact migration completed.')
        except PROFILE_ACTION_ERRORS as error:
            self.set_status(str(error))

    def close_complete_migration_popover(self) -> None:
        """Close controls bound to the previous contact or profile."""
        self._complete_migration_handle.close()

    def _rename_profile(self, profile: ProfileDisplay) -> None:
        """Rename trusted profile metadata without changing Relay state."""
        if self._backend is None:
            return
        name, accepted = QInputDialog.getText(self,
                                              'Rename Profile',
                                              'Profile name:',
                                              QLineEdit.EchoMode.Normal,
                                              profile.name)
        if not accepted:
            return

        rename_profile = partial(self._apply_profile_name, profile.profile_pub_key, name.strip())
        if self._backend.settings.auth_profile_settings:
            self.open_action_authentication(owner            = self,
                                            anchor           = self.add_menu_button,
                                            on_authenticated = rename_profile,
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'left',
                                            description      = f'Rename profile {profile.name} to {name.strip()}.',
                                            on_rejected      = partial(self.set_status, 'Profile rename canceled.'))
            return

        rename_profile()

    def _apply_profile_name(self, profile_pub_key: str, name: str) -> None:
        """Persist an authorized profile rename, including the masking-mode shortcut."""
        if self._backend is None:
            return
        try:
            self._backend.rename_profile(profile_pub_key, name)
        except PROFILE_ACTION_ERRORS as exc:
            self.set_status(str(exc))
            return

        self.refresh_profiles()

    def create_profile(self) -> None:
        """Authenticate before opening the new profile's name prompt."""
        if self._backend is None:
            return
        if self._create_profile_popover is not None:
            self._create_profile_popover.reject()
            return
        if self._backend.settings.auth_create_profile:
            self.open_action_authentication(owner            = self,
                                            anchor           = self.add_menu_button,
                                            on_authenticated = self._open_create_profile,
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'left',
                                            description      = 'Create a new profile.',
                                            on_rejected      = partial(self.set_status, 'Profile creation canceled.'))
            return

        self._open_create_profile()

    def _open_create_profile(self) -> None:
        """Open the authorized profile-name prompt beside the + control."""
        if self._backend is None:
            return

        popover = CreateProfilePopover(self)
        self._create_profile_popover = popover
        popover.submitted.connect(partial(self._submit_new_profile, popover))
        popover.finished.connect(partial(self._clear_create_profile_popover, popover))
        self.position_create_profile_popover()
        popover.name_input.setFocus()

    def _submit_new_profile(self, popover: CreateProfilePopover, name: str) -> None:
        """Persist a valid name and leave validation errors in the popover."""
        if self._backend is None:
            return

        try:
            self._backend.create_profile(name)
        except PROFILE_ACTION_ERRORS as exc:
            popover.show_error(str(exc))
            self.position_create_profile_popover()
            return

        self.refresh_profiles()
        popover.accept()

    def _clear_create_profile_popover(self, popover: CreateProfilePopover, _result: int = 0) -> None:
        """Release the closed creation popover without disturbing a newer one."""
        if self._create_profile_popover is popover:
            self._create_profile_popover = None

    def position_create_profile_popover(self) -> None:
        """Keep the top-left pointer aimed at the navigation + button."""
        popover = self._create_profile_popover
        if popover is not None:
            show_top_left_anchored_popover(self, popover, self.add_menu_button)

    def _delete_profile(self, profile: ProfileDisplay) -> None:
        """Show profile deletion impact in a popover anchored to the + button."""
        if self._backend is None:
            return

        # Resolve backend-owned impact before offering an irreversible operation.
        try:
            impact = self._backend.profile_deletion_impact(profile.profile_pub_key)
        except PROFILE_ACTION_ERRORS as exc:
            self.set_status(str(exc))
            return

        if self._delete_profile_popover is not None:
            self._delete_profile_popover.reject()

        popover = DeleteProfilePopover(self, profile.name, impact)
        self._delete_profile_popover = popover
        popover.confirmed.connect(partial(self._confirm_profile_deletion, popover, profile.profile_pub_key))
        popover.finished.connect(partial(self._clear_delete_profile_popover, popover))
        self.position_delete_profile_popover()

    def _confirm_profile_deletion(self, popover: DeleteProfilePopover, profile_pub_key: str) -> None:
        """Authenticate the confirmed profile deletion according to its access policy."""
        if self._backend is None:
            return
        if popover is not self._delete_profile_popover or popover.delete_button is None:
            return

        delete_profile = partial(self._delete_confirmed_profile, popover, profile_pub_key)
        if self._backend.settings.auth_delete_profile:
            self.open_action_authentication(owner            = self,
                                            anchor           = popover.delete_button,
                                            on_authenticated = delete_profile,
                                            arrow_edge       = 'bottom',
                                            arrow_alignment  = 'right',
                                            description      = 'Permanently delete this profile and its pending exchanges.',
                                            blocked_widget   = popover,
                                            on_rejected      = partial(self.set_status, 'Profile deletion canceled.'))
            return

        delete_profile()

    def _delete_confirmed_profile(self, popover: DeleteProfilePopover, profile_pub_key: str) -> None:
        """Delete the authorized profile and keep backend errors in its popover."""
        if self._backend is None or popover is not self._delete_profile_popover:
            return

        try:
            self._backend.delete_empty_profile(profile_pub_key)
        except PROFILE_ACTION_ERRORS as exc:
            popover.show_error(str(exc))
            self.position_delete_profile_popover()
            return

        self.set_selected_recipient(None)
        self.refresh_contacts()
        popover.accept()

    def _clear_delete_profile_popover(self, popover: DeleteProfilePopover, _result: int = 0) -> None:
        """Release the closed deletion popover without disturbing a newer one."""
        self.dismiss_action_authentication_for_owner(popover)
        if self._delete_profile_popover is popover:
            self._delete_profile_popover = None

    def position_delete_profile_popover(self) -> None:
        """Keep the deletion pointer aimed at the navigation + button."""
        popover = self._delete_profile_popover
        if popover is not None:
            show_top_left_anchored_popover(self, popover, self.add_menu_button)

    def _change_profile_online(self, profile_pub_key: str, online: bool) -> None:
        """Authenticate a captured profile's explicit online or offline request."""
        if self._backend is None:
            return

        apply_online = partial(self._apply_profile_online, profile_pub_key, online)
        if self._backend.settings.auth_profile_online:
            try:
                profile = next((row for row in self._backend.list_profiles()
                                if row.profile_pub_key == profile_pub_key), None)
            except PROFILE_ACTION_ERRORS as error:
                self.set_status(str(error))
                return
            if profile is None:
                self.set_status('Profile no longer exists.')
                return

            state = 'online' if online else 'offline'
            self.open_action_authentication(owner            = self,
                                            anchor           = self.add_menu_button,
                                            on_authenticated = apply_online,
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'left',
                                            description      = f'Bring profile {profile.name} {state}.',
                                            on_rejected      = partial(self.set_status, 'Profile availability change canceled.'))
            return

        apply_online()

    def _apply_profile_online(self, profile_pub_key: str, online: bool) -> None:
        """Request the authorized online state for the selected profile."""
        if self._backend is None:
            return
        try:
            self._backend.set_profile_online(profile_pub_key, online)
        except PROFILE_ACTION_ERRORS as exc:
            self.set_status(str(exc))

        self.refresh_profiles()

    def _open_profile_settings(self, profile: ProfileDisplay) -> None:
        """Open the weekly policy editor whose settings are executed by Relay."""
        if self._profile_settings_dialog is not None:
            self._profile_settings_dialog.raise_()
            self._profile_settings_dialog.activateWindow()
            return
        dialog = ProfileSettingsDialog(profile, self, accent_color=self._display_settings.accent_color)
        self._profile_settings_dialog = dialog
        dialog.accepted.connect(partial(self._save_profile_settings, profile, dialog))
        dialog.finished.connect(self._clear_profile_settings_dialog)
        dialog.show()

    def _clear_profile_settings_dialog(self, _result: int) -> None:
        """Release the profile editor reference after Qt finishes the dialog."""
        self._profile_settings_dialog = None

    def _save_profile_settings(self, profile: ProfileDisplay, dialog: ProfileSettingsDialog) -> None:
        """Capture changes to the profile name and schedule and ask for authorization."""
        if self._backend is None:
            return

        profile_name          = dialog.profile_name.text().strip()
        bring_online_on_login = dialog.bring_online_on_login.isChecked()
        timezone_name         = dialog.timezone_name.timezone_name()
        schedule              = dialog.schedule

        apply_settings = partial(self._apply_profile_settings, profile, profile_name,
                                 bring_online_on_login, timezone_name, schedule)
        settings_changed = (profile_name != profile.name
                            or bring_online_on_login != profile.bring_online_on_login
                            or timezone_name != profile.timezone_name
                            or schedule != profile.schedule)
        if settings_changed and self._backend.settings.auth_profile_settings:
            self.open_action_authentication(owner            = self,
                                            anchor           = self.add_menu_button,
                                            on_authenticated = apply_settings,
                                            arrow_edge       = 'top',
                                            arrow_alignment  = 'left',
                                            description      = f'Save changes to profile settings for {profile.name}.',
                                            on_rejected      = partial(self.set_status, 'Profile settings change canceled.'))
            return

        apply_settings()

    def _apply_profile_settings(self,
                                profile               : ProfileDisplay,
                                profile_name          : str,
                                bring_online_on_login : bool,
                                timezone_name         : str,
                                schedule              : tuple[ProfileScheduleRow, ...],
                                ) -> None:
        """Persist the captured profile settings after any required authentication."""
        if self._backend is None:
            return
        try:
            if profile_name != profile.name:
                self._backend.rename_profile(profile.profile_pub_key, profile_name)
            self._backend.update_profile_schedule(profile.profile_pub_key,
                                                  bring_online_on_login = bring_online_on_login,
                                                  timezone_name         = timezone_name,
                                                  schedule              = schedule)
        except PROFILE_ACTION_ERRORS as exc:
            self.set_status(str(exc))

        self.refresh_profiles()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Feature Host Interface                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def accent_color(self) -> str:
        """Return the authenticated session's active accent color."""
        return self._display_settings.accent_color

    @property
    def backend(self) -> O[TransmitterBackend]:
        """Return the active Transmitter backend, if startup has completed."""
        return self._backend

    @property
    def appearance_header_controls(self) -> tuple[QWidget, QWidget]:
        """Expose the locally styled lock and information controls."""
        return self._lock_button, self._info_button

    @property
    def appearance_popup_menus(self) -> tuple[O[QMenu], ...]:
        """Expose currently owned menus that retain their own theme."""
        return (self._add_menu, self._main_menu, self.contact_context_menu, self._send_context_menu,
                self.conversation_pane.header.conversation_menu)

    @property
    def appearance_overlays(self) -> 'tuple[ProfileSettingsDialog | TransmitterHelpPopover | AboutPopover, ...]':
        """Expose live detached overlays that retain their own accent styling."""
        return tuple(overlay for overlay in (self._profile_settings_dialog, self._help_popover, self._about_popover)
                     if overlay is not None)

    @property
    def display_settings(self) -> GuiDisplaySettings:
        """Return the authenticated GUI display settings."""
        return self._display_settings

    @property
    def conversation_body(self) -> QSplitter:
        """Return the split navigation and conversation area covered by settings."""
        return self._body

    @property
    def program_logo(self) -> QLabel:
        """Return the program identity control used to anchor About."""
        return self._header_logo

    @property
    def onion_service_restart(self) -> OnionServiceSetupRestart:
        """Return the controller that owns the current Relay replay dialog."""
        return self._onion_service_restart

    @property
    def traffic_masking_recipient(self) -> O[str | GroupID]:
        """Return the recipient bound to the current GUI traffic-masking lock."""
        return self._traffic_masking_recipient

    @property
    def conversation_pane(self) -> ConversationPane:
        """Return the composed conversation controls used by feature mixins."""
        return self._chat_panel

    @property
    def conversation_title(self) -> ContactNameLabel:
        """Return the title widget used to anchor recipient details."""
        return self._conversation_title

    @property
    def profiles_widget(self) -> ProfileListWidget:
        """Return the Source-profile navigation list."""
        return self._profiles

    @property
    def contacts_widget(self) -> QListWidget:
        """Return the recipient list used to open contact context actions."""
        return self._contacts

    @property
    def system_log_button(self) -> SystemLog:
        """Return the navigation control for the GUI system log."""
        return self._system_log_button

    @property
    def add_menu_button(self) -> IconButton:
        """Return the navigation control that anchors the creation menu."""
        return self._add_button

    @property
    def main_menu_button(self) -> IconButton:
        """Return the hamburger button used to anchor application actions."""
        return self._main_menu_button

    @property
    def file_button(self) -> IconButton:
        """Return the composer attachment button."""
        return self._file_button

    @property
    def send_button(self) -> PrimaryButton:
        """Return the composer send button."""
        return self._send_button

    @property
    def active_add_contact_dialog(self) -> O[AddContactDialog]:
        """Return the embedded add-contact form, if active."""
        return self._add_contact_dialog

    @property
    def active_profile_selection_dialog(self) -> O[SelectProfileDialog]:
        """Return the first contact-creation step, if present."""
        return self._profile_selection_dialog

    @property
    def active_group_dialog(self) -> O[GroupFormDialog]:
        """Return the embedded group form, if active."""
        return self._group_dialog

    @property
    def active_key_exchange_dialog(self) -> O[QDialog]:
        """Return the embedded key-exchange workflow, if active."""
        return self._key_exchange_dialog

    @property
    def message_completion_model(self) -> QStringListModel:
        """Return the model backing composer suggestions."""
        return self._message_completion_model

    @property
    def message_completer(self) -> ComposerCompleter:
        """Return the completer attached to the message input."""
        return self._message_completer

    @property
    def message_input(self) -> MessageInput:
        """Return the active message composer input."""
        return self._message_input

    @property
    def messages_viewport(self) -> QWidget:
        """Return the viewport that receives transcript pointer events."""
        return self._messages_viewport

    @property
    def message_history_notice_address(self) -> O[str]:
        """Return the address whose empty-history notice remains active."""
        return self._message_history_notice_address

    @property
    def return_shortcuts(self) -> tuple[QShortcut, ...]:
        """Return keyboard shortcuts that close special conversation views."""
        return tuple(self._return_shortcuts)

    @property
    def verification_button(self) -> IconButton:
        """Return the conversation-header key-verification action."""
        return self._verification_button

    @property
    def chat_panel(self) -> QWidget:
        """Return the conversation panel used to bound anchored popovers."""
        return self._chat_panel

    @property
    def message_view(self) -> EphemeralMsgLog:
        """Return the transcript widget used to align verification content."""
        return self._messages

    @property
    def status_text(self) -> str:
        """Return the current conversation-page status text."""
        return self._status.text()

    def set_status(self, message: str) -> None:
        """Set the conversation-page status line."""
        self._status.setText(message)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Anchored Popover Layout                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep page-level popovers sized to their owning regions."""
        super().resizeEvent(event)

        # Each feature owns its positioning policy; the page only announces resize.
        self.position_settings_dialog()
        self.position_create_profile_popover()
        self.position_delete_profile_popover()
        self.position_key_verification_popover()
        self.position_contact_psk_import_popover()
        self.position_psk_import_cleanup_warning_popover()
        self.position_traffic_masking_confirmation_popover()
        self.position_traffic_masked_file_confirmation_popover()
        self.scheduled_messages.position_popover()
        self.position_change_master_password_popover()
        self.position_wipe_confirmation_popover()
        self._complete_migration_handle.position()
        self._message_search_handle.position()
        self.position_group_details_popover()
        self.position_share_contact_popover()
        self.reposition_action_authentication_popover()
        self.reposition_action_confirmation_popover()
        self.position_key_exchange_method_popover()
        self.history_date_picker.position()
        self.position_message_history_notice_popover()
        self.position_command_feedback_popover()
        self.position_transmitter_help()
        self.position_about_popover()
