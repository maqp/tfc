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

from dataclasses import replace
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QSignalBlocker, Qt, QTimer
from PySide6.QtWidgets import QListWidgetItem

from src.common.statics import FieldLength, WinSelectHeader
from src.gui.common.widgets.chrome import truncate_name
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, ReceiverProfileDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverProfileListDelegate

if TYPE_CHECKING:
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QLabel

    from src.gui.common.settings.secondary_identifier_visibility import SecondaryIdentifierVisibility
    from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
    from src.gui.receiver.main_window.managed_notice import ManagedNoticeLabel
    from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList, ReceiverProfileList
    from src.gui.receiver.main_window.navigation_pane.system_windows import SystemLogIndicator


def profiles_with_unread_counts(profiles           : list[ReceiverProfileDisplay],
                                profile_ids_by_uid : dict[str, str],
                                unread_by_uid      : dict[str, int],
                                ) -> list[ReceiverProfileDisplay]:
    """Aggregate background conversation counts into their trusted profile rows."""
    unread_by_profile: dict[str, int] = {}
    for uid, unread in unread_by_uid.items():
        profile_pub_key = profile_ids_by_uid.get(uid)
        if profile_pub_key is not None:
            unread_by_profile[profile_pub_key] = unread_by_profile.get(profile_pub_key, 0) + unread
    return [replace(profile, unread_count=unread_by_profile.get(profile.profile_pub_key, 0))
            for profile in profiles]


class ReceiverConversationSelectionMixin:
    """Handles selected window changes, unread clearing, and passive list refreshes."""

    _backend                           : O['ReceiverBackend']
    _conversation_state                : 'ReceiverConversationState'
    _messages                          : 'EphemeralMsgLog'
    _profiles                          : 'ReceiverProfileList'
    _conversations                     : 'ReceiverConversationList'
    _conversation_title                : 'ManagedNoticeLabel'
    _conversation_meta                 : 'QLabel'
    _system_log_indicator              : 'SystemLogIndicator'
    _show_truncated_contact_address_in : 'SecondaryIdentifierVisibility'
    _show_group_id_in                  : 'SecondaryIdentifierVisibility'

    if TYPE_CHECKING:
        def _contact_status_icon(self, uid: str) -> 'QIcon': ...
        def _render_system_log(self, *, preserve_scroll: bool = False) -> None: ...
        def _render_active_conversation(self,
                                        *,
                                        preserve_scroll         : bool = False,
                                        auto_scroll_near_bottom : bool = False,
                                        ) -> None: ...
        def _sync_psk_import_popover(self, conversation: ConversationDisplay) -> None: ...
        def _close_psk_import_popover(self) -> None: ...
        def _close_printed_psk_import_view(self) -> None: ...
        def _set_messages_html(self,
                               html_fragment           : str,
                               *,
                               preserve_scroll         : bool = False,
                               auto_scroll_near_bottom : bool = False,
                               ) -> None: ...

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def refresh_conversations(self, select_uid: O[str] = None, *, preserve_scroll: bool = False) -> None:
        """Reload contact and group rows from the backend."""
        current_uid = select_uid
        if current_uid is None:
            current_uid = self._conversation_state.active_uid or self._current_uid()
        self._conversation_state.conversations_by_uid.clear()

        # Rebuild both passive lists from one backend snapshot.
        backend = self._backend
        if backend is None:
            conversations: list[ConversationDisplay] = []
        else:
            # Clear the selected window before deriving row and profile counters.
            self._clear_unread(current_uid)
            conversations = backend.list_conversations()

        with QSignalBlocker(self._conversations):
            selected_row = self._populate_conversation_rows(conversations, current_uid)

        # Restore only selections confirmed by the refreshed catalog.
        if backend is None:
            self._profiles.set_profiles([])
            self._clear_selection()
            return
        self._profiles.set_profiles(profiles_with_unread_counts(
            backend.list_profiles(), backend.conversation_profile_ids(), self._conversation_state.unread_by_uid))
        self._restore_conversation_selection(current_uid, selected_row, preserve_scroll)

    def _populate_conversation_rows(self,
                                    conversations : list[ConversationDisplay],
                                    current_uid   : O[str],
                                    ) -> int:
        """Replace conversation rows and return the refreshed active row index."""
        self._conversations.clear()
        selected_row = -1
        for row, conversation in enumerate(conversations):
            if not conversation.show_unread_counter:
                self._conversation_state.unread_by_uid.pop(conversation.uid, None)

            item = self._conversation_list_item(conversation)
            self._conversation_state.conversations_by_uid[conversation.uid] = conversation
            self._conversations.addItem(item)
            if conversation.uid == current_uid:
                selected_row = row

        return selected_row

    def _conversation_list_item(self, conversation: ConversationDisplay) -> QListWidgetItem:
        """Return one accessible passive-list row for a contact or group."""
        title = self._conversation_item_text(conversation)
        meta  = self._conversation_identifier_meta(conversation, contact_list=True)
        item  = QListWidgetItem(title)
        item.setToolTip(conversation.name)
        item.setData(Qt.ItemDataRole.UserRole, conversation.uid)
        item.setData(ReceiverProfileListDelegate.TITLE_ROLE, title)
        item.setData(ReceiverProfileListDelegate.META_ROLE, meta)
        item.setData(ReceiverProfileListDelegate.PINNED_ROLE, conversation.order_no_pinned > 0)
        item.setData(Qt.ItemDataRole.AccessibleTextRole, f'{title}, {meta}' if meta else title)
        if conversation.kind == 'contact':
            item.setIcon(self._contact_status_icon(conversation.uid))
        return item

    def _restore_conversation_selection(self,
                                        current_uid     : O[str],
                                        selected_row    : int,
                                        preserve_scroll : bool,
                                        ) -> None:
        """Restore an authenticated conversation or clear a stale selection."""
        if current_uid == SYSTEM_LOG_UID:
            self._conversation_state.active_uid = current_uid
            self._clear_conversation_list_selection()
            self._render_system_log(preserve_scroll=preserve_scroll)
            return

        if selected_row >= 0:
            self._conversation_state.preserve_selection_render_scroll = preserve_scroll
            try:
                self._conversations.setCurrentRow(selected_row)
            finally:
                self._conversation_state.preserve_selection_render_scroll = False
        else:
            self._clear_selection()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_active_window(self, window_uid: bytes) -> None:
        """Render the window selected by the Transmitter Program."""
        window_uid = bytes(window_uid)
        target_uid = (SYSTEM_LOG_UID if window_uid == WinSelectHeader.SYSTEM_MESSAGES
                      else window_uid.hex())
        previous_uid = self._conversation_state.active_uid
        if previous_uid != target_uid:
            cast('ReceiverMainWindow', cast(object, self)).close_message_search()
        if previous_uid is not None:
            if previous_uid != target_uid:
                self._conversation_state.scroll_by_uid[str(previous_uid)] = self._messages.verticalScrollBar().value()
        if window_uid == WinSelectHeader.SYSTEM_MESSAGES:
            preserve_scroll = self._conversation_state.active_uid == SYSTEM_LOG_UID
            self._conversation_state.active_uid = SYSTEM_LOG_UID
            self.refresh_conversations(SYSTEM_LOG_UID, preserve_scroll=preserve_scroll)
            self._restore_saved_scroll(SYSTEM_LOG_UID)
            return

        active_uid      = window_uid.hex()
        preserve_scroll = self._conversation_state.active_uid == active_uid

        self._conversation_state.active_uid = active_uid
        self._clear_unread(active_uid)
        self.refresh_conversations(active_uid, preserve_scroll=preserve_scroll)
        self._restore_saved_scroll(active_uid)

    def _restore_saved_scroll(self, uid: str) -> None:
        """Restore a conversation's own position after Qt lays out its transcript."""
        saved = self._conversation_state.scroll_by_uid.pop(uid, None)
        if saved is None:
            return
        saved_scroll = int(saved)

        def restore() -> None:
            """Apply the saved position if the same conversation is still selected."""
            if self._conversation_state.active_uid == uid:
                scrollbar = self._messages.verticalScrollBar()
                scrollbar.setValue(min(saved_scroll, scrollbar.maximum()))

        QTimer.singleShot(0, restore)

    def _select_conversation(self,
                             current   : O[QListWidgetItem],
                             _previous : O[QListWidgetItem]
                             ) -> None:
        """Render selected contact or group history."""
        if current is None:
            self._clear_selection()
            return

        uid = str(current.data(Qt.ItemDataRole.UserRole))
        if uid != self._conversation_state.active_uid:
            cast('ReceiverMainWindow', cast(object, self)).close_message_search()
        preserve_scroll = self._conversation_state.preserve_selection_render_scroll
        self._conversation_state.active_uid = uid
        self._update_special_window_indicators()
        self._clear_unread(uid)
        conversation = self._conversation_state.conversations_by_uid[uid]

        name = truncate_name(conversation.name)
        name = f'🛇 {name}' if conversation.is_blocked else name
        self._conversation_title.setText(name)
        self._conversation_title.setToolTip(conversation.name)
        self._conversation_title.set_managed_notice_enabled(True)
        self._sync_psk_import_popover(conversation)
        meta = self._conversation_identifier_meta(conversation, contact_list=False)
        self._conversation_meta.setText(meta)
        self._conversation_meta.setVisible(bool(meta))

        self._render_active_conversation(preserve_scroll=preserve_scroll)

    def _clear_unread(self, uid: O[str]) -> None:
        """Clear unread count for a selected conversation."""
        if uid is not None:
            self._conversation_state.unread_by_uid.pop(uid, None)

    def _clear_conversation_list_selection(self) -> None:
        """Clear passive-list selection without changing the active special window."""
        with QSignalBlocker(self._conversations):
            self._conversations.setCurrentRow(-1)
            self._conversations.clearSelection()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _conversation_item_text(self, conversation: ConversationDisplay) -> str:
        """Return a conversation list label with optional unread count."""
        name = truncate_name(conversation.name)
        name = f'🛇 {name}' if conversation.is_blocked else name

        unread = self._conversation_state.unread_by_uid.get(conversation.uid, 0)
        if conversation.show_unread_counter and unread:
            return f'{name} ({unread})'

        return name

    def _conversation_identifier_meta(self,
                                      conversation : ConversationDisplay,
                                      *,
                                      contact_list : bool,
                                      ) -> str:
        """Return the configured secondary identifier for one conversation."""
        identifier = conversation.identifier or conversation.detail

        if conversation.kind == 'contact':
            visibility = self._show_truncated_contact_address_in
            identifier = identifier[:FieldLength.ONION_ADDRESS_TRUNC]
        else:
            visibility = self._show_group_id_in

        show_identifier = (visibility.shows_contact_list()
                           if contact_list
                           else visibility.shows_conversation_header())

        return identifier if show_identifier else ''

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _clear_selection(self) -> None:
        """Reset the chat pane to the empty state."""
        cast('ReceiverMainWindow', cast(object, self)).close_message_search()
        # Clear Source-controlled selection and all conversation-specific views.
        self._clear_conversation_list_selection()
        self._conversation_state.active_uid = None
        self._update_special_window_indicators()
        self._conversation_state.rendered_messages = []
        self._conversation_title.setText('No contact selected')
        self._conversation_title.set_managed_notice_enabled(False)
        self._close_psk_import_popover()
        self._close_printed_psk_import_view()
        self._conversation_meta.clear()
        self._conversation_meta.setVisible(False)

        # Replace any stale transcript with the neutral empty-page message.
        self._set_messages_html('No conversation selected.')

    def clear_active_conversation_selection(self) -> None:
        """Deselect the active Receiver conversation after /clear."""
        self._clear_selection()

    def reset_ephemeral_message_log(self, uid: str) -> None:
        """Clear GUI-only Receiver messages for a reset contact, group, or system window."""
        if uid == self._conversation_state.active_uid:
            cast('ReceiverMainWindow', cast(object, self)).close_message_search()
        if uid == SYSTEM_LOG_UID:
            self._conversation_state.system_log_messages.clear()
            self._system_log_indicator.clear_unread_alerts()
            if self._conversation_state.active_uid == SYSTEM_LOG_UID:
                self._render_system_log()
            return
        self._conversation_state.live_messages_by_uid.pop(uid, None)
        self._conversation_state.history_load_count_by_uid.pop(uid, None)
        self._conversation_state.history_load_since_by_uid.pop(uid, None)
        self._conversation_state.confirmation_code_by_uid.pop(uid, None)
        self._conversation_state.unread_by_uid.pop(uid, None)
        self._conversation_state.multicast_file_receptions = {
            transfer_id: transfer
            for transfer_id, transfer in self._conversation_state.multicast_file_receptions.items()
            if transfer.uid != uid
        }
        self.refresh_conversations(preserve_scroll=True)

    def discard_deleted_conversations(self, valid_uids: set[str]) -> None:
        """Forget private display state absent from the catalog across all profiles."""
        state = self._conversation_state

        cached_uids = (state.live_messages_by_uid.keys()
                       | state.history_load_count_by_uid.keys()
                       | state.confirmation_code_by_uid.keys()
                       | state.unread_by_uid.keys()
                       | state.scroll_by_uid.keys()
                       | state.contact_online_by_uid.keys()
                       | state.contact_status_ts_by_uid.keys())
        for uid in cached_uids - valid_uids:
            state.live_messages_by_uid.pop(uid, None)
            state.history_load_count_by_uid.pop(uid, None)
            state.history_load_since_by_uid.pop(uid, None)
            state.confirmation_code_by_uid.pop(uid, None)
            state.unread_by_uid.pop(uid, None)
            state.scroll_by_uid.pop(uid, None)
            state.contact_online_by_uid.pop(uid, None)
            state.contact_status_ts_by_uid.pop(uid, None)
        state.pending_history_notice_uids.intersection_update(valid_uids)
        state.multicast_file_receptions = {
            transfer_id: transfer
            for transfer_id, transfer in state.multicast_file_receptions.items()
            if transfer.uid in valid_uids
        }
        state.file_transfers = [transfer for transfer in state.file_transfers if transfer.uid in valid_uids]
        state.pending_files  = [file     for file     in state.pending_files   if file.uid    in valid_uids]

        if state.active_uid is not None and state.active_uid != SYSTEM_LOG_UID and state.active_uid not in valid_uids:
            self._clear_selection()

    def _current_uid(self) -> O[str]:
        """Return the currently selected conversation UID."""
        if self._conversations.currentRow() < 0:
            return None
        item = self._conversations.currentItem()
        return str(item.data(Qt.ItemDataRole.UserRole))

    def _update_special_window_indicators(self) -> None:
        """Refresh special-window indicator labels and active state."""
        self._system_log_indicator.setChecked(self._conversation_state.active_uid == SYSTEM_LOG_UID)
