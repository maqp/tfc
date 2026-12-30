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
import time

from dataclasses import replace
from datetime import datetime
from typing import cast, Optional as O, TYPE_CHECKING, TypeAlias
from urllib.parse import quote

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QScrollBar

from src.common.entities.message_revision import MessageRevision
from src.gui.common.message_bubbles import file_bubble_content_html, MESSAGE_EXPIRY_LINK_PREFIX, message_bubble_html, message_revisions_link, progress_line_html, timestamp_tooltip_html
from src.gui.common.message_history_popover import MessageHistoryNotFoundPopover
from src.gui.common.message_revisions_dialog import MessageRevisionsDialog
from src.gui.common.theme.colors import accent_palette, BG_2_RAISED, TEXT_MUTED, TEXT_NORMAL, WHITE
from src.gui.common.theme.fonts import ATKINSON_MONO_HTML
from src.gui.common.widgets.anchoring import show_top_left_anchored_popover
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.event_models import ReceiverConversationEvent, ReceiverEmptyLogEvent, ReceiverHistoryLoadEvent, ReceiverMessageSearchEvent
from src.gui.receiver.common import MESSAGE_PREVIEW_LENGTH, RECEIVED_FILE_LINK_PREFIX, TRANSCRIPT_FOLLOW_BOTTOM_THRESHOLD

if TYPE_CHECKING:
    from src.backend.receiver.files.contact_file_reception import PendingFileNotice
    from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
    from src.gui.receiver.main_window.managed_notice import ManagedNoticeLabel
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow


MessageMergeKey: TypeAlias = tuple[datetime, str, str, bool, bool, bool, bool,
                                   O[str], O[str], O[str], int, bytes]


def _as_receiver_main_window(mixin: 'ReceiverEphemeralMsgLogMixin') -> 'ReceiverMainWindow':
    """Narrow the message-log mixin to its concrete Receiver page host."""
    return cast('ReceiverMainWindow', cast(object, mixin))


class ReceiverEphemeralMsgLogMixin:
    """Current on-screen message-log rendering behavior slice."""
    _backend                        : O['ReceiverBackend']
    _conversation_state             : 'ReceiverConversationState'
    _messages                       : 'EphemeralMsgLog'
    _conversation_title             : 'ManagedNoticeLabel'
    _message_history_notice_popover : O[MessageHistoryNotFoundPopover]
    _accent_color                   : str

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def move_conversation_histories(self, moves: list[tuple[str, str]]) -> None:
        """Retain live history and display state after authenticated contact moves."""
        state = self._conversation_state
        for old_uid, new_uid in moves:
            if old_uid == new_uid:
                continue

            # The backend may already have replayed messages under the new UID.
            # Merge both histories in order and remove overlapping messages.
            old_messages = state.live_messages_by_uid.pop(old_uid, [])
            if old_messages:
                state.live_messages_by_uid[new_uid] = self._merge_messages(
                    old_messages, state.live_messages_by_uid.get(new_uid, []))

            # Retain how much stored history was loaded, unless the destination
            # already has its own history-load state.
            if old_uid in state.history_load_count_by_uid:
                old_count = state.history_load_count_by_uid.pop(old_uid)
                old_since = state.history_load_since_by_uid.pop(old_uid, None)
                if new_uid not in state.history_load_count_by_uid:
                    state.history_load_count_by_uid[new_uid] = old_count
                    if old_since is not None:
                        state.history_load_since_by_uid[new_uid] = old_since

            # Carry unread counts and pending history notices to the new UID.
            # Preserve the old scroll position if the destination has none.
            if old_uid in state.unread_by_uid:
                state.unread_by_uid[new_uid] = (state.unread_by_uid.get(new_uid, 0)
                                               + state.unread_by_uid.pop(old_uid))
            if old_uid in state.scroll_by_uid:
                state.scroll_by_uid.setdefault(new_uid, state.scroll_by_uid.pop(old_uid))
            if old_uid in state.pending_history_notice_uids:
                state.pending_history_notice_uids.remove(old_uid)
                state.pending_history_notice_uids.add(new_uid)

            # Discard the old identity's confirmation code. Any new code must
            # come from the backend's confirmation event for the new identity.
            state.confirmation_code_by_uid.pop(old_uid, None)

            # Keep an open conversation selected under its new UID and force
            # the cached transcript to render again for that identity.
            if state.active_uid == old_uid:
                state.active_uid = new_uid
                state.rendered_transcript_html = None

    def add_conversation_events(self, events: list[ReceiverConversationEvent]) -> None:
        """Append live Receiver conversation events and refresh the active chat."""
        if not events:
            return

        active_changed = False
        active_confirmation_changed = False
        any_added = False
        now = int(time.time())
        for event in events:
            if event.message.delete_at and event.message.delete_at <= now:
                if event.message.message_id:
                    state    = self._conversation_state
                    messages = state.live_messages_by_uid.get(event.uid, [])

                    state.live_messages_by_uid[event.uid] = [
                        message for message in messages
                        if (message.message_id      != event.message.message_id
                            or message.sender       != event.message.sender
                            or message.is_from_user != event.message.is_from_user)]

                    any_added      = True
                    active_changed = active_changed or event.uid == state.active_uid
                    _as_receiver_main_window(self).close_message_search()
                continue

            event_added               = False
            message_replaced          = False
            confirmation_code_message = self._is_confirmation_code_message(event.message)

            if confirmation_code_message:
                previous = self._conversation_state.confirmation_code_by_uid.get(event.uid)
                if previous != event.message:
                    self._conversation_state.confirmation_code_by_uid[event.uid] = event.message
                    event_added = True
            else:
                live_messages = self._conversation_state.live_messages_by_uid.setdefault(event.uid, [])
                if event.message not in live_messages:
                    if self._is_contact_message(event.message):
                        self._conversation_state.confirmation_code_by_uid.pop(event.uid, None)
                    if event.message.message_id:
                        key = self._message_merge_key(event.message)
                        for index, original in enumerate(live_messages):
                            if self._message_merge_key(original) == key:
                                live_messages[index] = event.message
                                message_replaced     = True
                                break
                    if not message_replaced:
                        live_messages.append(event.message)
                    event_added = True

            if not event_added:
                continue
            any_added = True

            if not message_replaced:
                self._request_message_preview(event)

            if self._is_stored_file_message(event.message):
                self._finish_file_reception(event.uid, event.message.timestamp)

            active_changed = active_changed or event.uid == self._conversation_state.active_uid
            active_confirmation_changed = (active_confirmation_changed
                                           or (confirmation_code_message and event.uid == self._conversation_state.active_uid))
            conversation = self._conversation_state.conversations_by_uid.get(event.uid)
            if conversation is None and self._backend is not None:
                conversation = self._backend.conversation_by_uid(event.uid)
            if (event.uid != self._conversation_state.active_uid
                    and not message_replaced
                    and conversation is not None
                    and conversation.show_unread_counter):
                unread = self._conversation_state.unread_by_uid.get(event.uid, 0)
                self._conversation_state.unread_by_uid[event.uid] = unread + 1

        if not any_added:
            return

        if active_changed:
            confirmation_visible      = self._conversation_state.active_uid in self._conversation_state.confirmation_code_by_uid
            force_confirmation_scroll = active_confirmation_changed and confirmation_visible
            self._render_active_conversation(preserve_scroll         = not force_confirmation_scroll,
                                             auto_scroll_near_bottom = not force_confirmation_scroll)
        _as_receiver_main_window(self).refresh_conversations(
            self._conversation_state.active_uid, preserve_scroll=True)

    def _request_message_preview(self, event: ReceiverConversationEvent) -> None:
        """Request a preview for a new incoming message in an inactive chat."""
        message = event.message
        if (event.uid == self._conversation_state.active_uid
                or message.is_from_user
                or message.system
                or message.event
                or self._backend is None):
            return

        # Read the freshly reloaded preference rather than a cached navigation row.
        conversation = self._backend.conversation_by_uid(event.uid)
        if conversation is None or not conversation.show_message_preview:
            return

        author = message.sender
        if conversation.kind == 'group':
            author = f'{conversation.name}/{author}'

        preview = message.content[:MESSAGE_PREVIEW_LENGTH].replace('\n', ' ').replace('\r', ' ')
        if len(message.content) > MESSAGE_PREVIEW_LENGTH:
            preview += '…'
        _as_receiver_main_window(self).message_preview_requested.emit(f'{author}\n{preview}')

    def show_message_revisions(self, anchor: str) -> None:
        """Open revisions for a live message or one rebuilt from stored history."""
        uid = self._conversation_state.active_uid
        if uid is None:
            return
        host = _as_receiver_main_window(self)
        try:
            history: list[MessageDisplay] = []
            if self._backend is not None and uid in self._conversation_state.history_load_count_by_uid:
                history = self._backend.load_message_history(
                    uid,
                    self._conversation_state.history_load_count_by_uid[uid],
                    since=self._conversation_state.history_load_since_by_uid.get(uid))

            messages = self._merge_messages(history, self._conversation_state.live_messages_by_uid.get(uid, []))
            for message in messages:
                link = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)
                if link != anchor or len(message.revisions) < 2:
                    continue

                def render_revision(revision: MessageRevision) -> str:
                    """Render one revision with the Receiver's current bubble style."""
                    row = replace(message,
                                  timestamp = revision.timestamp,
                                  content   = revision.content,
                                  revisions = (),
                                  delete_at = 0)
                    return self._message_fragment(row)

                dialog = MessageRevisionsDialog(host, message.revisions, render_revision, delete_at=message.delete_at)
                dialog.open()
                return
        except (RuntimeError, ValueError):
            host.add_local_system_message('Could not open message revisions.')

    def clear_confirmation_codes(self, uids: list[str]) -> None:
        """Remove confirmed codes and refresh the affected active conversation."""
        active_changed = False
        for uid in uids:
            removed = self._conversation_state.confirmation_code_by_uid.pop(uid, None)
            if removed is not None and uid == self._conversation_state.active_uid:
                active_changed = True

        if active_changed:
            self._render_active_conversation(preserve_scroll=True)

    def prune_expired_messages(self) -> None:
        """Remove due rows from every live history and the rendered transcript."""
        now   = int(time.time())
        state = self._conversation_state
        _as_receiver_main_window(self).prune_message_search_results(now)
        for uid, messages in state.live_messages_by_uid.items():
            state.live_messages_by_uid[uid] = [
                message for message in messages if not message.delete_at or message.delete_at > now]

        retained = [message for message in state.rendered_messages if not message.delete_at or message.delete_at > now]
        if len(retained) != len(state.rendered_messages):
            active_uid      = state.active_uid
            file_receptions = self._active_file_receptions(active_uid) if active_uid is not None else []
            self._render_messages(retained, file_receptions=file_receptions, preserve_scroll=True)

    def apply_message_history_load_events(self,
                                          events        : list[ReceiverHistoryLoadEvent],
                                          *,
                                          render_active : bool = True,
                                          ) -> None:
        """Mark conversations whose stored logs should be shown in the GUI transcript."""
        if not events:
            return

        active_changed  = False
        pending_notices = self._conversation_state.pending_history_notice_uids
        for event in events:
            self._conversation_state.history_load_count_by_uid[event.uid] = event.msg_to_load
            if event.since is None:
                self._conversation_state.history_load_since_by_uid.pop(event.uid, None)
            else:
                self._conversation_state.history_load_since_by_uid[event.uid] = event.since
            pending_notices.add(event.uid)
            active_changed = active_changed or event.uid == self._conversation_state.active_uid

        if active_changed and render_active:
            self._render_active_conversation(preserve_scroll=True, auto_scroll_near_bottom=True)

    def apply_empty_log_events(self, events: list[ReceiverEmptyLogEvent]) -> None:
        """Show Receiver feedback for empty encrypted export commands."""
        for event in events:
            if event.uid == self._conversation_state.active_uid:
                self._show_message_history_not_found(event.uid)

    def apply_message_search_events(self, events: list[ReceiverMessageSearchEvent]) -> None:
        """Search the authenticated conversation using its requested history scope."""
        if self._backend is None:
            return
        host  = _as_receiver_main_window(self)
        state = self._conversation_state
        for event in events:
            try:
                # Historical searches are authorized by the encrypted Transmitter command.
                if event.include_history:
                    state.history_load_count_by_uid[event.uid] = 0
                host.set_active_window(bytes.fromhex(event.uid))
                if state.active_uid != event.uid:
                    continue
                messages = (state.rendered_messages if event.include_history else
                            self._merge_messages([], state.live_messages_by_uid.get(event.uid, [])))
                term    = event.query.casefold()
                matches = [message for message in messages
                           if term and not message.system and not message.event and message.file_name is None
                           and term in message.content.casefold()]
                host.show_message_search_results(event.query, matches)
            except (KeyError, OSError, RuntimeError, ValueError):
                host.add_local_system_message('Could not search message history.')

    def jump_to_search_message(self, message: MessageDisplay) -> None:
        """Reveal the exact Receiver transcript row selected from search results."""
        target = self._message_merge_key(message)
        for index, row in enumerate(self._conversation_state.rendered_messages):
            if self._message_merge_key(row) == target:
                _as_receiver_main_window(self).close_message_search()
                self._messages.highlight_message(f'message-search-{index}')
                return

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _render_active_conversation(self,
                                    *,
                                    preserve_scroll         : bool = False,
                                    auto_scroll_near_bottom : bool = False,
                                    ) -> None:
        """Render stored and live messages for the active contact or group."""
        active_uid = self._conversation_state.active_uid
        if self._backend is None or active_uid is None:
            self._conversation_state.rendered_transcript_html = None
            self._messages.hide_session_placeholder()
            self._messages.set_pending_files([])
            self._messages.clear()
            return

        # Load only the authenticated amount requested for the active conversation.
        history: list[MessageDisplay] = []
        if active_uid in self._conversation_state.history_load_count_by_uid:
            history = self._backend.load_message_history(
                active_uid,
                self._conversation_state.history_load_count_by_uid[active_uid],
                since=self._conversation_state.history_load_since_by_uid.get(active_uid))
            pending_notices = self._conversation_state.pending_history_notice_uids
            if active_uid in pending_notices:
                pending_notices.discard(active_uid)
                auto_scroll_near_bottom = True
                if not history:
                    self._show_message_history_not_found(active_uid)

        # Merge persisted history with this process's live and in-progress display state.
        live_messages     = self._conversation_state.live_messages_by_uid.get(active_uid, [])
        confirmation_code = self._conversation_state.confirmation_code_by_uid.get(active_uid)
        display_messages  = self._merge_messages(history, live_messages)
        if confirmation_code is not None:
            display_messages.append(confirmation_code)
        file_receptions = self._active_file_receptions(active_uid)

        self._render_messages(display_messages,
                              file_receptions         = file_receptions,
                              preserve_scroll         = preserve_scroll,
                              auto_scroll_near_bottom = auto_scroll_near_bottom)

    def _active_file_receptions(self, uid: str) -> list[FileReceptionDisplay]:
        """Return active file progress through the composed Receiver page."""
        return _as_receiver_main_window(self).active_file_receptions(uid)

    def _finish_file_reception(self, uid: str, timestamp: datetime) -> None:
        """Remove completed file progress through the composed Receiver page."""
        _as_receiver_main_window(self).finish_file_reception(uid, timestamp)

    def _render_messages(self,
                         messages                : list[MessageDisplay],
                         *,
                         file_receptions         : O[list[FileReceptionDisplay]] = None,
                         preserve_scroll         : bool                          = False,
                         auto_scroll_near_bottom : bool                          = False,
                         ) -> None:
        """Render stored Receiver messages in the Qt conversation style."""
        state = self._conversation_state
        state.rendered_messages = list(messages)

        file_receptions = file_receptions or []
        pending_files   = [file for file in state.pending_files if file.uid == state.active_uid]
        self._messages.set_pending_files(pending_files)
        if not messages and not file_receptions and not pending_files:
            self._set_messages_html('',
                                    preserve_scroll         = preserve_scroll,
                                    auto_scroll_near_bottom = auto_scroll_near_bottom)
            self._messages.show_session_placeholder()
            return

        fragments: list[str] = []
        previous_date = messages[0].timestamp.date() if messages else None

        # Preserve day boundaries while rendering each trusted display model independently.
        for index, message in enumerate(messages):
            message_date = message.timestamp.date()
            if previous_date is not None and message_date != previous_date:
                fragments.append(self._date_separator(str(message_date)))
                previous_date = message_date

            fragments.append(f'<a name="message-search-{index}"></a>')
            fragments.append(self._message_fragment(message))

        # Show files awaiting approval before transfers still in progress.
        fragments.extend(self._pending_file_fragment(file) for file in pending_files)
        fragments.extend(self._file_reception_fragment(reception) for reception in file_receptions)

        self._set_messages_html(''.join(fragments),
                                preserve_scroll         = preserve_scroll,
                                auto_scroll_near_bottom = auto_scroll_near_bottom)

    def _message_fragment(self, message: MessageDisplay) -> str:
        """Return the appropriate transcript fragment for one Receiver message."""
        content = html.escape(message.content).replace('\n', '<br>')
        if message.group_membership:
            return f'<p align="center"><span style="font-size: 9pt;"><b>{content}</b></span></p>'

        host = _as_receiver_main_window(self)
        timestamp = message.timestamp.strftime('%H:%M:%S')
        event_timestamp_html = timestamp_tooltip_html(timestamp,
                                                      message.timestamp,
                                                      host.message_timestamp_color())
        sender = html.escape(message.sender)

        # Keep confirmation codes visually isolated from surrounding system text.
        confirmation_fragment = self._confirmation_code_fragment(message, event_timestamp_html, sender)
        if confirmation_fragment is not None:
            return confirmation_fragment

        # Make completed received-file rows revealable without opening their content.
        received_file_fragment = self._received_file_fragment(message)
        if received_file_fragment is not None:
            return received_file_fragment

        # Render contact messages as directional bubbles and plain events as log rows.
        if not message.system and not message.event:
            accent_muted    = accent_palette(self._accent_color)[2]
            background      = accent_muted if message.is_from_user else BG_2_RAISED
            text_color      = host.message_bubble_text_color(background)
            timestamp_color = host.message_bubble_timestamp_color(background)
            header_html     = sender if self._active_conversation_is_group() else ''

            timestamp_html = timestamp_tooltip_html(timestamp, message.timestamp, timestamp_color)
            if message.delete_at and not message.is_from_user:
                expiry_icon = (f'<a href="{MESSAGE_EXPIRY_LINK_PREFIX}{message.delete_at}" '
                               f'style="color:{timestamp_color}; text-decoration:none;">&#x231B;&#xFE0E;</a>')
                timestamp_html = f'{expiry_icon} &middot; {timestamp_html}'

            return message_bubble_html(
                content_html    = content,
                timestamp_html  = timestamp_html,
                outgoing        = message.is_from_user,
                background      = background,
                text_color      = text_color,
                header_html     = header_html,
                header_color    = self._accent_color if not message.is_from_user else text_color,
                timestamp_color = timestamp_color,
                whisper         = message.whisper,
                delete_at       = message.delete_at,
                revisions_link  = (message_revisions_link(message.message_id, message.timestamp,
                                                           message.sender, message.is_from_user)
                                   if len(message.revisions) > 1 else ''),
            )

        if message.system_alert_color is not None:
            return f'<p style="color: {message.system_alert_color};">{event_timestamp_html} <b>{sender}:</b> {content}</p>'
        return f'<p>{event_timestamp_html} <b>{sender}:</b> {content}</p>'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Empty History Feedback                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _show_message_history_not_found(self, uid: str) -> None:
        """Show a timed top-left notice after an authorized empty log action."""
        current = self._message_history_notice_popover
        if current is not None:
            current.dismiss()

        conversation = self._conversation_state.conversations_by_uid.get(uid)
        target_name  = conversation.name if conversation is not None else 'selected conversation'
        host         = _as_receiver_main_window(self)
        popover      = MessageHistoryNotFoundPopover(host, target_name, arrow_alignment='left')

        self._message_history_notice_popover = popover
        popover.finished.connect(lambda _result, active=popover: self._clear_message_history_notice_popover(active))
        self._position_message_history_notice_popover()

    def _position_message_history_notice_popover(self) -> None:
        """Keep empty-log feedback attached below the selected conversation name."""
        popover = self._message_history_notice_popover
        if popover is None:
            return
        show_top_left_anchored_popover(_as_receiver_main_window(self), popover, self._conversation_title)

    def _clear_message_history_notice_popover(self, popover: MessageHistoryNotFoundPopover) -> None:
        """Release a completed Receiver empty-log notice."""
        if self._message_history_notice_popover is popover:
            self._message_history_notice_popover = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Message Identity and Fragments                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _merge_messages(stored_messages : list[MessageDisplay],
                        live_messages   : list[MessageDisplay]
                        ) -> list[MessageDisplay]:
        """Merge stored and live messages while avoiding duplicate rows."""
        merged    : list[MessageDisplay]       = []
        positions : dict[MessageMergeKey, int] = {}

        now = int(time.time())

        for message in [*stored_messages, *live_messages]:
            if message.delete_at and message.delete_at <= now:
                continue
            key = ReceiverEphemeralMsgLogMixin._message_merge_key(message)
            if key in positions:
                if message.message_id:
                    merged[positions[key]] = message
                continue

            positions[key] = len(merged)
            merged.append(message)

        return sorted(merged, key=lambda row: row.timestamp)

    @staticmethod
    def _message_merge_key(message: MessageDisplay) -> MessageMergeKey:
        """Return a display-level identity for history/live duplicate suppression."""
        return (message.timestamp.replace(microsecond=0),
                message.sender,
                '' if message.message_id else message.content,
                message.whisper,
                message.system,
                message.event,
                message.is_from_user,
                message.file_name,
                message.file_size,
                message.file_path,
                message.delete_at,
                message.message_id)

    @staticmethod
    def _is_confirmation_code_message(message: MessageDisplay) -> bool:
        """Return True when a message carries a Receiver confirmation code."""
        return message.system and 'Confirmation code (to Transmitter):' in message.content

    @staticmethod
    def _is_contact_message(message: MessageDisplay) -> bool:
        """Return True for actual user/contact messages that supersede confirmation codes."""
        return not message.system and not message.event

    @staticmethod
    def _is_stored_file_message(message: MessageDisplay) -> bool:
        """Return True when a completed reception has produced its stored-file notice."""
        return (message.event and not message.group_membership
                and (message.file_name is not None or message.content.startswith('Stored file from ')))

    def _active_conversation_is_group(self) -> bool:
        """Return whether sender labels are needed to identify members in the active chat."""
        active_uid = self._conversation_state.active_uid
        if active_uid is None:
            return False

        conversation = self._conversation_state.conversations_by_uid.get(active_uid)
        return conversation is not None and conversation.kind == 'group'

    def _received_file_fragment(self, message: MessageDisplay) -> O[str]:
        """Return a persistent incoming bubble for a successfully stored file."""
        if not message.event or message.file_name is None:
            return None

        link_href = ''
        if message.file_path:
            link_href = f'{RECEIVED_FILE_LINK_PREFIX}{quote(message.file_path, safe="")}'

        return self._file_transfer_fragment(file_name   = message.file_name,
                                            file_size   = message.file_size or '',
                                            sender      = message.sender,
                                            received_at = message.timestamp,
                                            link_href   = link_href,
                                            delete_at   = message.delete_at)

    def _file_reception_fragment(self, reception: FileReceptionDisplay) -> str:
        """Return the file bubble while reception is in progress."""
        file_name = '' if reception.file_name == 'Receiving file' else reception.file_name
        return self._file_transfer_fragment(file_name = file_name,
                                            file_size = reception.size,
                                            sender    = reception.sender,
                                            percent   = max(0.0, min(1.0, reception.percent)))

    def _pending_file_fragment(self, file: 'PendingFileNotice') -> str:
        """Render a file card with approval buttons in its footer."""
        return self._file_transfer_fragment(file_name     = file.file_name,
                                            file_size     = file.size,
                                            sender        = '',
                                            approval_html = self._messages.file_approval_html(file.file_id))

    def _file_transfer_fragment(self,
                                *,
                                file_name     : str,
                                file_size     : str,
                                sender        : str,
                                percent       : float       = 1.0,
                                received_at   : O[datetime] = None,
                                link_href     : str         = '',
                                delete_at     : int         = 0,
                                approval_html : str         = '',
                                ) -> str:
        """Render a file card for the current stage of reception."""
        host            = _as_receiver_main_window(self)
        text_color      = host.message_bubble_text_color(BG_2_RAISED)
        timestamp_color = host.message_bubble_timestamp_color(BG_2_RAISED)

        title       = 'Receiving file'
        status      = '100.00%'
        footer_html = approval_html
        if approval_html:
            title  = 'File awaiting approval'
            status = ''
        elif received_at is not None:
            title     = 'File received'
            timestamp = timestamp_tooltip_html(received_at.strftime('%H:%M:%S'), received_at, timestamp_color)
            status    = f'Received on {timestamp}'
        elif percent < 1.0:
            # Keep rounding from making an unfinished transfer look complete.
            status      = f'{min(percent * 100, 99.99):.2f}%'
            footer_html = progress_line_html(min(percent, 0.99), self._accent_color)

        file_content = file_bubble_content_html(file_name      = file_name,
                                                file_size      = file_size,
                                                text_color     = text_color,
                                                metadata_color = timestamp_color,
                                                link_href      = link_href,
                                                footer_html    = footer_html)
        return message_bubble_html(
            content_html    = f'<div style="font-weight:700;">{title}</div>{file_content}',
            timestamp_html  = status,
            outgoing        = False,
            background      = BG_2_RAISED,
            text_color      = text_color,
            header_html     = html.escape(sender) if self._active_conversation_is_group() else '',
            header_color    = self._accent_color,
            timestamp_color = timestamp_color,
            timestamp_align = 'left' if received_at is not None else 'center',
            delete_at       = delete_at,
        )

    @staticmethod
    def _confirmation_code_fragment(message   : MessageDisplay,
                                    timestamp : str,
                                    sender    : str
                                    ) -> O[str]:
        """Return focused confirmation-code HTML for system messages."""
        marker = 'Confirmation code (to Transmitter):'
        prefix, separator, code = message.content.partition(marker)
        if not message.system or not separator:
            return None

        prefix_html = html.escape(prefix.strip()).replace('\n', '<br>')
        code_html   = html.escape(code.strip())
        label_html  = html.escape(marker[:-1])

        prefix_fragment = ''
        if prefix_html:
            prefix_fragment = (
                f'<p style="color:{TEXT_NORMAL};">{timestamp} <b>{sender}:</b> {prefix_html}</p>'
            )

        return (
            prefix_fragment +
            f'<div style="text-align:center; margin:8px 0 12px 0; color:{TEXT_NORMAL};">'
            f'<div>{label_html}</div>'
            f'<div style="font-family:{ATKINSON_MONO_HTML}; '
            f'font-size:20pt; font-weight:700; color:{WHITE};">{code_html}</div>'
            '</div>'
        )

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _set_messages_html(self,
                           html_fragment           : str,
                           *,
                           preserve_scroll         : bool = False,
                           auto_scroll_near_bottom : bool = False,
                           ) -> None:
        """Set transcript HTML without forcing the scrollbar to the top on refresh."""
        self._messages.hide_session_placeholder()

        scrollbar    = self._messages.verticalScrollBar()
        scroll_value = scrollbar.value()
        active_uid   = self._conversation_state.active_uid
        saved_scroll = None

        # Restore the selected conversation within both layout passes so the
        # deferred follow-bottom update cannot overwrite its saved position.
        if not preserve_scroll and active_uid is not None:
            saved_scroll = self._conversation_state.scroll_by_uid.pop(active_uid, None)
            if saved_scroll is not None:
                scroll_value = saved_scroll
                preserve_scroll = True
                auto_scroll_near_bottom = False

        scroll_to_bottom = (preserve_scroll
                            and auto_scroll_near_bottom
                            and self._scrollbar_is_near_bottom(scrollbar))
        rendered_html = _as_receiver_main_window(self).message_html(html_fragment)

        unchanged = self._conversation_state.rendered_transcript_html == rendered_html
        if unchanged and preserve_scroll and saved_scroll is None:
            return

        if not unchanged:
            self._messages.setHtml(rendered_html)
            self._conversation_state.rendered_transcript_html = rendered_html
        def restore_scroll() -> None:
            """Restore the transcript scroll position after HTML layout settles."""
            if (self._conversation_state.active_uid != active_uid
                    or self._conversation_state.rendered_transcript_html != rendered_html):
                return
            if not preserve_scroll or scroll_to_bottom:
                # Qt lays out long documents lazily; resolve the final block first.
                document = self._messages.document()
                document.documentLayout().blockBoundingRect(document.lastBlock())
                scrollbar.setValue(scrollbar.maximum())
            else:
                scrollbar.setValue(min(scroll_value, scrollbar.maximum()))

        restore_scroll()
        timer = QTimer(self._messages)
        timer.setSingleShot(True)
        timer.timeout.connect(restore_scroll)
        timer.timeout.connect(timer.deleteLater)
        timer.start(0)

    @staticmethod
    def _scrollbar_is_near_bottom(scrollbar: QScrollBar) -> bool:
        """Return True when a transcript scrollbar is at least 90% down."""
        maximum = scrollbar.maximum()
        if maximum <= 0:
            return True

        return scrollbar.value() / maximum >= TRANSCRIPT_FOLLOW_BOTTOM_THRESHOLD

    @staticmethod
    def _date_separator(date_text: str) -> str:
        """Return centered muted date separator HTML."""
        return ('<div style="text-align:center; margin:10px 0; '
                f'color:{TEXT_MUTED}; font-family:&quot;DejaVu Sans Mono&quot;, monospace;">'
                f'Day changed to {html.escape(date_text)}'
                '</div>')
