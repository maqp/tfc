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

from dataclasses import dataclass, replace
from datetime import datetime
from functools import partial
from typing import cast, Optional as O, TYPE_CHECKING, TypeAlias

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QResizeEvent, QTextDocument
from PySide6.QtWidgets import QLabel, QScrollBar, QSizePolicy

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.message_revision import MessageRevision
from src.common.entities.window_uid import WindowUID
from src.common.statics import KexType, PayloadType
from src.gui.common.message_bubbles import file_bubble_content_html, message_bubble_html, message_revisions_link, timestamp_tooltip_html
from src.gui.common.message_revisions_dialog import MessageRevisionsDialog
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import BG_2_RAISED, TEXT_MUTED
from src.gui.transmitter.common import markdown_help_document_style
from src.gui.transmitter.help.help_files import HelpFiles, WIKI_ARTICLES
from src.gui.transmitter.statics import TM_CANCEL_LINK_PREFIX

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


MessageMergeKey: TypeAlias = tuple[datetime, str, str, bool, bool, bool, bool, O[str], O[str], int, bytes]


def _as_transmitter_window(mixin: 'EphemeralMsgLogMixin') -> 'TransmitterMainWindow':
    """Narrow the transcript mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


@dataclass(frozen=True, slots=True)
class MessageRowRenderState:
    """Escaped content and palette values shared by one transcript row."""
    sender_html        : str
    content_html       : str
    timestamp_html     : str
    bubble_background  : str
    bubble_text_color  : str
    timestamp_color    : str
    body_text_color    : str
    cancel_button_html : str


class EphemeralMsgLog(RoundedBubbleTextEdit):
    """Selected conversation on-screen message log and special-window content."""

    SESSION_PLACEHOLDER = 'Sent messages for this session will appear here'

    def __init__(self) -> None:
        """Create the read-only transmitter message log."""
        super().__init__()
        self.setReadOnly(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._session_placeholder: QLabel = QLabel(self.SESSION_PLACEHOLDER, self.viewport())
        self._session_placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._session_placeholder.setWordWrap(True)
        self._session_placeholder.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._session_placeholder.setStyleSheet(f'background: transparent; color: {TEXT_MUTED};')
        self._session_placeholder.hide()

    def show_session_placeholder(self) -> None:
        """Show the centered muted empty-session message."""
        self._session_placeholder.show()
        self._session_placeholder.raise_()
        self._position_overlays()

    def hide_session_placeholder(self) -> None:
        """Hide the empty-session message."""
        self._session_placeholder.hide()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep transcript overlays centered while the pane resizes."""
        super().resizeEvent(event)
        self._position_overlays()

    def _position_overlays(self) -> None:
        """Center the empty-session message in the current viewport."""
        viewport = self.viewport()
        self._session_placeholder.setGeometry(24, 0, max(0, viewport.width() - 48), viewport.height())


class EphemeralMsgLogMixin:
    """Transcript rendering and history maintenance for ``TransmitterMainWindow``."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         History Caches and Selection                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Initialize GUI-only transcript caches owned by this mixin."""
        super().__init__()
        self._message_history_by_uid        : dict[WindowUID, list[MessageHistoryDisplay]] = {}
        self._stored_message_history_by_uid : dict[WindowUID, list[MessageHistoryDisplay]] = {}
        self._system_log_history            : list[str]                                    = []
        self._conversation_scroll_by_uid    : dict[WindowUID, int]                         = {}
        self._rendered_message_uid          : O[WindowUID]                                 = None
        self._message_history_profile       : O[OnionPublicKeyProfile]                     = None

    def message_history_uid(self, address: str) -> WindowUID:
        """Resolve a conversation, retaining its profile for detached local reads."""
        window = _as_transmitter_window(self)
        if window.is_system_log_address(address):
            return WindowUID.system_messages()
        backend = window.backend
        if backend is not None:
            self._message_history_profile = backend.onion_service.profiles.active_profile_pub_key
        profile = self._message_history_profile
        if profile is None:
            raise RuntimeError('Transmitter backend is not ready')
        if window.is_group_selector(address):
            group_id = GroupID.from_string(window.group_id_from_selector(address))
            return WindowUID.for_profile_group(profile, group_id)
        return WindowUID.for_profile_contact(profile, OnionPublicKeyContact.from_onion_address(address))

    def append_message_history(self,
                               recipient : str | WindowUID,
                               message   : MessageHistoryDisplay,
                               ) -> None:
        """Append a GUI-only transcript row to the addressed conversation."""
        window_uid = self.message_history_uid(recipient) if isinstance(recipient, str) else recipient
        if message.delete_at and message.delete_at <= int(time.time()):
            return
        self._message_history_by_uid.setdefault(window_uid, []).append(message)

        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if selected_address is None:
            return

        selected_conversation = recipient == selected_address
        if isinstance(recipient, WindowUID) and not window.is_special_window_address(selected_address):
            selected_conversation = self.message_history_uid(selected_address) == window_uid
        if selected_conversation:
            self.render_message_history(selected_address, preserve_scroll=True)

    def loaded_message_history(self, address: str) -> list[MessageHistoryDisplay]:
        """Return the same unexpired, chronological rows used by the transcript."""
        uid = self.message_history_uid(address)
        return self._merge_message_history(self._stored_message_history_by_uid.get(uid, []),
                                           self._message_history_by_uid.get(uid, []))

    def search_message_history(self,
                               address         : str,
                               query           : str,
                               *,
                               include_history : bool = True,
                               ) -> list[MessageHistoryDisplay]:
        """Find literal text matches in session messages and optional loaded history."""
        if not query:
            return []
        uid      = self.message_history_uid(address)
        term     = query.casefold()
        messages = (self.loaded_message_history(address) if include_history else
                    self._merge_message_history([], self._message_history_by_uid.get(uid, [])))
        return [message for message in messages
                if not message.system and not message.event and message.file_name is None
                and term in message.content.casefold()]

    def jump_to_message(self, message: MessageHistoryDisplay) -> None:
        """Scroll to the selected result even when other messages share its text."""
        window  = _as_transmitter_window(self)
        address = window.selected_address
        if address is None:
            return
        target = self._message_merge_key(message)
        for index, row in enumerate(self.loaded_message_history(address)):
            if self._message_merge_key(row) == target:
                # Reveal the destination bubble rather than covering it with results.
                window.close_message_search()
                window.message_view.highlight_message(f'message-search-{index}')
                return

    def sent_message(self, address: str, message_id: bytes) -> O[MessageHistoryDisplay]:
        """Find an editable sent text message in the current transcript sources."""
        uid = self.message_history_uid(address)
        now = int(time.time())
        for histories in (self._message_history_by_uid, self._stored_message_history_by_uid):
            for message in histories.get(uid, []):
                if (message.message_id == message_id and message_id and message.is_from_user
                        and not message.system and not message.event and not message.canceled
                        and message.file_name is None and (not message.delete_at or message.delete_at > now)):
                    return message
        return None

    def remove_sent_message(self,
                            address    : str,
                            message_id : bytes,
                            ) -> None:
        """Discard a deleted sent message and its revisions from both histories."""
        uid = self.message_history_uid(address)
        for histories in (self._message_history_by_uid, self._stored_message_history_by_uid):
            histories[uid] = [message for message in histories.get(uid, [])
                              if message.message_id != message_id or not message.is_from_user]
        window = _as_transmitter_window(self)
        window.close_message_search()
        self.render_message_history(address, preserve_scroll=True)

    def replace_sent_message(self,
                             address    : str,
                             message_id : bytes,
                             content    : str,
                             timestamp  : datetime,
                             ) -> None:
        """Replace confirmed edited text while retaining the original row's time."""
        uid = self.message_history_uid(address)
        for histories in (self._message_history_by_uid, self._stored_message_history_by_uid):
            messages = histories.get(uid, [])
            for index, message in enumerate(messages):
                if message.message_id == message_id and message.is_from_user:
                    revisions = message.revisions or (MessageRevision(message.timestamp, message.content),)

                    messages[index] = replace(message,
                                              content         = content,
                                              cancel_batch_id = '',
                                              cancel_kind     = '',
                                              revisions       = (*revisions, MessageRevision(timestamp, content)))
        if _as_transmitter_window(self).selected_address == address:
            self.render_message_history(address, preserve_scroll=True)

    def show_message_revisions(self, anchor: str) -> None:
        """Open the revision dialog for a message in the selected conversation."""
        window  = _as_transmitter_window(self)
        address = window.selected_address
        if address is None:
            return
        uid      = self.message_history_uid(address)
        messages = self._merge_message_history(self._stored_message_history_by_uid.get(uid, []),
                                                self._message_history_by_uid.get(uid, []))
        for message in messages:
            link = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)
            if link != anchor or len(message.revisions) < 2:
                continue

            def render_revision(revision: MessageRevision) -> str:
                """Render one revision with the conversation's existing bubble style."""
                row = replace(message,
                              timestamp       = revision.timestamp,
                              content         = revision.content,
                              revisions       = (),
                              delete_at       = 0,
                              cancel_batch_id = '',
                              cancel_kind     = '')
                return self._message_row_html(row, show_sender_names=window.is_group_selector(address))

            try:
                dialog = MessageRevisionsDialog(window, message.revisions, render_revision, delete_at=message.delete_at)
                dialog.open()
            except (RuntimeError, ValueError):
                window.set_status('Could not open message revisions.')
            return

    def prune_expired_messages(self) -> None:
        """Remove due rows from stored and session caches and refresh the visible chat."""
        now = int(time.time())
        changed_uids: set[WindowUID] = set()
        for histories in (self._message_history_by_uid, self._stored_message_history_by_uid):
            for uid, messages in histories.items():
                retained = [message for message in messages if not message.delete_at or message.delete_at > now]
                if len(retained) != len(messages):
                    histories[uid] = retained
                    changed_uids.add(uid)

        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if (selected_address is not None and not window.is_special_window_address(selected_address)
                and self._rendered_message_uid in changed_uids):
            # Search results must not retain plaintext after a message expires.
            window.close_message_search()
            self.render_message_history(selected_address, preserve_scroll=True)
        window.cancel_expired_message_edit()

    def remember_conversation_scroll_position(self, address: str) -> None:
        """Retain the current viewport position before its conversation is replaced."""
        window = _as_transmitter_window(self)
        if window.is_add_contact_placeholder_address(address):
            return
        # Profile selection can change the backend before the old pane is replaced.
        uid = WindowUID.system_messages() if window.is_system_log_address(address) else self._rendered_message_uid
        if uid is None and window.backend is not None:
            uid = self.message_history_uid(address)
        if uid is None:
            return
        self._conversation_scroll_by_uid[uid] = window.message_view.verticalScrollBar().value()

    def append_system_log(self, command: str) -> None:
        """Append a GUI-side command-history entry to System Log."""
        window    = _as_transmitter_window(self)
        timestamp = datetime.now().strftime('%H:%M:%S')
        escaped   = html.escape(command)
        self._system_log_history.append(f'<p>{timestamp} - <b>Command:</b> {escaped}</p>')

        if window.is_system_log_address(window.selected_address):
            self.render_system_log(preserve_scroll=True)

    def render_current_message_view(self, *, preserve_scroll: bool = False) -> None:
        """Rerender the currently selected transcript pane."""
        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if window.is_system_log_address(selected_address):
            self.render_system_log(preserve_scroll=preserve_scroll)
            return

        if selected_address is not None:
            self.render_message_history(selected_address, preserve_scroll=preserve_scroll)
            return

        self.set_messages_html(window.no_conversation_selected_html(), preserve_scroll=preserve_scroll)
        self._rendered_message_uid = None

    def render_message_history(self, address: str, *, preserve_scroll: bool = False) -> None:
        """Render the stored and current-session transcript for an address."""
        window          = _as_transmitter_window(self)
        uid             = self.message_history_uid(address)
        stored_messages = self._stored_message_history_by_uid.get(uid)
        messages        = self.loaded_message_history(address)
        saved_scroll    = (None if preserve_scroll else self._conversation_scroll_by_uid.pop(uid, None))
        keep_scroll     = preserve_scroll or saved_scroll is not None

        self._rendered_message_uid = uid

        load_history_enabled = self._can_load_message_history(address)
        window.conversation_pane.header.load_history_button.setEnabled(load_history_enabled)
        backend = window.backend
        if (stored_messages is None
                and backend is not None
                and backend.settings.load_message_log_automatically):
            QTimer.singleShot(0, window, partial(window.maybe_load_message_history_automatically, address))

        # Prefer merged stored/session rows, then explain security or empty-session state.
        if messages:
            self.set_messages_html(self._message_history_html(messages, show_sender_names=window.is_group_selector(address)),
                                   preserve_scroll = keep_scroll,
                                   scroll_value    = saved_scroll)
            return

        if stored_messages is None and self.contact_waiting_for_receiver_psk(address):
            contact = window.contacts_by_address[address]
            self._set_psk_warning_html(self._receiver_psk_pending_warning_html(contact.kex_type), preserve_scroll=preserve_scroll)
            return

        self.set_messages_html('', preserve_scroll=keep_scroll, scroll_value=saved_scroll)
        window.message_view.show_session_placeholder()

    def _can_load_message_history(self, address: str) -> bool:
        """Return whether the conversation permits manual history loading."""
        window = _as_transmitter_window(self)
        if window.message_history_notice_address == address:
            return True
        backend = window.backend
        if backend is None:
            return False
        if window.is_special_window_address(address) or self.contact_waiting_for_receiver_psk(address):
            return False
        return not bool(backend.settings.load_message_log_automatically)

    def contact_waiting_for_receiver_psk(self, address: str) -> bool:
        """Return True when contact messaging is pending Receiver-side PSK import."""
        contact = _as_transmitter_window(self).contact_for_address(address)
        return bool(contact is not None and contact.uses_psk and not contact.psk_available)

    def has_stored_message_history(self, address: str) -> bool:
        """Return True once stored transcript rows have been loaded for an address."""
        uid = self.message_history_uid(address)
        return uid in self._stored_message_history_by_uid

    def store_message_history(self, address: str, messages: list[MessageHistoryDisplay]) -> None:
        """Cache backend-confirmed stored transcript rows for an address."""
        uid = self.message_history_uid(address)
        now = int(time.time())
        self._stored_message_history_by_uid[uid] = [message for message in messages
                                                    if not message.delete_at or message.delete_at > now]

    def move_message_history(self, old_uid: WindowUID, new_uid: WindowUID) -> None:
        """Retain cached private history after a backend-confirmed conversation change."""
        if old_uid == new_uid:
            return
        for histories in (self._message_history_by_uid, self._stored_message_history_by_uid):
            old_messages = histories.pop(old_uid, None)
            if old_messages is not None:
                histories[new_uid] = self._merge_message_history(old_messages, histories.get(new_uid, []))
        if old_uid in self._conversation_scroll_by_uid:
            self._conversation_scroll_by_uid.setdefault(
                new_uid, self._conversation_scroll_by_uid.pop(old_uid))
        if self._rendered_message_uid == old_uid:
            self._rendered_message_uid = new_uid

    def clear_message_history(self, address: str) -> None:
        """Clear cached stored and current-session rows for an address."""
        uid    = self.message_history_uid(address)
        window = _as_transmitter_window(self)
        if window.selected_address == address:
            window.close_message_search()
        self._message_history_by_uid.pop(uid, None)
        self._stored_message_history_by_uid.pop(uid, None)

    def clear_system_log(self) -> None:
        """Clear GUI-side command-history rows after backend confirmation."""
        self._system_log_history.clear()

    @staticmethod
    def _receiver_psk_pending_warning_html(kex_type: KexType) -> str:
        """Read the rendered article for the contact's selected PSK medium."""
        articles = WIKI_ARTICLES['Pre-Shared Keys']
        filename = {KexType.PSK_PRINTOUT   : articles['Import PSK printouts'],
                    KexType.PSK_THUMB_DRIVE: articles['Import PSK thumb drives']}[kex_type]
        warning_path = HelpFiles.wiki_path(filename)
        if warning_path is not None:
            try:
                return warning_path.read_text(encoding='utf-8')
            except (OSError, UnicodeDecodeError):
                pass
        return '<h1>PSK Import Warning</h1><p>PSK import warning text is unavailable.</p>'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Transcript Row Rendering                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _message_history_html(self,
                              messages          : list[MessageHistoryDisplay],
                              *,
                              show_sender_names : bool = False,
                              ) -> str:
        """Return transcript HTML for message-log rows."""
        fragments: list[str] = []
        previous_date = messages[0].timestamp.date()

        for index, message in enumerate(messages):
            # Insert an explicit boundary whenever chronological rows cross midnight.
            message_date = message.timestamp.date()
            if message_date != previous_date:
                fragments.append(self._date_separator(str(message_date)))
                previous_date = message_date

            # Use row positions rather than message text to distinguish identical bodies.
            fragments.append(f'<a name="message-search-{index}"></a>')
            fragments.append(self._message_row_html(message, show_sender_names=show_sender_names))

        return ''.join(fragments)

    def _message_row_html(self,
                          message           : MessageHistoryDisplay,
                          *,
                          show_sender_names : bool,
                          ) -> str:
        """Render one file, chat-message, or system/event transcript row."""
        state = self._message_row_render_state(message)

        if message.file_name is not None:
            return self._file_message_row_html(message, state, show_sender_names)
        if not message.system and not message.event:
            return self._chat_message_row_html(message, state, show_sender_names)
        return self._event_message_row_html(message, state)

    def _message_row_render_state(self, message: MessageHistoryDisplay) -> MessageRowRenderState:
        """Build escaped content and palette values shared by one transcript row."""
        window    = _as_transmitter_window(self)
        is_bubble = message.file_name is not None or (not message.system and not message.event)

        # Outgoing and file rows use the accent lane; incoming rows use the raised panel.
        bubble_background = (window.accent_muted_color() if message.file_name is not None or message.is_from_user else BG_2_RAISED)
        bubble_text_color = window.message_bubble_text_color(bubble_background)
        timestamp_color   = (window.message_bubble_timestamp_color(bubble_background) if is_bubble else window.message_timestamp_color())
        body_text_color   = bubble_text_color if is_bubble else window.message_text_color()

        # Escape backend-provided display text before adding any local HTML structure.
        sender_html    = html.escape(message.sender)
        content_html   = html.escape(message.content).replace('\n', '<br>')
        timestamp_text = message.timestamp.strftime('%H:%M:%S')
        timestamp_html = timestamp_tooltip_html(timestamp_text, message.timestamp, timestamp_color)

        if message.canceled:
            timestamp_html = f'<s style="color:{timestamp_color};">{timestamp_html}</s>'

        return MessageRowRenderState(sender_html        = sender_html,
                                     content_html       = content_html,
                                     timestamp_html     = timestamp_html,
                                     bubble_background  = bubble_background,
                                     bubble_text_color  = bubble_text_color,
                                     timestamp_color    = timestamp_color,
                                     body_text_color    = body_text_color,
                                     cancel_button_html = self._message_cancel_button_html(message, body_text_color))

    @staticmethod
    def _file_message_row_html(message           : MessageHistoryDisplay,
                               state             : MessageRowRenderState,
                               show_sender_names : bool,
                               ) -> str:
        """Render an outgoing file row with optional cancellation state."""
        file_content = file_bubble_content_html(file_name      = message.file_name or '',
                                                file_size      = message.file_size or '',
                                                text_color     = state.bubble_text_color,
                                                metadata_color = state.timestamp_color)
        if message.canceled:
            file_content = f'<s style="color:{state.timestamp_color};">{file_content}</s>'

        return message_bubble_html(content_html    = file_content,
                                   timestamp_html  = state.timestamp_html,
                                   outgoing        = True,
                                   background      = state.bubble_background,
                                   text_color      = state.bubble_text_color,
                                   header_html     = state.sender_html if show_sender_names else '',
                                   header_color    = state.bubble_text_color,
                                   trailing_html   = state.cancel_button_html,
                                   timestamp_color = state.timestamp_color,
                                   delete_at       = message.delete_at,
                                   sent_actions    = message.is_from_user,
                                   forward_text    = message.content)

    @staticmethod
    def _chat_message_row_html(message           : MessageHistoryDisplay,
                               state             : MessageRowRenderState,
                               show_sender_names : bool,
                               ) -> str:
        """Render an ordinary incoming or outgoing chat-message bubble."""
        bubble_content = state.content_html
        if message.canceled:
            bubble_content = (f'<s style="color:{state.timestamp_color};">'
                              f'<span style="color:{state.bubble_text_color};">{state.content_html}</span>'
                              '</s>')

        return message_bubble_html(content_html    = bubble_content,
                                   timestamp_html  = state.timestamp_html,
                                   outgoing        = message.is_from_user,
                                   background      = state.bubble_background,
                                   text_color      = state.bubble_text_color,
                                   header_html     = state.sender_html if show_sender_names else '',
                                   header_color    = state.bubble_text_color,
                                   trailing_html   = state.cancel_button_html,
                                   timestamp_color = state.timestamp_color,
                                   whisper         = message.whisper,
                                   delete_at       = message.delete_at,
                                   sent_actions    = message.is_from_user and not message.canceled,
                                   message_id      = message.message_id,
                                   forward_text    = message.content,
                                   revisions_link  = (message_revisions_link(message.message_id, message.timestamp,
                                                                             message.sender, message.is_from_user)
                                                      if len(message.revisions) > 1 else ''))

    @staticmethod
    def _event_message_row_html(message : MessageHistoryDisplay,
                                state   : MessageRowRenderState,
                                ) -> str:
        """Render a system or event row outside the message-bubble lanes."""
        row_body = f'<b>{state.sender_html}:</b> {state.content_html}'
        if message.canceled:
            row_body = (f'<s style="color:{state.timestamp_color};">'
                        f'<span style="color:{state.body_text_color};">{row_body}</span>'
                        '</s>')

        cancel_suffix = f' {state.cancel_button_html}' if state.cancel_button_html else ''
        return f'<p>{state.timestamp_html} {row_body}{cancel_suffix}</p>'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                Backend connection: masked-delivery cancellation           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _message_cancel_button_html(self,
                                    message    : MessageHistoryDisplay,
                                    text_color : O[str] = None,
                                    ) -> str:
        """Return the traffic-masking cancel link for a transcript row."""
        if not message.cancel_batch_id or not message.cancel_kind:
            return ''

        href  = f'{TM_CANCEL_LINK_PREFIX}{message.cancel_kind}:{message.cancel_batch_id}'
        color = text_color or _as_transmitter_window(self).message_text_color()
        return (
            '<a href="'
            f'{html.escape(href)}'
            f'" style="background:transparent; color:{color}; '
            'font-size:12pt; font-weight:800; padding:2px 3px; text-decoration:none;">X</a>'
        )

    def handle_message_anchor(self, anchor: str) -> bool:
        """Handle clickable transcript controls."""
        if not anchor.startswith(TM_CANCEL_LINK_PREFIX):
            return False

        payload_kind, separator, batch_id = anchor[len(TM_CANCEL_LINK_PREFIX):].partition(':')
        if separator != ':' or not batch_id:
            return True

        self._cancel_traffic_masked_history_row(payload_kind, batch_id)
        return True

    def _cancel_traffic_masked_history_row(self, payload_kind: str, batch_id: str) -> None:
        """Cancel a traffic-masked queued payload and remove its row cancel button."""
        window = _as_transmitter_window(self)
        if payload_kind not in (PayloadType.MESSAGE, PayloadType.FILE):
            window.set_status('Invalid traffic-masking cancellation target.')
            return

        uid = self._find_cancelable_history_uid(batch_id)
        if uid is None:
            window.set_status('Traffic-masked payload is no longer cancelable.')
            return

        payload_type = PayloadType.MESSAGE if payload_kind == PayloadType.MESSAGE else PayloadType.FILE
        backend      = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        cancelled, message = backend.cancel_traffic_masked_batch(batch_id, payload_type)
        self._clear_history_cancel_button(uid, batch_id, canceled=cancelled)
        window.set_status(message)

    def clear_sent_traffic_masking_cancel_buttons(self, batch_ids: list[str]) -> None:
        """Remove cancel buttons for traffic-masked batches the sender already consumed."""
        window = _as_transmitter_window(self)
        updated_uids: set[WindowUID] = set()
        # Mutate every affected cache first, then rerender the visible address once.
        for batch_id in batch_ids:
            uid = self._find_cancelable_history_uid(batch_id)
            if uid is None:
                continue
            self._clear_history_cancel_button(uid, batch_id, rerender=False)
            updated_uids.add(uid)

        selected_address = window.selected_address
        if (selected_address is not None and not window.is_add_contact_placeholder_address(selected_address)
                and self.message_history_uid(selected_address) in updated_uids):
            self.render_message_history(selected_address, preserve_scroll=True)

    def _find_cancelable_history_uid(self, batch_id: str) -> O[WindowUID]:
        """Return the transcript UID that contains a cancelable batch ID."""
        for uid, messages in self._message_history_by_uid.items():
            if any(message.cancel_batch_id == batch_id for message in messages):
                return uid
        return None

    def _clear_history_cancel_button(self,
                                     uid             : WindowUID,
                                     batch_id        : str,
                                     *,
                                     canceled        : bool = False,
                                     preserve_scroll : bool = True,
                                     rerender        : bool = True,
                                     ) -> None:
        """Remove a traffic-masking cancel button from a live transcript row."""
        messages = self._message_history_by_uid[uid]

        self._message_history_by_uid[uid] = [replace(message, cancel_batch_id='', cancel_kind='', canceled=message.canceled or canceled)
                                             if message.cancel_batch_id == batch_id else message for message in messages]

        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if (rerender
                and selected_address is not None
                and not window.is_add_contact_placeholder_address(selected_address)
                and self.message_history_uid(selected_address) == uid):
            self.render_message_history(selected_address, preserve_scroll=preserve_scroll)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         History Merge and System Log                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _merge_message_history(stored_messages : list[MessageHistoryDisplay],
                               live_messages   : list[MessageHistoryDisplay]
                               ) -> list[MessageHistoryDisplay]:
        """Merge stored and live messages while avoiding duplicate rows."""
        merged    : list[MessageHistoryDisplay] = []
        positions : dict[MessageMergeKey, int]  = {}

        now = int(time.time())

        # Stored and live sources overlap after a history load; retain one chronological row.
        for message in [*stored_messages, *live_messages]:
            if message.delete_at and message.delete_at <= now:
                continue
            key = EphemeralMsgLogMixin._message_merge_key(message)
            if key in positions:
                if message.message_id:
                    merged[positions[key]] = message
                continue

            positions[key] = len(merged)
            merged.append(message)

        return sorted(merged, key=lambda row: row.timestamp)

    @staticmethod
    def _message_merge_key(message: MessageHistoryDisplay) -> MessageMergeKey:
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
                message.delete_at,
                message.message_id)

    @staticmethod
    def _date_separator(date_text: str) -> str:
        """Return centered muted date separator HTML."""
        return ('<div style="text-align:center; margin:10px 0; '
                f'color:{TEXT_MUTED}; font-family:&quot;DejaVu Sans Mono&quot;, monospace;">'
                f'Day changed to {html.escape(date_text)}'
                '</div>')

    def render_system_log(self, *, preserve_scroll: bool = False) -> None:
        """Render GUI-side command history for the system window."""
        window = _as_transmitter_window(self)
        self._rendered_message_uid = WindowUID.system_messages()
        window.conversation_pane.header.load_history_button.setEnabled(False)
        saved_scroll = (None if preserve_scroll else self._conversation_scroll_by_uid.pop(WindowUID.system_messages(), None))
        keep_scroll  = preserve_scroll or saved_scroll is not None

        if self._system_log_history:
            self.set_messages_html(''.join(self._system_log_history),                   preserve_scroll=keep_scroll, scroll_value=saved_scroll)
        else:
            self.set_messages_html('Command history for the session will appear here.', preserve_scroll=keep_scroll, scroll_value=saved_scroll)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Document and Scroll Updates                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_messages_html(self, html_fragment: str, *, preserve_scroll: bool = False,
                          scroll_value: O[int] = None) -> None:
        """Set transcript HTML without forcing the scrollbar to the top on refresh."""
        window   = _as_transmitter_window(self)
        messages = window.message_view
        messages.hide_session_placeholder()
        scrollbar    = messages.verticalScrollBar()
        scroll_value = scrollbar.value() if scroll_value is None else scroll_value
        saved_scroll = int(scroll_value)

        # Rebuild the rich-text document using the current conversation's styling.
        messages.document().setBaseUrl(QUrl())
        messages.document().setDefaultStyleSheet('')
        messages.document().setDocumentMargin(4)
        messages.setHtml(window.message_html(html_fragment))
        if not preserve_scroll:
            self._scroll_messages_to_bottom(scrollbar)
            return

        self._restore_messages_scroll(scrollbar, saved_scroll)
        QTimer.singleShot(0, scrollbar, partial(self._restore_messages_scroll, scrollbar, saved_scroll))

    @staticmethod
    def _restore_messages_scroll(scrollbar: QScrollBar, value: int) -> None:
        """Restore a viewport position within the current document's range."""
        scrollbar.setValue(min(value, scrollbar.maximum()))

    @staticmethod
    def _scroll_messages_to_bottom(scrollbar: QScrollBar) -> None:
        """Follow the newest transcript row after a fresh conversation render."""
        EphemeralMsgLogMixin._set_scroll_to_bottom(scrollbar)
        QTimer.singleShot(0, scrollbar, partial(EphemeralMsgLogMixin._set_scroll_to_bottom, scrollbar))

    @staticmethod
    def _set_scroll_to_bottom(scrollbar: QScrollBar) -> None:
        """Move to the final row after Qt has recalculated document height."""
        scrollbar.setValue(scrollbar.maximum())

    def _set_psk_warning_html(self, warning_html: str, *, preserve_scroll: bool = False) -> None:
        """Display a rendered Help article in the transcript with its bundled images."""
        messages     = _as_transmitter_window(self).message_view
        scrollbar    = messages.verticalScrollBar()
        scroll_value = scrollbar.value()

        messages.hide_session_placeholder()

        # Parse before attachment so the transcript's pixel font cannot erase help paragraph spacing.
        document = QTextDocument(messages)
        document.setBaseUrl(QUrl.fromLocalFile(f'{HelpFiles.wiki_root}/'))
        document.setDefaultStyleSheet(markdown_help_document_style())
        document.setDocumentMargin(16)
        document.setHtml(warning_html)
        messages.setDocument(document)
        if not preserve_scroll:
            return

        self._restore_messages_scroll(scrollbar, scroll_value)
        QTimer.singleShot(0, scrollbar, partial(self._restore_messages_scroll, scrollbar, scroll_value))
