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

from collections.abc import Sequence
from pathlib import Path
from typing import cast, Optional as O

from PySide6.QtCore import QAbstractAnimation, QObject, QRectF, Qt
from PySide6.QtGui import QTextBlock
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QListWidget, QWidget

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.main_window.conversation_pane.message_search_popover import ReceiverMessageSearchPopover
from src.gui.transmitter.main_window.conversation_pane.message_search_popover import MessageSearchPopover
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover
from tests.end_to_end.common.forwarding_steps import ForwardingSteps
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import MsgDir, User


# noinspection PyProtectedMember
def highlighted_search_index(transcript: RoundedBubbleTextEdit) -> int:
    """Read the actual pulsing bubble's transcript anchor and require it inside the viewport."""
    frame = transcript._message_highlight_frame
    if frame is None or transcript._message_highlight_animation.state() != QAbstractAnimation.State.Running:
        raise AssertionError('Search selection did not start a real message-bubble highlight')
    document = transcript.document()
    rect     = document.documentLayout().frameBoundingRect(frame)
    rect.translate(-transcript.horizontalScrollBar().value(), -transcript.verticalScrollBar().value())
    if not rect.intersects(QRectF(transcript.viewport().rect())):
        raise AssertionError('Selected search message remained outside the visible transcript')

    anchors: set[str] = set()
    block = document.findBlock(frame.firstPosition())
    while block.isValid() and block.position() <= frame.lastPosition():
        fragments: QTextBlock.iterator = block.begin()
        while not fragments.atEnd():
            for anchor in fragments.fragment().charFormat().anchorNames():
                if anchor.startswith('message-search-'):
                    anchors.add(anchor)
            fragments += 1
        block = block.next()
    if len(anchors) != 1:
        raise AssertionError(f'Highlighted bubble had no unique transcript anchor: {anchors!r}')
    return int(anchors.pop().removeprefix('message-search-'))


def check_search_row_labels(results: QListWidget, messages: Sequence[MessageHistoryDisplay | MessageDisplay]) -> None:
    """Require literal content, sender labels, and times on every displayed match."""
    for index, message in enumerate(messages):
        widget = cast(O[QWidget], results.itemWidget(results.item(index)))
        if widget is None:
            raise AssertionError('Search result had no visible row widget')
        labels = widget.findChildren(QLabel)
        sender = 'Me' if message.is_from_user else message.sender
        if [label.text() for label in labels] != [sender, message.timestamp.strftime('%Y-%m-%d %H:%M:%S'), message.content]:
            raise AssertionError('Search row did not display its exact sender, timestamp, and content')
        if labels[0].textFormat() != Qt.TextFormat.PlainText or labels[2].textFormat() != Qt.TextFormat.PlainText:
            raise AssertionError('Search results could interpret message or sender markup')


# noinspection PyProtectedMember
class SearchSteps(ForwardingSteps):
    """Submit real search forms and inspect the local and encrypted Receiver results."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        """Keep expected outgoing matches across the asynchronous Receiver wait."""
        super().__init__(side, shared, deadline)
        self.expected_search_outgoing : list[str] = []
        self.expected_search_senders  : list[str] = []

        self.search_profile  = ''
        self.search_selector = ''
        self.search_uid      = ''

        self.search_include_history = False

        self.search_saved_texts: list[str] = []

        self.search_draft     = ''
        self.search_tx_scroll = 0
        self.search_rx_scroll = 0

    def send_search_message(self) -> None:
        """Paste exact Unicode and literal markup into the composer and send it."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address or not tx.send_button.isEnabled() or tx.message_input.toPlainText():
            raise AssertionError('Search conversation was not ready with an empty composer')
        QApplication.clipboard().setText(self.expected_text)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Pasting changed the search message')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('Sending did not queue the exact search message')
        self.finish_command()

    def capture_search_message(self) -> None:
        """Pin a delivered duplicate's original ID before any search result exists."""
        if self.expected_method not in ('first', 'incoming', 'second'):
            raise AssertionError('Unknown search navigation source fixture')

        def capture() -> bool:
            """Wait for the expected duplicate count and record the newest source of this direction."""
            uid     = self.contact_uid()
            rows    = self.window.receiver._conversation_page._conversation_state.live_messages_by_uid.get(uid, [])
            matches = [row for row in rows if row.content == self.expected_text]
            if len(matches) != self.expected_count:
                return False
            if len({row.message_id for row in matches}) != self.expected_count:
                raise AssertionError('Identical source messages did not receive distinct message IDs')
            directed = [row for row in matches if row.is_from_user == (self.expected_direction == MsgDir.Outgoing)]
            if not directed or not directed[-1].message_id:
                raise AssertionError('Navigation source lost its expected sender direction or message ID')
            publish(self.file(self.side, f'search_{self.expected_method}'),
                    {'message_id': directed[-1].message_id.hex(), 'text': self.expected_text, 'uid': uid})
            return True

        self.wait('duplicate source delivered before pinning its navigation identity', capture, self.finish_command)

    def prepare_search_navigation(self) -> None:
        """Leave an exact unsent Unicode draft while navigating and closing searches."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address or tx.message_input.toPlainText() or not self.expected_keep:
            raise AssertionError('Search navigation requires a selected peer and an empty composer')
        QApplication.clipboard().setText(self.expected_keep)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Pasting changed the search navigation draft')
        self.search_draft = self.expected_keep
        self.finish_command()

    def select_search_result(self) -> None:
        """Click a pinned message ID and verify the actual highlighted and visible transcript row."""
        tx     = self.window.transmitter._conversation_page
        rx     = self.window.receiver._conversation_page
        source = self.required_record(self.side, f'search_{self.expected_method}')
        if source['uid'] != self.contact_uid() or source['text'] != self.expected_text:
            raise AssertionError('Search navigation source did not belong to this exact conversation')

        popover    : MessageSearchPopover | ReceiverMessageSearchPopover
        transcript : RoundedBubbleTextEdit
        rows       : Sequence[MessageHistoryDisplay | MessageDisplay]
        if self.expected_target == 'transmitter':
            tx_popover = tx._message_search_handle.popover
            if not isinstance(tx_popover, MessageSearchPopover):
                raise AssertionError('Transmitter search results were missing before selection')
            popover    = tx_popover
            transcript = tx.message_view
            rows       = tx.loaded_message_history(self.peer_address)
        elif self.expected_target == 'receiver':
            rx_popover = rx._message_search_handle.popover
            if not isinstance(rx_popover, ReceiverMessageSearchPopover):
                raise AssertionError('Receiver search results were missing before selection')
            popover    = rx_popover
            transcript = rx._messages
            rows       = rx._conversation_state.rendered_messages
        else:
            raise AssertionError('Unknown endpoint for search result selection')
        items = []
        for index in range(popover.results.count()):
            item = popover.results.item(index)

            message: MessageHistoryDisplay | MessageDisplay = item.data(Qt.ItemDataRole.UserRole)
            if message.message_id.hex() == source['message_id']:
                items.append(item)
        if len(items) != 1:
            raise AssertionError('Pinned navigation message had no unique search result row')

        scrollbar = transcript.verticalScrollBar()
        if scrollbar.maximum() == 0:
            raise AssertionError('Navigation transcript was not long enough to test scrolling')
        QTest.keyClick(scrollbar, Qt.Key.Key_End if self.expected_method == 'first' else Qt.Key.Key_Home)
        before_scroll   = scrollbar.value()
        before_revision = transcript.document().revision()

        destroyed = QSignalSpy(cast(QObject, popover).destroyed)
        popover.results.scrollToItem(items[0])
        QTest.mouseClick(popover.results.viewport(), Qt.MouseButton.LeftButton,
                         pos=popover.results.visualItemRect(items[0]).center())
        target_index = highlighted_search_index(transcript)
        if not 0 <= target_index < len(rows) or rows[target_index].message_id.hex() != source['message_id']:
            raise AssertionError('Search selection highlighted a different message with identical text')
        if scrollbar.value() == before_scroll or transcript.document().revision() != before_revision:
            raise AssertionError('Search navigation did not scroll to its target or rewrote the transcript')
        if (tx.selected_address != self.peer_address or rx._conversation_state.active_uid != self.contact_uid()
                or tx.message_input.toPlainText() != self.search_draft):
            raise AssertionError('Search navigation changed the conversation or exact unsent draft')
        if self.expected_target == 'transmitter':
            if tx._message_search_handle.popover is not None or rx._message_search_handle.popover is None:
                raise AssertionError('Transmitter selection did not close only its own result view')
        elif rx._message_search_handle.popover is not None or tx._message_search_handle.popover is None:
            raise AssertionError('Receiver selection did not close only its own result view')
        self.wait('selected search popup and its retained result rows destroyed',
                  lambda: destroyed.count() == 1, self.finish_command)

    def check_fresh_search_form(self) -> None:
        """Reopen from the header without inheriting query text or result rows from a closed search."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if tx._message_search_handle.is_open() or rx._message_search_handle.is_open():
            raise AssertionError('A previous search survived closure or conversation navigation')
        tx.conversation_pane.header.conversation_menu_button.click()
        QTest.mouseClick(tx.conversation_pane.header.search_button, Qt.MouseButton.LeftButton)
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover) or not popover.isVisible():
            raise AssertionError('Search did not reopen from the selected conversation header')
        if (popover.search_input.text() or popover.results.count() or popover.results.isVisible()
                or popover.empty_label.isVisible() or rx._message_search_handle.popover is not None):
            raise AssertionError('A reopened search retained an old query or stale results')
        if tx.message_input.toPlainText() != self.search_draft:
            raise AssertionError('Reopening search changed the exact unsent draft')
        self.finish_command()

    def dismiss_search_views(self) -> None:
        """Close through buttons, Escape, header toggle, or conversation selection and await widget deletion."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        tx_popover = tx._message_search_handle.popover
        rx_popover = rx._message_search_handle.popover
        if not isinstance(tx_popover, MessageSearchPopover) or not isinstance(rx_popover, ReceiverMessageSearchPopover):
            raise AssertionError('Both result views must be open before dismissal')
        tx_destroyed = QSignalSpy(tx_popover.destroyed)
        rx_destroyed = QSignalSpy(rx_popover.destroyed)
        if self.expected_method == 'buttons':
            QTest.mouseClick(tx_popover.cancel_button, Qt.MouseButton.LeftButton)
            QTest.mouseClick(rx_popover.close_button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'escape':
            QTest.keyClick(tx_popover, Qt.Key.Key_Escape)
            QTest.keyClick(rx_popover, Qt.Key.Key_Escape)
        elif self.expected_method == 'header':
            tx.conversation_pane.header.conversation_menu_button.click()
            QTest.mouseClick(tx.conversation_pane.header.search_button, Qt.MouseButton.LeftButton)
            QTest.mouseClick(rx_popover.close_button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'conversation':
            QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)
        else:
            raise AssertionError('Unknown search result dismissal gesture')

        def dismissed() -> bool:
            """Require cleared handles and actual deletion after the normal queued Qt close events."""
            if (tx._message_search_handle.popover is not None or rx._message_search_handle.popover is not None
                    or tx_destroyed.count() != 1 or rx_destroyed.count() != 1):
                return False
            if self.expected_method == 'conversation':
                return bool(tx.is_system_log_address(tx.selected_address)
                            and rx._conversation_state.active_uid == SYSTEM_LOG_UID)
            if (tx.selected_address != self.peer_address or rx._conversation_state.active_uid != self.contact_uid()
                    or tx.message_input.toPlainText() != self.search_draft):
                raise AssertionError('Dismissing search changed its conversation or exact draft')
            return True

        self.wait('search result views discarded after dismissal or conversation change', dismissed, self.finish_command)

    def search_direct_messages(
            self,
            outgoing        : list[str],
            *,
            include_history : bool = False,
            ) -> None:
        """Pin the peer conversation before submitting a direct-message search."""
        tx = self.window.transmitter._conversation_page

        self.search_profile  = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        self.search_selector = self.peer_address
        self.search_uid      = self.contact_uid()

        self.expected_search_senders = []
        self.submit_message_search(outgoing, include_history=include_history)

    def search_scoped_messages(
            self,
            outgoing : list[str],
            senders  : list[str],
            ) -> None:
        """Resolve the requested profile and contact/group independently of selection."""
        tx = self.window.transmitter._conversation_page
        if self.expected_profile not in ('main', 'private'):
            raise AssertionError('Scoped search requires an explicit Main or Private profile')
        record   = 'address' if self.expected_profile == 'main' else 'dedicated_address'
        address  = self.required_record(self.side, record)['address']
        profiles = [profile for profile in tx.backend.list_profiles() if profile.onion_address == address]
        if len(profiles) != 1:
            raise AssertionError('Search profile was missing or ambiguous')

        kind = 'group' if self.expected_target in ('group', 'control') else 'contact'

        if self.expected_target == 'control':
            identifier = self.required_record(User.Bob, 'control_group')['id']
        elif kind == 'group':
            identifier = self.required_record(User.Alice, 'group')['id']
        else:
            identifier = self.required_record(self.expected_target, record)['address']

        self.search_profile  = profiles[0].profile_pub_key
        self.search_selector = GROUP_SELECTOR_PREFIX + identifier if kind == 'group' else identifier

        state   = self.window.receiver._conversation_page._conversation_state
        matches = [uid for uid, row in state.conversations_by_uid.items()
                   if row.profile_pub_key == self.search_profile and row.identifier == identifier and row.kind == kind]
        if len(matches) != 1:
            raise AssertionError('Search had no unique Receiver conversation under its owning profile')
        self.search_uid = matches[0]

        self.expected_search_senders = senders
        self.submit_message_search(outgoing, include_history=self.expected_method == 'history')

    def submit_message_search(
            self,
            outgoing        : list[str],
            *,
            include_history : bool = False,
            ) -> None:
        """Submit through Search and require a fresh Receiver result in the pinned scope."""
        self.expected_search_outgoing = outgoing
        self.search_include_history   = include_history

        tx     = self.window.transmitter._conversation_page
        rx     = self.window.receiver._conversation_page
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if (active != self.search_profile or tx.selected_address != self.search_selector
                or rx._conversation_state.active_uid != self.search_uid):
            raise AssertionError('Search did not begin in the requested profile and conversation')

        # Closing previous results makes even repeated and empty queries require a new encrypted command.
        previous = rx._message_search_handle.popover
        if isinstance(previous, ReceiverMessageSearchPopover):
            QTest.mouseClick(previous.close_button, Qt.MouseButton.LeftButton)
            if rx._message_search_handle.popover is not None:
                raise AssertionError('Receiver Close retained its previous search results')

        if tx._message_search_handle.popover is None:
            tx.conversation_pane.header.conversation_menu_button.click()
            QTest.mouseClick(tx.conversation_pane.header.search_button, Qt.MouseButton.LeftButton)
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover) or not popover.isVisible():
            raise AssertionError('Search did not open from the conversation header')
        if popover.history_toggle.isChecked() != include_history:
            raise AssertionError('Search history scope did not match the requested live or already loaded rows')
        popover.search_input.selectAll()
        QTest.keyClick(popover.search_input, Qt.Key.Key_Backspace)
        QApplication.clipboard().setText(self.expected_text)
        QTest.keyClick(popover.search_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if popover.search_input.text() != self.expected_text:
            raise AssertionError('Search input changed the exact query')
        QTest.mouseClick(popover.search_button, Qt.MouseButton.LeftButton)
        self.wait('exact scoped search results on both endpoints', self.search_matches, self.finish_command)

    def wait_search_expiry(self) -> None:
        """Observe real expiry destroying both open result lists and removing their source plaintext."""
        if not self.search_matches():
            raise AssertionError('Exact search results were missing before waiting for expiry')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_popover = tx._message_search_handle.popover
        rx_popover = rx._message_search_handle.popover
        if not isinstance(tx_popover, MessageSearchPopover) or not isinstance(rx_popover, ReceiverMessageSearchPopover):
            raise AssertionError('Both search views must be open before their timed sources expire')
        expiry_times: list[int] = []
        for popover in (tx_popover, rx_popover):
            rows: list[MessageHistoryDisplay | MessageDisplay] = [
                popover.results.item(index).data(Qt.ItemDataRole.UserRole) for index in range(popover.results.count())]
            if not any(row.delete_at for row in rows) or not any(not row.delete_at for row in rows):
                raise AssertionError('Expiry search must mix timed sources and surviving untimed controls')
            expiry_times.append(min(row.delete_at for row in rows if row.delete_at))
        destroyed = [QSignalSpy(tx_popover.destroyed), QSignalSpy(tx_popover.results.destroyed),
                     QSignalSpy(rx_popover.destroyed), QSignalSpy(rx_popover.results.destroyed)]

        def expired() -> bool:
            """Require normal cache/log cleanup and actual destruction of the plaintext result widgets."""
            now = int(time.time())
            for deadline, spy in zip(expiry_times, (destroyed[0], destroyed[2]), strict=True):
                if now < deadline and spy.count():
                    raise AssertionError('Search results disappeared before their earliest source deadline')
            return self.timed_edit_cleanup_complete() and all(spy.count() == 1 for spy in destroyed)

        self.wait('timed search popups, retained result rows, and expired history removed', expired, self.finish_command)

    def prepare_history_search(self) -> None:
        """Require saved-only rows after restart and pin an unsent draft and interior scroll positions."""
        tx    = self.window.transmitter._conversation_page
        rx    = self.window.receiver._conversation_page
        state = rx._conversation_state
        if tx.backend.settings.ask_password_for_log_access or tx.backend.settings.load_message_log_automatically:
            raise AssertionError('History search requires manual loading without a password prompt in this case')
        if (tx.message_history_uid(self.search_selector) in tx._stored_message_history_by_uid
                or self.search_uid in state.history_load_count_by_uid):
            raise AssertionError('Restarted history had already been loaded before using the search toggle')
        self.search_saved_texts = self.missing_texts()
        live_sources = (tx._message_history_by_uid.get(tx.message_history_uid(self.search_selector), []),
                        state.live_messages_by_uid.get(self.search_uid, []), state.rendered_messages)
        for messages in live_sources:
            if any(row.content in self.search_saved_texts for row in messages):
                raise AssertionError('Saved-only messages survived restart in a live display cache')

        if tx.message_input.toPlainText() or not self.expected_keep:
            raise AssertionError('History search requires an empty composer and a nonempty draft fixture')
        QApplication.clipboard().setText(self.expected_keep)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Pasting changed the history search draft')
        self.search_draft = self.expected_keep

        for scrollbar in (tx.message_view.verticalScrollBar(), rx._messages.verticalScrollBar()):
            if scrollbar.maximum() <= scrollbar.pageStep():
                raise AssertionError('Live transcript was too short for an interior scroll position')
            QTest.keyClick(scrollbar, Qt.Key.Key_Home)
            QTest.keyClick(scrollbar, Qt.Key.Key_PageDown)
            if not 0 < scrollbar.value() < scrollbar.maximum():
                raise AssertionError('Keyboard scrolling did not reach an interior transcript position')
        self.search_tx_scroll = tx.message_view.verticalScrollBar().value()
        self.search_rx_scroll = rx._messages.verticalScrollBar().value()
        self.finish_command()

    def prepare_search_authentication(self) -> None:
        """Require protected, unloaded history and leave an exact Unicode composer draft."""
        tx = self.window.transmitter._conversation_page
        if not tx.backend.settings.ask_password_for_log_access or tx.backend.settings.load_message_log_automatically:
            raise AssertionError('Search authentication fixture requires protected manual history access')
        self.search_saved_texts = self.missing_texts()
        self.assert_search_history_unloaded()
        if tx.message_input.toPlainText() or not self.expected_keep:
            raise AssertionError('Search authentication requires an empty composer and a draft fixture')
        QApplication.clipboard().setText(self.expected_keep)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Pasting changed the search authentication draft')
        self.search_draft = self.expected_keep
        self.finish_command()

    def assert_search_history_unloaded(self) -> None:
        """Reject any unauthorized stored-history load or saved-only plaintext in either view."""
        tx    = self.window.transmitter._conversation_page
        rx    = self.window.receiver._conversation_page
        state = rx._conversation_state
        if (tx.message_history_uid(self.search_selector) in tx._stored_message_history_by_uid
                or self.search_uid in state.history_load_count_by_uid):
            raise AssertionError('Unauthenticated search loaded stored history on an endpoint')
        sources = (tx._message_history_by_uid.get(tx.message_history_uid(self.search_selector), []),
                   state.live_messages_by_uid.get(self.search_uid, []), state.rendered_messages)
        for messages in sources:
            if any(row.content in self.search_saved_texts for row in messages):
                raise AssertionError('Unauthenticated search exposed saved-only rows in a display cache')
        for text in self.search_saved_texts:
            if text in tx.message_view.toPlainText() or text in rx._messages.toPlainText():
                raise AssertionError('Unauthenticated search exposed saved-only transcript plaintext')

    def check_search_history_excluded(self) -> None:
        """Require only live matches and an unchanged draft after a fresh encrypted search."""
        self.assert_search_history_unloaded()
        if self.search_include_history or not self.search_matches():
            raise AssertionError('Unauthenticated search did not retain its exact live-only results')
        tx      = self.window.transmitter._conversation_page
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover):
            raise AssertionError('Live-only search form was missing')
        if popover.history_toggle.isChecked() or tx.message_input.toPlainText() != self.search_draft:
            raise AssertionError('Failed/canceled authentication enabled history or replaced the draft')
        self.finish_command()

    def open_search_history_authentication(self) -> None:
        """Open the real password prompt from the unchecked history toggle."""
        self.assert_search_history_unloaded()
        tx      = self.window.transmitter._conversation_page
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover) or not popover.isVisible():
            raise AssertionError('Protected search form was missing')
        if popover.history_toggle.isChecked() or not popover.history_toggle.isEnabled():
            raise AssertionError('Protected search did not begin with an enabled, unchecked history toggle')
        QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if not isinstance(auth, ActionAuthenticationPopover) or not auth.isVisible():
            raise AssertionError('Search history did not require master-password authentication')
        if auth.password_input.text() or auth.password_input.echoMode() != QLineEdit.EchoMode.Password:
            raise AssertionError('Search authentication retained a password or exposed its password input')
        if (tx._action_authentication_anchor is not popover.history_toggle
                or tx._action_authentication_blocked_widget is not popover.history_toggle
                or popover.history_toggle.isEnabled() or popover.history_toggle.isChecked()):
            raise AssertionError('Search authentication did not gate its owning history toggle')
        self.check_search_history_excluded()

    def reject_search_history_password(self) -> None:
        """Reject a wrong password through the verifier while retaining only live matches."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        if not isinstance(auth, ActionAuthenticationPopover) or not auth.isVisible():
            raise AssertionError('Search password prompt was missing before rejection')
        QTest.keyClicks(auth.password_input, 'incorrect-search-history-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        popover = tx._message_search_handle.popover
        if (tx._action_authentication_popover is not auth or not auth.isVisible()
                or auth.status_label.text() != 'Invalid master password.' or not auth.status_label.isVisible()
                or not isinstance(popover, MessageSearchPopover) or popover.history_toggle.isEnabled()):
            raise AssertionError('Wrong password did not retain the rejected search authentication action')
        self.check_search_history_excluded()

    def cancel_search_history_authentication(self) -> None:
        """Cancel via the prompt, the search form, or a real conversation change."""
        tx      = self.window.transmitter._conversation_page
        auth    = tx._action_authentication_popover
        popover = tx._message_search_handle.popover
        if not isinstance(auth, ActionAuthenticationPopover) or not isinstance(popover, MessageSearchPopover):
            raise AssertionError('Search and its pending authentication prompt were missing')
        if self.expected_method == 'cancel':
            QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'close':
            QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'conversation':
            QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)
        else:
            raise AssertionError('Unknown search authentication cancellation gesture')
        if (auth.isVisible() or tx._action_authentication_popover is not None
                or tx._action_authentication_owner is not None or tx._action_authentication_anchor is not None
                or tx._action_authentication_blocked_widget is not None):
            raise AssertionError('Canceling or leaving search retained its pending authentication action')
        if not popover.history_toggle.isEnabled() or popover.history_toggle.isChecked():
            raise AssertionError('Canceling authentication did not restore the unchecked history toggle')
        self.assert_search_history_unloaded()
        if self.expected_method == 'cancel':
            if tx._message_search_handle.popover is not popover or not popover.isVisible():
                raise AssertionError('Canceling authentication unexpectedly closed the search form')
            self.check_search_history_excluded()
            return
        if tx._message_search_handle.popover is not None or popover.isVisible():
            raise AssertionError('Closing/changing search retained its previous form')
        if self.expected_method == 'conversation':
            self.wait('System Log selected after canceling pending search authentication',
                      lambda: tx.is_system_log_address(tx.selected_address)
                      and self.window.receiver._conversation_page._conversation_state.active_uid == SYSTEM_LOG_UID,
                      self.finish_command)
            return
        if tx.message_input.toPlainText() != self.search_draft:
            raise AssertionError('Closing search replaced the unsent composer draft')
        self.finish_command()

    def authenticate_search_history(
            self,
            outgoing : list[str],
            senders  : list[str],
            ) -> None:
        """Authorize through the current password and wait for encrypted historical results."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        if not isinstance(auth, ActionAuthenticationPopover) or not auth.isVisible():
            raise AssertionError('Search authentication prompt was missing before approval')
        self.assert_search_history_unloaded()
        self.expected_search_outgoing = outgoing
        self.expected_search_senders  = senders
        self.search_include_history   = True
        auth.password_input.selectAll()
        QTest.keyClicks(auth.password_input, self.password_old)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('authenticated saved/live search results on both endpoints',
                  self.authenticated_search_matches, self.finish_command)

    def authenticated_search_matches(self) -> bool:
        """Require confirmed history scope, cleared authentication, and the exact unsent draft."""
        if not self.search_matches():
            return False
        tx      = self.window.transmitter._conversation_page
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover):
            raise AssertionError('Authenticated search form was missing')
        if (tx._action_authentication_popover is not None or not popover.history_toggle.isEnabled()
                or not popover.history_toggle.isChecked() or tx.message_input.toPlainText() != self.search_draft):
            raise AssertionError('Successful authentication did not enable history and retain the exact draft')
        if (tx.message_history_uid(self.search_selector) not in tx._stored_message_history_by_uid
                or self.search_uid not in self.window.receiver._conversation_page._conversation_state.history_load_count_by_uid):
            raise AssertionError('Authenticated history search did not load both endpoint transcripts')
        return True

    def toggle_history_search(self, outgoing: list[str]) -> None:
        """Toggle history through its visible switch and require a new encrypted Receiver search."""
        tx      = self.window.transmitter._conversation_page
        rx      = self.window.receiver._conversation_page
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover) or not popover.isVisible():
            raise AssertionError('History search form was missing')
        if popover.history_toggle.isChecked() == self.expected_enabled:
            raise AssertionError('History search action would not change its toggle')
        if (tx.message_view.verticalScrollBar().value() != self.search_tx_scroll
                or rx._messages.verticalScrollBar().value() != self.search_rx_scroll):
            raise AssertionError('History search scroll changed before the toggle was clicked')
        previous = rx._message_search_handle.popover
        if isinstance(previous, ReceiverMessageSearchPopover):
            QTest.mouseClick(previous.close_button, Qt.MouseButton.LeftButton)
            if rx._message_search_handle.popover is not None:
                raise AssertionError('Receiver retained its previous history search results')
        self.expected_search_outgoing = outgoing
        self.search_include_history   = self.expected_enabled
        QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            raise AssertionError('History search ignored the saved password-access preference')
        self.wait('history search merges saved/live rows without changing draft or scroll',
                  self.history_search_matches, self.finish_command)

    def history_search_matches(self) -> bool:
        """Require actual history loading, overlapping source IDs, and unchanged draft/scroll."""
        if not self.search_matches():
            return False
        tx      = self.window.transmitter._conversation_page
        rx      = self.window.receiver._conversation_page
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover):
            raise AssertionError('History search disappeared while its results were being checked')
        if popover.history_toggle.isChecked() != self.search_include_history:
            raise AssertionError('Search history scope did not match its visible switch')
        if tx.message_input.toPlainText() != self.search_draft:
            raise AssertionError('Loading/searching history changed the exact unsent composer draft')
        if (tx.message_view.verticalScrollBar().value() != self.search_tx_scroll
                or rx._messages.verticalScrollBar().value() != self.search_rx_scroll):
            raise AssertionError('Loading/searching history changed a transcript scroll position: '
                                 f'TX={self.search_tx_scroll}->{tx.message_view.verticalScrollBar().value()}, '
                                 f'RX={self.search_rx_scroll}->{rx._messages.verticalScrollBar().value()}')

        stored = tx._stored_message_history_by_uid.get(tx.message_history_uid(self.search_selector))
        if stored is None or self.search_uid not in rx._conversation_state.history_load_count_by_uid:
            raise AssertionError('History toggle did not load saved rows into both transcripts')
        saved_rx = rx._backend.load_message_history(self.search_uid)
        for text in self.search_saved_texts:
            if not any(row.content == text for row in saved_rx):
                raise AssertionError('Restart lost a saved message needed by the history search')
        for live_row in tx._message_history_by_uid.get(tx.message_history_uid(self.search_selector), []):
            if live_row.content in self.expected_search_outgoing:
                if sum(row.message_id == live_row.message_id for row in stored) != 1:
                    raise AssertionError('Transmitter fixture did not overlap its saved and live sources')
        for live_row in rx._conversation_state.live_messages_by_uid.get(self.search_uid, []):
            if live_row.content in self.expected_order:
                if sum(row.message_id == live_row.message_id for row in saved_rx) != 1:
                    raise AssertionError('Receiver fixture did not overlap its saved and live sources')
        return True

    def search_matches(self) -> bool:
        """Check that all matches show the right message IDs and use plain-text widgets."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        tx_popover = tx._message_search_handle.popover
        rx_popover = rx._message_search_handle.popover
        if not isinstance(tx_popover, MessageSearchPopover) or not isinstance(rx_popover, ReceiverMessageSearchPopover):
            return False
        if rx_popover.query_input.text() != self.expected_text:
            return False
        if not tx_popover.isVisible() or not rx_popover.isVisible() or not rx_popover.query_input.isReadOnly():
            raise AssertionError('Search results were hidden or Receiver allowed query editing')
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if (active != self.search_profile or tx.selected_address != self.search_selector
                or rx._conversation_state.active_uid != self.search_uid):
            raise AssertionError('Search changed the selected profile or conversation')

        tx_rows: list[MessageHistoryDisplay] = [tx_popover.results.item(index).data(Qt.ItemDataRole.UserRole)
                                               for index in range(tx_popover.results.count())]
        rx_rows: list[MessageDisplay] = [rx_popover.results.item(index).data(Qt.ItemDataRole.UserRole)
                                       for index in range(rx_popover.results.count())]
        if [row.content for row in tx_rows] != self.expected_search_outgoing:
            return False
        if [row.content for row in rx_rows] != self.expected_order:
            return False

        tx_sources = (tx.loaded_message_history(self.search_selector) if self.search_include_history else
                      tx._message_history_by_uid.get(tx.message_history_uid(self.search_selector), []))
        rx_sources = (rx._conversation_state.rendered_messages if self.search_include_history else
                      rx._conversation_state.live_messages_by_uid.get(self.search_uid, []))
        for tx_row in tx_rows:
            if not tx_row.message_id or not tx_row.is_from_user or tx_row not in tx_sources:
                raise AssertionError('Transmitter result lost its outgoing source identity or metadata')
        for rx_row in rx_rows:
            if not rx_row.message_id or rx_row not in rx_sources:
                raise AssertionError('Receiver result lost its source identity, direction, or metadata')
        check_search_row_labels(tx_popover.results, tx_rows)
        check_search_row_labels(rx_popover.results, rx_rows)
        if self.expected_search_senders:
            senders = ['Me' if row.is_from_user else row.sender for row in rx_rows]
            if senders != self.expected_search_senders:
                raise AssertionError(f'Search displayed the wrong senders: {senders!r}')

        for popover, rows in ((tx_popover, tx_rows), (rx_popover, rx_rows)):
            if popover.results.isVisible() != bool(rows):
                raise AssertionError('Search list visibility did not reflect the matches')
            empty_labels = [label for label in popover.findChildren(QLabel) if label.text() == 'No matching messages']
            if len(empty_labels) != 1 or empty_labels[0].isVisible() != (not rows):
                raise AssertionError('Search empty-state label did not reflect the matches')
        return True
