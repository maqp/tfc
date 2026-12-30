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

import os
import time

from datetime import datetime
from pathlib import Path
from typing import Callable, Optional as O

from PySide6.QtCore import QDate, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton

from src.backend.transmitter.queue_packet.queue_packet import MessageRequest
from src.common.entities.payload import MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength, FileReceptionMode, MessageHeader, Origin
from src.common.types_custom import BytesMessage, StrPlaintextMessage
from src.database.db_logs import MessageLog
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard
from src.gui.transmitter.main_window.conversation_pane.history_date_popover import HistoryDatePopover
from tests.end_to_end.common.e2e_settings import GUI_RENDER_TIMEOUT_SECONDS
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.statics import MsgDir, User
from tests.end_to_end.profile_management.profile_steps import ProfileSteps


# These methods run on FunctionalityJourney and use its live application windows.
# FunctionalityJourney supplies the command callbacks and expectations used here.
# noinspection PyProtectedMember
class HistorySteps(ProfileSteps):
    """Check saved messages while both Alice/Bob contact profiles stay online."""

    contact_uid      : Callable[[], str]
    click_system_log : Callable[[], None]

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.expected_direction: O[MsgDir] = None

        self.expected_target       = ''
        self.expected_setting      = ''
        self.expected_enabled      = False
        self.expected_count        = 0
        self.expected_method       = ''
        self.expected_keep         = ''
        self.expected_missing      = ''  # type: str | list[str]
        self.expected_order        = []
        self.expected_text         = ''
        self.scroll_check_deadline = 0.0
        self.last_history_report   = 0.0

    def select_history_contact(self) -> None:
        """Choose the original or dedicated peer through visible profile/contact rows."""
        if self.expected_target == 'main':
            self.own_address  = self.initial_own_address
            self.peer_address = self.initial_peer_address
            profile_id        = self.main_profile_id
        elif self.expected_target == 'private':
            ours   = read_record(self.file(self.side, 'dedicated_address'))
            theirs = read_record(self.file(self.other, 'dedicated_address'))

            if ours is None or theirs is None:
                raise AssertionError('Dedicated contact address records are missing')

            self.own_address  = ours['address']
            self.peer_address = theirs['address']
            profile_id        = self.private_profile_id
        else:
            raise AssertionError(f'Unknown contact choice: {self.expected_target}')

        tx = self.window.transmitter._conversation_page
        self.click_profile_to_sync_receiver(profile_id)
        rows = [row for row in range(tx.contacts_widget.count())
                if str(tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole)) == self.peer_address]
        if len(rows) != 1:
            raise AssertionError(f'{self.expected_target} contact row was missing')

        item = tx.contacts_widget.item(rows[0])
        QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                         pos=tx.contacts_widget.visualItemRect(item).center())

        self.wait(f'{self.expected_target} contact selected on both endpoints',
                  self.selected_peer, self.finish_command)

    def open_history_settings(self) -> ContactSettingsCard:
        """Open Contact Settings for the selected peer."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Expected contact is not selected')
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)

        popover : O[ContactSettingsCard] = tx.active_contact_settings_card
        if popover is None or not popover.isVisible():
            raise AssertionError('Contact Settings did not open')

        return popover

    def authenticate_history_action(self) -> None:
        """Enter the test password for a protected history action."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Password authentication did not open')

        suffix = 'updated-password' if os.environ.get('TFC_E2E_PASSWORD_CHANGED') == '1' else 'password'
        QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-{suffix}')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is auth:
            raise AssertionError(f'History authentication failed: {auth.status_label.text()}')

    def save_contact_option(self) -> None:
        """Save per-contact logging, unread, or file preferences through Contact Settings."""
        tx = self.window.transmitter._conversation_page
        popover = self.open_history_settings()
        expected: bool | FileReceptionMode
        if self.expected_setting == 'file_reception':
            attribute = 'file_reception'
            if self.expected_method == 'manual':
                expected = FileReceptionMode.ACCEPT_MANUALLY
            elif self.expected_enabled:
                expected = FileReceptionMode.ACCEPT_AUTOMATICALLY
            else:
                expected = FileReceptionMode.REJECT_AUTOMATICALLY

            popover._file_reception.setCurrentIndex(popover._file_reception.findData(int(expected)))
            if popover.file_reception != expected:
                raise AssertionError('File reception did not change')
        else:
            if self.expected_setting == 'logging':
                toggle, attribute = popover._log_messages, 'log_messages'
            elif self.expected_setting == 'unread':
                toggle, attribute = popover._notifications, 'notifications'
            else:
                raise AssertionError(f'Unknown contact option: {self.expected_setting}')

            expected = self.expected_enabled
            if toggle.isChecked() != expected:
                QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
            if toggle.isChecked() != expected:
                raise AssertionError(f'{self.expected_setting} toggle did not change')

        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            self.authenticate_history_action()

        self.wait(f'{self.expected_setting} saved for selected contact',
                  lambda: getattr(tx.contacts_by_address[self.peer_address], attribute) == expected
                  and (self.expected_setting != 'file_reception'
                       or self.window.receiver._backend.contact_list.get_contact_by_window_uid(
                           WindowUID(bytes.fromhex(self.contact_uid()))).file_reception == expected)
                  and (self.expected_setting != 'unread'
                       or (self.contact_uid() in self.window.receiver._conversation_page
                           ._conversation_state.conversations_by_uid
                           and self.window.receiver._conversation_page._conversation_state
                           .conversations_by_uid[self.contact_uid()].show_unread_counter == expected)),
                  self.finish_command)

    def persisted_messages(self) -> list:
        """Read Receiver's encrypted log through its ordinary read-only loader."""
        rx = self.window.receiver._conversation_page
        return rx._backend.load_message_history(self.contact_uid())

    def check_saved_message(self) -> None:
        """Wait until one marked message reaches this Receiver's encrypted log."""
        self.wait('marked message saved in Receiver history',
                  lambda: any(message.content == self.expected_text
                              for message in self.persisted_messages()),
                  self.finish_command)

    def check_contact_option(self) -> None:
        """Check a second contact kept its own logging and unread settings."""
        tx      = self.window.transmitter._conversation_page
        contact = tx.contacts_by_address[self.peer_address]
        state   = self.window.receiver._conversation_page._conversation_state
        if (contact.log_messages != self.expected_enabled
                or contact.notifications != self.expected_enabled
                or state.conversations_by_uid[self.contact_uid()].show_unread_counter
                != self.expected_enabled):
            raise AssertionError('This contact inherited settings from another contact')
        self.finish_command()

    def check_conversation_view(self) -> None:
        """Keep the selected contact's marker out of the other transcript."""
        tx      = self.window.transmitter._conversation_page
        state   = self.window.receiver._conversation_page._conversation_state
        tx_text = tx.message_view.toPlainText()
        rx_text = '\n'.join(message.content for message in state.rendered_messages)
        if (self.expected_keep not in tx_text or self.expected_keep not in rx_text
                or any(text in tx_text or text in rx_text for text in self.missing_texts())):
            raise AssertionError('Conversation pane showed another contact’s message')
        self.finish_command()

    def check_scroll_after_switch(self) -> None:
        """Return from System Log to the same scroll point in the main contact."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_scroll = tx.message_view.verticalScrollBar()
        rx_scroll = rx._messages.verticalScrollBar()
        if tx_scroll.maximum() == 0 or rx_scroll.maximum() == 0:
            raise AssertionError('Main conversation was not long enough to test scrolling')

        QTest.keyClick(tx_scroll, Qt.Key.Key_Home)
        QTest.keyClick(rx_scroll, Qt.Key.Key_Home)
        if tx_scroll.value() != 0 or rx_scroll.value() != 0:
            raise AssertionError(f'Home did not scroll both conversation views to the top: '
                                 f'TX={tx_scroll.value()}, RX={rx_scroll.value()}')

        self.click_system_log()
        self.wait('System Log selected before returning to the contact',
                  lambda: rx._conversation_state.active_uid == SYSTEM_LOG_UID,
                  self.return_to_scrolled_contact)

    def return_to_scrolled_contact(self) -> None:
        """Select the main contact again after viewing System Log."""
        tx   = self.window.transmitter._conversation_page
        rows = [row for row in range(tx.contacts_widget.count())
                if str(tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole)) == self.peer_address]
        if len(rows) != 1:
            raise AssertionError('Main contact row was missing after System Log')
        item = tx.contacts_widget.item(rows[0])
        QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                         pos=tx.contacts_widget.visualItemRect(item).center())
        self.scroll_check_deadline = time.monotonic() + GUI_RENDER_TIMEOUT_SECONDS
        self.wait('both conversations returned to their own scroll point',
                  self.scrolled_contact_ready,
                  self.finish_command)

    def scrolled_contact_ready(self) -> bool:
        """Check both conversation views kept their scroll positions."""
        if not self.selected_peer():
            return False
        tx_value = self.window.transmitter._conversation_page.message_view.verticalScrollBar().value()
        rx_value = self.window.receiver._conversation_page._messages.verticalScrollBar().value()
        if tx_value == 0 and rx_value == 0:
            return True
        if time.monotonic() >= self.scroll_check_deadline:
            raise AssertionError(f'Scroll position changed after switching: TX={tx_value}, RX={rx_value}')
        return False

    def check_unsaved_message(self) -> None:
        """Check a delivered message was omitted from the encrypted log."""
        if any(message.content == self.expected_text for message in self.persisted_messages()):
            raise AssertionError('Message was saved while logging was disabled')
        self.finish_command()

    def show_system_log(self) -> None:
        """Switch both endpoints to System Log."""
        self.click_system_log()
        self.wait('System Log selected on both endpoints',
                  lambda: self.window.receiver._conversation_page._conversation_state.active_uid == SYSTEM_LOG_UID,
                  self.finish_command)

    def check_unread_count(self) -> None:
        """Read the Receiver badge for the selected contact while another view is open."""
        state = self.window.receiver._conversation_page._conversation_state
        uid = self.contact_uid()
        self.wait('Receiver unread count',
                  lambda: state.unread_by_uid.get(uid, 0) == self.expected_count,
                  self.finish_command)

    def send_whisper(self, password: str) -> None:
        """Submit a whisper through the composer and check the sender's Receiver."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Whisper recipient was not selected')

        if self.expected_method in ('command', 'cancel'):
            self.enter_history_command(f'/whisper {self.expected_text}')
        else:
            QTest.keyClicks(tx.message_input, self.expected_text)
            QTest.keyClick(tx.message_input, Qt.Key.Key_Return,
                           Qt.KeyboardModifier.AltModifier)
        if self.expected_method == 'cancel':
            auth = tx._action_authentication_popover
            if auth is None or not auth.isVisible():
                raise AssertionError('The whisper did not request the password before sending')
            QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
            if (tx._status.text() != 'Message sending canceled.'
                    or tx.message_input.toPlainText() != f'/whisper {self.expected_text}'):
                raise AssertionError('Cancel did not retain the unsent whisper draft')
            tx.message_input.clear()
            self.finish_command()
            return
        self.authenticate_message_send(password)

        if tx.message_input.toPlainText() or tx._status.text() != 'Whisper queued':
            raise AssertionError('Whisper was not queued through the composer')

        self.expected_direction = MsgDir.Outgoing
        self.wait('outgoing whisper in Receiver', self.whisper_visible, self.finish_command)

    def check_whisper_command_history(self,
                                      delivered : str,
                                      canceled  : str,
                                      ) -> None:
        """Open System Log and check both whisper attempts show only the command."""
        tx = self.window.transmitter._conversation_page
        self.click_system_log()
        transcript = tx.message_view.toPlainText()
        commands   = [line.partition('Command: ')[2] for line in transcript.splitlines()
                      if 'Command: /whisper' in line]
        if commands != ['/whisper', '/whisper'] or delivered in transcript or canceled in transcript:
            raise AssertionError('System Log did not show exactly two whisper commands with their arguments omitted')
        self.finish_command()

    def check_whisper(self) -> None:
        """Wait for the peer Receiver to show the incoming whisper."""
        self.expected_direction = MsgDir.Incoming
        self.wait('incoming whisper in Receiver', self.whisper_visible, self.finish_command)

    def whisper_visible(self) -> bool:
        """Find exactly one matching whisper in the live Receiver view."""
        state   = self.window.receiver._conversation_page._conversation_state
        matches = [message for message in state.live_messages_by_uid.get(self.contact_uid(), [])
                   if message.content == self.expected_text and message.whisper
                   and message.is_from_user == (self.expected_direction == MsgDir.Outgoing)]
        return len(matches) == 1

    def enter_history_command(self, command: str) -> None:
        """Submit a history command through the message composer."""
        tx = self.window.transmitter._conversation_page
        tx.message_input.clear()
        QTest.keyClicks(tx.message_input, command)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)

    def reset_history_view(self) -> None:
        """Clear only the selected conversation's in-session display with /reset."""
        uid = self.contact_uid()
        self.enter_history_command('/reset')
        self.wait('Receiver cleared the selected visible transcript',
                  lambda: not self.window.receiver._conversation_page
                  ._conversation_state.live_messages_by_uid.get(uid),
                  self.finish_command)

    def clear_history_selection(self) -> None:
        """Deselect the conversation with /clear without deleting its stored log."""
        self.enter_history_command('/clear')
        self.wait('both endpoints deselected the contact',
                  lambda: self.window.transmitter._conversation_page.selected_address is None
                  and self.window.receiver._conversation_page._conversation_state.active_uid is None,
                  self.finish_command)

    def seed_dated_history(self, start_date: str) -> None:
        """Store messages on both endpoints one second before, at, and after local midnight."""
        tx       = self.window.transmitter._conversation_page
        rx       = self.window.receiver
        uid      = WindowUID(bytes.fromhex(self.contact_uid()))
        midnight = datetime.strptime(start_date, '%Y-%m-%d').timestamp()

        for backend in (tx.backend, rx._backend):
            contact = backend.contact_list.get_contact_by_window_uid(uid)
            log     = MessageLog(backend.master_key, backend.settings)
            for offset, text in zip((-1, 0, 1), self.expected_order, strict=True):
                message = MessageRequest(StrPlaintextMessage(text), timestamp=datetime.fromtimestamp(midnight + offset))
                header  = bytes(MessageHeader.PRIVATE_MESSAGE) + bytes(FieldLength.ENCODED_INTEGER)
                payload = MessagePayload.from_bytes(BytesMessage(message.flags_bytes + message.message_id
                                                                 + header + message.plaintext_bytes))
                for packet in payload:
                    MessageLog.write_log_entry(packet, contact.profile_pub_key, contact.onion_pub_key,
                                               log, Origin.USER, timestamp=message.timestamp)
        self.finish_command()

    def submit_history_calendar(self, start_date: str = '') -> None:
        """Select a start date, defaulting to the earliest day for the complete transcript."""
        tx     = self.window.transmitter._conversation_page
        picker = tx.history_date_picker.popover
        if not isinstance(picker, HistoryDatePopover) or not picker.isVisible():
            raise AssertionError('The Load History calendar did not open')
        date = QDate.fromString(start_date, Qt.DateFormat.ISODate) if start_date else picker.calendar.minimumDate()
        if not date.isValid() or not picker.calendar.minimumDate() <= date <= picker.calendar.maximumDate():
            raise AssertionError(f'History start date is outside the calendar: {start_date}')
        picker.calendar.setSelectedDate(date)
        QTest.mouseClick(picker.load_button, Qt.MouseButton.LeftButton)

    def load_history(self, start_date: str = '') -> None:
        """Load saved rows with the visible button or /history, including authentication."""
        tx = self.window.transmitter._conversation_page
        if self.expected_method == 'button':
            tx.conversation_pane.header.conversation_menu_button.click()
            button = tx.conversation_pane.header.load_history_button
            if not button.isVisible():
                raise AssertionError('Load history button was not visible')
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            self.submit_history_calendar(start_date)
        elif self.expected_method == 'command':
            self.enter_history_command('/history 0')
        else:
            raise AssertionError(f'Unknown history method: {self.expected_method}')
        self.authenticate_history_action()
        self.wait('saved rows appear in both transcripts',
                  self.loaded_history_matches, self.finish_command)

    def loaded_history_matches(self) -> bool:
        """Check loaded rows belong to the selected contact and have the right order."""
        tx              = self.window.transmitter._conversation_page
        rx_state        = self.window.receiver._conversation_page._conversation_state
        tx_rows         = tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
        rx_rows         = rx_state.rendered_messages
        rx_contents     = [row.content for row in rx_rows]
        order_positions = [rx_contents.index(text) for text in self.expected_order
                           if text in rx_contents]

        matches = (rx_state.active_uid == self.contact_uid()
                and any(row.content == self.expected_keep       for row in tx_rows)
                and any(row.content == self.expected_keep       for row in rx_rows)
                and all(row.content not in self.missing_texts() for row in tx_rows)
                and all(row.content not in self.missing_texts() for row in rx_rows)
                and len(order_positions) == len(self.expected_order)
                and order_positions == sorted(order_positions))

        if not matches and time.monotonic() - self.last_history_report >= 2:
            self.last_history_report = time.monotonic()
            publish(self.file(self.side, 'history_check'), {'active_uid'     : str(rx_state.active_uid),
                                                            'contact_uid'    : self.contact_uid(),
                                                            'transmitter'    : repr([row.content for row in tx_rows]),
                                                            'receiver'       : repr(rx_contents),
                                                            'expected_order' : repr(self.expected_order)})
        return matches

    def export_history(self) -> None:
        """Export through Contact Settings or /export, then inspect the plaintext files."""
        export_dir = Path.cwd() / 'exported_logs'
        before     = set(export_dir.glob('*')) if export_dir.exists() else set()
        popover    = None
        if self.expected_method == 'button':
            popover = self.open_history_settings()
            popover._scroll.ensureWidgetVisible(popover.export_logs_button)
            QTest.mouseClick(popover.export_logs_button, Qt.MouseButton.LeftButton)
        else:
            self.enter_history_command('/export 0')
        self.authenticate_history_action()
        if popover is not None:
            popover.reject()
        self.wait('Transmitter and Receiver exported selected logs',
                  lambda: self.export_files_match(export_dir, before),
                  self.finish_command)

    def export_files_match(self, export_dir: Path, before: set[Path]) -> bool:
        """Check scoped exports and optional sender-prefixed markers in message order."""
        files = [path for path in export_dir.glob('*') if path not in before and path.is_file()]
        if len(files) != 2:
            return False
        texts = [path.read_text(encoding='utf-8') for path in files]
        if (not all(self.expected_keep in content for content in texts)
                or any(any(text in content for text in self.missing_texts()) for content in texts)):
            return False
        for path, content in zip(files, texts, strict=True):
            expected = [text for text in self.expected_order
                        if not path.name.startswith('Transmitter') or text.startswith(f'{self.side} ')]
            if any(content.count(text) != 1 for text in expected):
                raise AssertionError('History export omitted or duplicated a selected message')
            positions = [content.index(text) for text in expected]
            if positions != sorted(positions):
                raise AssertionError('History export changed the selected message order')
        return True

    def missing_texts(self) -> list[str]:
        """Return the forbidden message markers as a list of strings."""
        if isinstance(self.expected_missing, list):
            return [str(text) for text in self.expected_missing]
        return [str(self.expected_missing)] if self.expected_missing else []

    def remove_contact_logs(self) -> None:
        """Cancel once, then authenticate removal from Contact Settings."""
        tx      = self.window.transmitter._conversation_page
        popover = self.open_history_settings()
        QTest.mouseClick(popover.remove_logs_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover

        if auth is None:
            raise AssertionError('Remove Logs did not request authentication')

        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        if not any(message.content == self.expected_keep for message in self.persisted_messages()):
            raise AssertionError('Cancel removed the encrypted message history')

        if tx.active_contact_settings_card is not popover:
            raise AssertionError('Cancel closed Contact Settings unexpectedly')

        QTest.mouseClick(popover.remove_logs_button, Qt.MouseButton.LeftButton)
        self.authenticate_history_action()
        self.wait('contact logs removed from both endpoint stores',
                  lambda: not self.persisted_messages()
                  and self.peer_address in tx.contacts_by_address
                  and not tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address)),
                  self.close_removed_log_settings)

    def close_removed_log_settings(self) -> None:
        """Close Contact Settings after both stored logs disappear."""
        popover = self.window.transmitter._conversation_page.active_contact_settings_card
        if popover is not None:
            cancel = [button for button in popover.findChildren(QPushButton)
                      if button.text() == 'Cancel']
            if len(cancel) != 1:
                raise AssertionError('Contact Settings Cancel button was missing')
            QTest.mouseClick(cancel[0], Qt.MouseButton.LeftButton)
        self.finish_command()
