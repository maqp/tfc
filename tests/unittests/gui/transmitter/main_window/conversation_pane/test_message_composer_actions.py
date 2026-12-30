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

import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSignalBlocker, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication, QFileDialog, QListWidgetItem, QMenu

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.backend.transmitter.files.file_traffic_masking import TrafficMaskedFile
from src.backend.transmitter.queue_packet.outbound_delivery import FileSendDisplay, MessageSendDisplay, TrafficMaskedFilePreparation
from src.common.entities.group_id import GroupID
from src.common.entities.message_revision import MessageRevision
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, PayloadType, TxCommand
from src.common.types_custom import BytesMessageID
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLogMixin
from src.gui.transmitter.main_window.conversation_pane.message_composer_commands import ComposerCommandsMixin
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationMixin
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from src.gui.transmitter.statics import PSK_IMPORT_PENDING_PLACEHOLDER, SYSTEM_LOG_ACCOUNT
from src.gui.transmitter.traffic_masking.traffic_masking_mixin import TrafficMaskingMixin
from src.gui.transmitter.traffic_masking.traffic_masking_popovers import TrafficMaskedFileConfirmationPopover
from tests.factories import create_contact, nick_to_profile_pub_key


class TestComposerActions(unittest.TestCase):
    """Exercise real composer controls and dialogs while isolating file/protocol operations."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native menu signals, dialogs and feedback timers."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create two recipients and exact backend delivery results on a real window."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.contacts = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        self.contacts.update({self.alice.address: self.alice, self.bob.address: self.bob})
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, confirm_tm_files=False,
                                     load_message_log_automatically=False, message_text_contrast=50,
                                     auth_send_message=False, auth_send_file=False,
                                     auth_edit_message=False, auth_delete_message=False)
        self.backend.send_message.return_value = MessageSendDisplay('message-batch')
        self.backend.send_file.return_value = FileSendDisplay('Backend filename', '17 KiB', 'file-batch')
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.window._backend = self.backend
        self.alice_uid = self.window.message_history_uid(self.alice.address)
        self.bob_uid   = self.window.message_history_uid(self.bob.address)
        with QSignalBlocker(self.window.contacts_widget):
            for contact in (self.alice, self.bob):
                row = QListWidgetItem('Identical row label')
                row.setData(Qt.ItemDataRole.UserRole, contact.address)
                self.window.contacts_widget.addItem(row)
        self.select_row(0)
        self.preparation = TrafficMaskedFilePreparation(self.alice.address, Path('/selected/secret.txt'),
                                                        37, '0:03:42', Mock(spec=TrafficMaskedFile))
        self.backend.prepare_traffic_masked_file.return_value = self.preparation
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dismiss live surfaces and drain transcript events before deleting their controls."""
        self.window.dismiss_traffic_masked_file_confirmation_popover()
        if self.window._send_context_menu is not None:
            self.window._send_context_menu.close()
        for dialog in self.window.findChildren(QFileDialog):
            dialog.reject()
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select_row(self, index: int) -> None:
        """Install a ready selection without invoking the separately tested selection backend."""
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.setCurrentRow(index)
        contact = self.alice if index == 0 else self.bob
        self.window.set_selected_recipient(contact.address, ready=True)
        self.window.render_selected_contact(contact)
        self.window.update_conversation_state()

    def enable_masking_confirmation(self) -> None:
        """Bind the backend masking verdict to Alice and request file disclosure confirmation."""
        self.backend.settings.traffic_masking = True
        self.backend.settings.confirm_tm_files = True
        self.backend.traffic_masking_target_uid = self.alice.address
        self.backend.traffic_masking_target_name = self.alice.nick
        self.backend.traffic_masking_allows_recipient.return_value = True

    def prepare_file(self, recipient: str, path: str) -> TrafficMaskedFilePreparation:
        """Bind each replacement estimate to its actual requested recipient and file."""
        return replace(self.preparation, recipient=recipient, path=Path(path))

    def start_edit(self,
                   *,
                   deadline : int  = 0,
                   whisper  : bool = False,
                   ) -> MessageHistoryDisplay:
        """Retain a sent message and begin editing while preserving an unsent draft."""
        original = MessageHistoryDisplay(datetime(2026, 1, 2, 12), 'You (whisper)' if whisper else 'You', 'Sent text',
                                         whisper, is_from_user=True, cancel_batch_id='original-batch',
                                         cancel_kind=PayloadType.MESSAGE, delete_at=deadline,
                                         message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
        self.window.append_message_history(self.alice.address, original)
        self.window.message_input.setPlainText('Unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.begin_message_edit(original.message_id)
        self.assertTrue(self.window.is_editing_message)
        return original

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Composer interaction and feedback                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_send_readiness_aliases_and_double_space_do_not_queue_commands(self) -> None:
        """Route aliases and the configured double-space action separately from messages."""
        with patch.object(ComposerCommandsMixin, 'process_composer_command') as command, \
                patch.object(ComposerCommandsMixin, 'process_double_space_action') as double_space:
            for entered, expected in ((' ', f'/{TxCommand.UNREAD}'), ('//', f'/{TxCommand.CMD}'),
                                      ('/help', '/help')):
                with self.subTest(entered=entered):
                    self.window.message_input.setPlainText(entered)
                    self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                    self.assertEqual(self.window.send_button.property('readyToSend'), 'true')
                    self.window._send_message()
                    command.assert_called_with(expected)
            self.assertEqual(command.call_count, 3)
            self.window.message_input.setPlainText('  ')
            self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
            self.window._send_message()
            double_space.assert_called_once_with()
            command.assert_called_with('/help')
        self.window.message_input.setPlainText('')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.assertEqual(self.window.send_button.property('readyToSend'), 'false')
        self.backend.send_message.assert_not_called()

    def test_whisper_menu_sends_once_and_stale_hide_cannot_clear_replacement(self) -> None:
        """Request whisper mode through the menu and check when the menu closes."""
        self.window.message_input.setPlainText(' Exact secret ')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window._open_send_context_menu(QPoint())
        old_menu = cast(QMenu, self.window._send_context_menu)
        self.assertIsNotNone(old_menu)
        self.assertTrue(old_menu.toolTipsVisible())
        action = old_menu.actions()[0]
        self.assertEqual(action.toolTip(),
                         "[Alt+Enter] Send whisper-message that won't be logged. (Recipient may still take a screenshot.)")
        action.trigger()
        self.backend.send_message.assert_called_once_with(self.alice.address, ' Exact secret ', whisper=True)
        row = self.window._message_history_by_uid[self.alice_uid][-1]
        self.assertEqual(row.sender, 'You (whisper)')
        self.assertTrue(row.whisper)
        self.window._open_send_context_menu(QPoint(1, 1))
        replacement = cast(QMenu, self.window._send_context_menu)
        self.assertIsNot(replacement, old_menu)
        old_menu.aboutToHide.emit()
        self.assertIs(self.window._send_context_menu, replacement)
        replacement.close()
        self.assertIsNone(self.window._send_context_menu)

    def test_normal_send_preserves_text_and_backend_batch_identity_then_clears_draft(self) -> None:
        """Publish one outgoing row only after Bob's exact backend request succeeds."""
        self.select_row(1)
        text = '  Bob message\nwith whitespace  '
        self.window.message_input.setPlainText(text)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        QTest.mouseClick(self.window.send_button, Qt.MouseButton.LeftButton)
        self.backend.send_message.assert_called_once_with(self.bob.address, text, whisper=False)
        history = self.window._message_history_by_uid[self.bob_uid]
        self.assertEqual(len(history), 1)
        row = history[0]
        self.assertEqual((row.sender, row.content, row.whisper), ('You', text, False))
        self.assertEqual((row.cancel_batch_id, row.cancel_kind, row.is_from_user),
                         ('message-batch', PayloadType.MESSAGE, True))
        self.assertNotIn(self.alice_uid, self.window._message_history_by_uid)
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.assertEqual(self.window.status_text, 'Message queued')
        self.window._flash_send_button()
        self.assertEqual(self.window.send_button.property('sendFlash'), 'true')
        timeout = QSignalSpy(self.window._send_flash_timer.timeout)
        self.assertTrue(timeout.wait(1000))
        self.assertEqual(timeout.count(), 1)
        self.assertEqual(self.window.send_button.property('sendFlash'), 'false')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Message backend gates and failures                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_message_gates_keep_draft_without_backend_calls(self) -> None:
        """Block blank, special, absent-backend, absent-row and unimported-PSK requests."""
        self.window.queue_message_text('\t\n ')
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.queue_message_text('Special')
        self.assertEqual(self.window.status_text, 'Select a contact or group before sending a message.')
        self.window.set_selected_recipient(self.alice.address)
        self.window._backend = None
        self.window.queue_message_text('Unavailable')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._backend = self.backend
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.setCurrentRow(-1)
        self.window.queue_message_text('No row')
        self.select_row(0)
        self.contacts[self.alice.address] = replace(self.alice, uses_psk=True, psk_available=False)
        self.window.queue_message_text('Pending import')
        self.assertEqual(self.window.status_text, PSK_IMPORT_PENDING_PLACEHOLDER)
        self.backend.send_message.assert_not_called()
        self.assertEqual(self.window._message_history_by_uid, {})

    def test_masking_rechecks_every_message_and_file_entry_boundary(self) -> None:
        """A backend masking rejection prevents every outgoing path and preparation."""
        self.enable_masking_confirmation()
        self.backend.traffic_masking_allows_recipient.return_value = False
        self.window.queue_message_text('Blocked')
        self.window.send_file()
        self.window._confirm_or_queue_selected_file(self.alice.address, '/selected/file')
        self.window._queue_selected_file(self.alice.address, '/selected/file')
        self.backend.send_message.assert_not_called()
        self.backend.send_file.assert_not_called()
        self.backend.prepare_traffic_masked_file.assert_not_called()
        self.assertEqual(self.window._message_history_by_uid, {})

    def test_message_backend_failures_preserve_draft_and_do_not_create_success_history(self) -> None:
        """Handle recoverable queue failures at the Qt send boundary without clearing the user's message."""
        for error in (OSError('<b>Unavailable</b>'), RuntimeError('Stopped'), SoftError('Busy'),
                      ValidationError('Rejected'), ValueError('Invalid')):
            with self.subTest(error=type(error).__name__):
                self.window.message_input.setPlainText(' Keep me ')
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                self.backend.send_message.side_effect = error
                QTest.mouseClick(self.window.send_button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.window.message_input.toPlainText(), ' Keep me ')
                self.assertEqual(self.window.status_text, str(error))
                self.assertEqual(self.window._message_history_by_uid, {})
        self.assertEqual(self.backend.send_message.call_count, 5)

    def test_delete_requires_ready_backend_and_retained_message(self) -> None:
        """Reject unavailable deletion targets without removing history or the draft."""
        original = self.start_edit()
        for reason in ('selection', 'backend', 'readiness', 'missing'):
            with self.subTest(reason=reason):
                self.window._selected_address = None if reason == 'selection' else self.alice.address
                self.window._backend = None if reason == 'backend' else self.backend
                self.window.set_selected_contact_ready(reason != 'readiness')
                message_id = b'z' * FieldLength.MESSAGE_ID if reason == 'missing' else original.message_id
                self.window.delete_sent_message(message_id)
                self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
                self.assertTrue(self.window.is_editing_message)
                self.backend.delete_message.assert_not_called()
        self.assertEqual(self.window.status_text, 'This message is no longer available for deletion.')

    def test_delete_rechecks_psk_import_and_masking_policy(self) -> None:
        """Keep the original message when Receiver readiness or masking denies deletion."""
        original = self.start_edit()
        self.contacts[self.alice.address] = replace(self.alice, uses_psk=True, psk_available=False)
        self.window.delete_sent_message(original.message_id)
        self.assertEqual(self.window.status_text, PSK_IMPORT_PENDING_PLACEHOLDER)
        self.contacts[self.alice.address] = self.alice
        self.enable_masking_confirmation()
        self.backend.traffic_masking_allows_recipient.return_value = False
        self.window.delete_sent_message(original.message_id)
        self.backend.delete_message.assert_not_called()
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])

    def test_delete_backend_failures_preserve_original_and_editor(self) -> None:
        """Publish no deletion when the backend rejects the request."""
        original = self.start_edit()
        for error in (OSError('Unavailable'), RuntimeError('Stopped'), SoftError('Busy'),
                      ValidationError('Rejected'), ValueError('Invalid')):
            with self.subTest(error=type(error).__name__):
                self.backend.delete_message.side_effect = error
                self.window.delete_sent_message(original.message_id)
                self.backend.delete_message.assert_called_with(self.alice.address, original)
                self.assertEqual(self.window.status_text, str(error))
                self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
                self.assertTrue(self.window.is_editing_message)
                self.assertEqual(self.window.message_input.toPlainText(), original.content)

    def test_delete_commits_before_removal_and_cancels_only_matching_editor(self) -> None:
        """Restore the draft only when the deleted message is the current edit target."""
        original = self.start_edit()
        second   = replace(original, message_id=BytesMessageID(b'b' * FieldLength.MESSAGE_ID))
        self.window.append_message_history(self.alice.address, second)

        def confirm_deletion(recipient: str, message: MessageHistoryDisplay) -> None:
            """Assert the original is still present at the backend boundary."""
            self.assertEqual(recipient, self.alice.address)
            self.assertIn(message, self.window._message_history_by_uid[self.alice_uid])

        self.backend.delete_message.side_effect = confirm_deletion
        self.window.delete_sent_message(second.message_id)
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
        self.assertTrue(self.window.is_editing_message)
        self.window.delete_sent_message(original.message_id)
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [])
        self.assertFalse(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.assertEqual(self.window.status_text, 'Message deletion queued')
        self.assertEqual(self.backend.delete_message.call_count, 2)

    def test_begin_edit_requires_selection_valid_id_and_retained_sent_text(self) -> None:
        """Ignore invalid edit targets without replacing the draft or contacting the backend."""
        self.window.message_input.setPlainText('Unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.set_selected_recipient(None)
        self.window.begin_message_edit(b'a' * FieldLength.MESSAGE_ID)
        self.window.set_selected_recipient(self.alice.address, ready=True)
        for message_id in (b'', b'a' * (FieldLength.MESSAGE_ID - 1), b'a' * (FieldLength.MESSAGE_ID + 1)):
            with self.subTest(message_id=message_id):
                self.window.begin_message_edit(message_id)
                self.assertFalse(self.window.is_editing_message)
                self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.window.begin_message_edit(b'a' * FieldLength.MESSAGE_ID)
        self.assertEqual(self.window.status_text, 'This message is no longer available for editing.')
        self.assertFalse(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.backend.edit_message.assert_not_called()

    def test_switching_edit_targets_retains_draft_and_cancel_restores_it_once(self) -> None:
        """Switch between sent messages without mistaking partially edited text for the unsent draft."""
        original = self.start_edit()
        second   = replace(original, content='Second sent message',
                           message_id=BytesMessageID(b'b' * FieldLength.MESSAGE_ID))
        self.window.append_message_history(self.alice.address, second)
        self.window.message_input.setPlainText('Partially edited text')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)

        self.window.begin_message_edit(second.message_id)

        self.assertIs(self.window._editing_message, second)
        self.assertEqual(self.window._editing_address, self.alice.address)
        self.assertEqual(self.window.message_input.toPlainText(), second.content)
        self.assertEqual(self.window.message_input.textCursor().position(), len(second.content))
        self.assertEqual(self.window.message_input.placeholderText(), 'Editing message')
        self.assertFalse(self.window.file_button.isEnabled())
        self.window.cancel_message_edit()
        self.assertFalse(self.window.is_editing_message)
        self.assertIsNone(self.window._editing_address)
        self.assertEqual(self.window._draft_before_edit, '')
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.assertEqual(self.window.message_input.placeholderText(), 'Message')
        self.assertTrue(self.window.file_button.isEnabled())
        self.window.message_input.setPlainText('New draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.cancel_message_edit()
        self.assertEqual(self.window.message_input.toPlainText(), 'New draft')
        self.backend.edit_message.assert_not_called()

    def test_send_during_edit_queues_exact_text_before_updating_history(self) -> None:
        """Treat edited slash text literally and publish it only after backend confirmation."""
        original  = self.start_edit(whisper=True)
        edited_at = original.timestamp + timedelta(seconds=1)
        text      = '/literal edited text  '
        self.window.message_input.setPlainText(text)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)

        def queue_edit(recipient : str,
                       message   : MessageHistoryDisplay,
                       content   : str,
                       ) -> datetime:
            """Verify that the original is still retained when the backend receives the edit."""
            self.assertEqual((recipient, message, content), (self.alice.address, original, text))
            self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
            self.assertTrue(self.window.is_editing_message)
            return edited_at

        self.backend.edit_message.side_effect = queue_edit
        with patch.object(ComposerCommandsMixin, 'process_composer_command') as command:
            self.window._send_message()
            command.assert_not_called()

        self.backend.edit_message.assert_called_once_with(self.alice.address, original, text)
        self.backend.send_message.assert_not_called()
        expected = replace(original, content=text, cancel_batch_id='', cancel_kind='',
                           revisions=(MessageRevision(original.timestamp, original.content), MessageRevision(edited_at, text)))
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [expected])
        self.assertFalse(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.assertEqual(self.window.status_text, 'Message edit queued')

    def test_submit_without_an_edit_or_edit_address_does_not_queue(self) -> None:
        """Keep a draft intact when submission has no retained edit or recipient identity."""
        self.window.message_input.setPlainText('Unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.submit_message_edit()
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        original = self.start_edit()

        self.window._editing_address  = None
        self.window._selected_address = None
        self.window.submit_message_edit()
        self.assertIs(self.window._editing_message, original)
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
        self.backend.edit_message.assert_not_called()

    def test_submit_cancels_stale_selection_or_disappeared_original(self) -> None:
        """Restore the unsent draft when the edit no longer belongs to available selected text."""
        for reason in ('selection', 'missing'):
            with self.subTest(reason=reason):
                self.select_row(0)
                self.window._message_history_by_uid.clear()
                original = self.start_edit()
                self.window.message_input.setPlainText('Edited text')
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                if reason == 'selection':
                    # Retain the edit while changing selection to exercise the submission guard.
                    self.window._selected_address = self.bob.address
                else:
                    self.window._message_history_by_uid[self.alice_uid].clear()
                self.window.submit_message_edit()
                self.assertFalse(self.window.is_editing_message)
                self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
                if reason == 'selection':
                    self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
                else:
                    self.assertEqual(self.window.status_text, 'This message is no longer available for editing.')
                self.backend.edit_message.assert_not_called()

    def test_edit_submission_rechecks_backend_text_and_recipient_readiness(self) -> None:
        """Retain the editor and draft when submission cannot reach a ready backend recipient."""
        original = self.start_edit()
        for reason in ('backend', 'blank', 'readiness'):
            with self.subTest(reason=reason):
                self.window._backend = None if reason == 'backend' else self.backend
                self.window.set_selected_contact_ready(reason != 'readiness')
                text = ' \t ' if reason == 'blank' else 'Edited text'
                self.window.message_input.setPlainText(text)
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)

                self.window.submit_message_edit()

                self.assertTrue(self.window.is_editing_message)
                self.assertEqual(self.window.message_input.toPlainText(), text)
                self.assertEqual(self.window._draft_before_edit, 'Unsent draft')
                self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
                self.backend.edit_message.assert_not_called()

    def test_edit_submission_rechecks_receiver_psk_import_and_masking_lock(self) -> None:
        """Keep edited text out of backend queues when import readiness or the masking verdict changes."""
        original = self.start_edit()
        self.window.message_input.setPlainText('Edited text')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.contacts[self.alice.address] = replace(self.alice, uses_psk=True, psk_available=False)
        self.window.submit_message_edit()
        self.assertEqual(self.window.status_text, PSK_IMPORT_PENDING_PLACEHOLDER)
        self.assertTrue(self.window.is_editing_message)
        self.contacts[self.alice.address] = self.alice
        self.enable_masking_confirmation()
        self.backend.traffic_masking_allows_recipient.return_value = False
        self.window.submit_message_edit()
        self.assertFalse(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
        self.backend.edit_message.assert_not_called()

    def test_edit_backend_failures_preserve_edit_draft_and_original_history(self) -> None:
        """Report recoverable edit failures without publishing text or leaving the editor."""
        original = self.start_edit()
        self.window.message_input.setPlainText('Edited text')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        for error in (OSError('Unavailable'), RuntimeError('Stopped'), SoftError('Busy'),
                      ValidationError('Rejected'), ValueError('Invalid')):
            with self.subTest(error=type(error).__name__):
                self.backend.edit_message.side_effect = error
                self.window.submit_message_edit()
                self.assertEqual(self.window.status_text, str(error))
                self.assertTrue(self.window.is_editing_message)
                self.assertEqual(self.window.message_input.toPlainText(), 'Edited text')
                self.assertEqual(self.window._draft_before_edit, 'Unsent draft')
                self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [original])
        self.assertEqual(self.backend.edit_message.call_count, 5)
        self.backend.send_message.assert_not_called()

    def test_expiry_cancels_edit_at_the_original_deadline(self) -> None:
        """Restore the draft only when the original edited message becomes due."""
        now      = datetime.now()
        deadline = int(now.timestamp()) + 60
        self.start_edit(deadline=deadline)
        with patch('src.gui.transmitter.main_window.conversation_pane.message_composer_actions.datetime') as clock:
            clock.now.return_value = datetime.fromtimestamp(deadline - 1)
            self.window.cancel_expired_message_edit()
            self.assertTrue(self.window.is_editing_message)
            clock.now.return_value = datetime.fromtimestamp(deadline)
            self.window.cancel_expired_message_edit()
            self.assertFalse(self.window.is_editing_message)
            self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
            self.assertEqual(self.window.status_text, 'The message being edited has expired.')
            self.window.cancel_expired_message_edit()
            self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.backend.edit_message.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      File selection and captured identity                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_file_picker_queues_captured_alice_after_visible_selection_changes_to_bob(self) -> None:
        """Keep the recipient captured by the file picker rather than reading the later highlighted row."""
        self.window.send_file()
        dialogs = self.window.findChildren(QFileDialog)
        self.assertEqual(len(dialogs), 1)
        dialog = dialogs[0]
        self.assertEqual(dialog.fileMode(), QFileDialog.FileMode.ExistingFile)
        self.select_row(1)
        dialog.fileSelected.emit('/selected/secret.txt')
        self.backend.send_file.assert_called_once_with(self.alice.address, '/selected/secret.txt')
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid][0].file_name, 'Backend filename')
        self.assertNotIn(self.bob_uid, self.window._message_history_by_uid)
        dialog.reject()

    def test_canceling_file_selection_does_not_send_or_add_file_history(self) -> None:
        """Closing the picker leaves the conversation untouched."""
        self.window.send_file()
        dialogs = self.window.findChildren(QFileDialog)
        self.assertEqual(len(dialogs), 1)

        dialogs[0].reject()
        self.app.processEvents()

        self.backend.send_file.assert_not_called()
        self.backend.prepare_traffic_masked_file.assert_not_called()
        self.assertEqual(self.window._message_history_by_uid, {})

    def test_file_picker_rejects_results_after_backend_loss_or_profile_change(self) -> None:
        """Reject stale picker results before preparing or sending a file from another profile."""
        for reason, status in (('backend', 'Transmitter backend is not ready'),
                               ('profile', 'File selection aborted: the active profile changed.')):
            with self.subTest(reason=reason):
                self.window._backend = self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
                self.window.send_file()
                dialogs = self.window.findChildren(QFileDialog)
                self.assertEqual(len(dialogs), 1)
                if reason == 'backend':
                    self.window._backend = None
                else:
                    self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')

                dialogs[0].fileSelected.emit('/selected/secret.txt')

                self.assertEqual(self.window.status_text, status)
                self.backend.send_file.assert_not_called()
                self.backend.prepare_traffic_masked_file.assert_not_called()
                self.assertIsNone(self.window._traffic_masked_file_confirmation_popover)
                self.assertEqual(self.window._message_history_by_uid, {})
                dialogs[0].reject()
                dialogs[0].deleteLater()
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_file_picker_rejects_absent_row_special_window_pending_import_and_absent_backend(self) -> None:
        """Do not open a file picker until an actual writable recipient is available."""
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.setCurrentRow(-1)
        self.window.send_file()
        with QSignalBlocker(self.window.contacts_widget):
            row = self.window.contacts_widget.item(0)
            row.setData(Qt.ItemDataRole.UserRole, SYSTEM_LOG_ACCOUNT)
            self.window.contacts_widget.setCurrentRow(0)
        self.window.send_file()
        self.assertEqual(self.window.status_text, 'Select a contact before sending a file.')
        row.setData(Qt.ItemDataRole.UserRole, self.alice.address)
        self.contacts[self.alice.address] = replace(self.alice, uses_psk=True, psk_available=False)
        self.window.send_file()
        self.assertEqual(self.window.status_text, PSK_IMPORT_PENDING_PLACEHOLDER)
        self.contacts[self.alice.address] = self.alice
        self.window._backend = None
        self.window.send_file()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertEqual(self.window.findChildren(QFileDialog), [])
        self.backend.send_file.assert_not_called()

    def test_confirmation_and_queue_recheck_startup_and_pending_import(self) -> None:
        """Late picker/confirmation results cannot bypass an unavailable backend or Receiver PSK import."""
        self.window._confirm_or_queue_selected_file(self.alice.address, '')
        self.window._backend = None
        self.window._confirm_or_queue_selected_file(self.alice.address, '/selected/file')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._queue_selected_file(self.alice.address, '/selected/file')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._backend = self.backend
        self.contacts[self.alice.address] = replace(self.alice, uses_psk=True, psk_available=False)
        self.window._confirm_or_queue_selected_file(self.alice.address, '/selected/file')
        self.assertEqual(self.window.status_text, PSK_IMPORT_PENDING_PLACEHOLDER)
        self.window._queue_selected_file(self.alice.address, '/selected/file')
        self.assertEqual(self.window.status_text, PSK_IMPORT_PENDING_PLACEHOLDER)
        self.backend.send_file.assert_not_called()
        self.backend.prepare_traffic_masked_file.assert_not_called()

    def test_preparation_failures_do_not_open_confirmation_or_queue_file(self) -> None:
        """A failed delivery estimate remains a failure and never becomes a confirmation request."""
        self.enable_masking_confirmation()
        self.backend.prepare_traffic_masked_file.side_effect = OSError('Cannot read file')
        self.window._confirm_or_queue_selected_file(self.alice.address, '/selected/file')
        self.assertEqual(self.window.status_text, 'Cannot read file')
        self.assertIsNone(self.window._traffic_masked_file_confirmation_popover)
        self.backend.send_file.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      File confirmation and backend commitment             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_confirmation_shows_exact_estimate_and_reuses_preparation_once(self) -> None:
        """Bind the displayed estimate and confirmed queue operation to one captured preparation."""
        self.enable_masking_confirmation()
        self.window.message_input.setPlainText('Unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window._confirm_or_queue_selected_file(self.alice.address, '/selected/secret.txt')
        popover = self.window._traffic_masked_file_confirmation_popover
        self.assertIsInstance(popover, TrafficMaskedFileConfirmationPopover)
        self.assertEqual(popover.ARROW_EDGE, 'bottom')
        self.assertEqual(popover.packet_count_label.text(), 'Packets: 37')
        self.assertEqual(popover.delivery_time_label.text(), 'Estimated delivery time: 0:03:42')
        self.app.processEvents()
        arrow = popover.mapToGlobal(QPoint(popover._arrow_tip_x, popover.height()))
        button = self.window.file_button
        self.assertEqual(arrow, button.mapToGlobal(QPoint(button.width() // 2, 0)))
        self.backend.prepare_traffic_masked_file.assert_called_once_with(self.alice.address, '/selected/secret.txt')
        self.backend.send_file.assert_not_called()
        QTest.mouseClick(popover.queue_button, Qt.MouseButton.LeftButton)
        self.backend.send_file.assert_called_once_with(self.alice.address, '/selected/secret.txt', preparation=self.preparation)
        self.assertIsNone(self.window._traffic_masked_file_confirmation_popover)
        row = self.window._message_history_by_uid[self.alice_uid][0]
        self.assertEqual((row.content, row.file_name, row.file_size, row.event),
                         ('Backend filename', 'Backend filename', '17 KiB', True))
        self.assertEqual((row.cancel_batch_id, row.cancel_kind, row.is_from_user),
                         ('file-batch', PayloadType.FILE, True))
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.assertEqual(self.window.status_text, 'File queued: Backend filename')

    def test_cancel_replacement_stale_finish_and_hidden_anchor_never_queue(self) -> None:
        """Release the exact rejected popover and preserve a later replacement until it closes."""
        self.window.position_traffic_masked_file_confirmation_popover()
        self.window.dismiss_traffic_masked_file_confirmation_popover()
        self.enable_masking_confirmation()
        self.backend.prepare_traffic_masked_file.side_effect = self.prepare_file
        self.window._confirm_or_queue_selected_file(self.alice.address, '/first/file')
        old = cast(TrafficMaskedFileConfirmationPopover, self.window._traffic_masked_file_confirmation_popover)
        self.window._confirm_or_queue_selected_file(self.bob.address, '/second/file')
        replacement = cast(TrafficMaskedFileConfirmationPopover, self.window._traffic_masked_file_confirmation_popover)
        self.assertIsNot(old, replacement)
        old.finished.emit(0)
        self.assertIs(self.window._traffic_masked_file_confirmation_popover, replacement)
        replacement.hide()
        self.window.position_traffic_masked_file_confirmation_popover()
        replacement.show()
        replacement.cancel_button.click()
        self.assertEqual(self.window.status_text, 'File selection aborted')
        self.assertIsNone(self.window._traffic_masked_file_confirmation_popover)
        self.window._confirm_or_queue_selected_file(self.alice.address, '/third/file')
        self.window.dismiss_traffic_masked_file_confirmation_popover()
        self.assertIsNone(self.window._traffic_masked_file_confirmation_popover)
        self.window._confirm_or_queue_selected_file(self.alice.address, '/fourth/file')
        self.window.file_button.hide()
        self.window.position_traffic_masked_file_confirmation_popover()
        self.assertIsNone(self.window._traffic_masked_file_confirmation_popover)
        self.backend.send_file.assert_not_called()

    def test_unconfirmed_file_queue_uses_backend_filename_and_failures_preserve_draft(self) -> None:
        """Queue without preparation when confirmation is disabled and keep failed file requests out of history."""
        self.window._confirm_or_queue_selected_file(self.bob.address, '/selected/file')
        self.backend.send_file.assert_called_once_with(self.bob.address, '/selected/file')
        self.assertEqual(self.window._message_history_by_uid[self.bob_uid][0].content, 'Backend filename')
        self.window.message_input.setPlainText('Keep failed draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.backend.send_file.side_effect = OSError('File unavailable')
        self.window._queue_selected_file(self.alice.address, '/failed/file')
        self.assertEqual(self.window.status_text, 'File unavailable')
        self.assertEqual(self.window.message_input.toPlainText(), 'Keep failed draft')
        self.assertNotIn(self.alice_uid, self.window._message_history_by_uid)

    def test_oversized_drafts_preserve_message_and_edit_state(self) -> None:
        """Reject oversized text before either backend send or edit operations."""
        text  = 'x' * (FieldLength.MESSAGE_MAX_LEN + 1)
        error = f'Error: Message drafts must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters.'
        self.window.message_input.setPlainText(text)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window._send_message()
        self.assertEqual(self.window.status_text, error)
        self.assertEqual(self.window.message_input.toPlainText(), text)
        self.backend.send_message.assert_not_called()
        self.start_edit()
        self.window.message_input.setPlainText(text)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.submit_message_edit()
        self.assertTrue(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), text)
        self.assertEqual(self.window.status_text, error)
        self.backend.edit_message.assert_not_called()

    def test_forwarded_commands_send_literally_and_survive_edit_cancel(self) -> None:
        """Keep forwarded slash text literal and restore its forwarding state after editing."""
        original = self.start_edit()
        self.window.cancel_message_edit()
        self.window.message_input.set_forwarded_text('/help')
        self.window.begin_message_edit(original.message_id)
        self.window.cancel_message_edit()
        self.assertEqual(self.window.message_input.toPlainText(), '/help')
        self.assertTrue(self.window.message_input.is_forwarding_message)
        self.assertEqual(self.window.message_completion_model.stringList(), [])
        self.window._send_message()
        self.backend.send_message.assert_called_once_with(self.alice.address, '/help', whisper=False)
        self.assertEqual(self.window.message_input.toPlainText(), '')

    def test_protected_message_sends_only_after_authentication_and_keeps_a_new_draft(self) -> None:
        """Authorize the captured whisper while preserving a draft typed after the prompt opened."""
        self.backend.settings.auth_send_message = True
        self.backend.authenticate_master_password.return_value = True
        self.window.message_input.setPlainText('Secret')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window._send_message(whisper=True)
        self.backend.send_message.assert_not_called()
        prompt = self.window._action_authentication_popover
        assert prompt is not None
        prompt.reject()
        self.assertEqual(self.window.status_text, 'Message sending canceled.')
        self.window._send_message(whisper=True)
        prompt = self.window._action_authentication_popover
        assert prompt is not None
        self.window.message_input.setPlainText('Next draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        prompt.submitted.emit('password')
        self.backend.send_message.assert_called_once_with(self.alice.address, 'Secret', whisper=True)
        self.assertEqual(self.window.message_input.toPlainText(), 'Next draft')

    def test_group_message_and_file_prompts_use_the_saved_group_name(self) -> None:
        """Name known groups in prompts and retain the selector for a removed group."""
        group = GroupDisplay('Friends', GroupID(b'abcd').hr_value, (self.alice.address,), True, False)
        selector = self.window.group_selector(group.group_id)
        self.backend.settings.auth_send_message = True
        self.backend.settings.auth_send_file = True
        with QSignalBlocker(self.window.contacts_widget):
            row = self.window.contacts_widget.item(0)
            row.setData(Qt.ItemDataRole.UserRole, selector)
        self.window.set_selected_recipient(selector, ready=True)
        for exists in (True, False):
            self.window._groups_by_id.clear()
            if exists:
                self.window._groups_by_id[group.group_id] = group
            with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
                self.window.queue_message_text('Hello')
                self.assertIn('Friends' if exists else selector, prompt.call_args.kwargs['description'])
                self.window._queue_selected_file(selector, '/selected/file')
                self.assertIn('Friends' if exists else selector, prompt.call_args.kwargs['description'])
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.item(0).setData(Qt.ItemDataRole.UserRole, self.alice.address)
        self.select_row(0)
        with patch.object(ContactListMixin, 'contact_for_address', return_value=None), \
                patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window.queue_message_text('Hello')
            self.assertIn(self.alice.address, prompt.call_args.kwargs['description'])
            self.window._queue_selected_file(self.alice.address, '/selected/file')
            self.assertIn(self.alice.address, prompt.call_args.kwargs['description'])

    def test_authorized_message_and_file_recheck_backend_profile_psk_and_masking(self) -> None:
        """Reject delayed sending when its backend, profile, key readiness or masking permission changes."""
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        for kind in ('message', 'file'):
            for reason in ('backend', 'profile', 'psk', 'masking'):
                with self.subTest(kind=kind, reason=reason):
                    self.window._backend = None if reason == 'backend' else self.backend
                    self.backend.onion_service.profiles.active_profile_pub_key = (
                        nick_to_profile_pub_key('Other') if reason == 'profile' else profile)
                    with patch.object(EphemeralMsgLogMixin, 'contact_waiting_for_receiver_psk',
                                      return_value=reason == 'psk'), \
                            patch.object(TrafficMaskingMixin, 'traffic_masking_allows_write_to_recipient',
                                         return_value=reason != 'masking'):
                        if kind == 'message':
                            self.window._send_authorized_message(profile, self.alice.address, 'Secret', False, '')
                        else:
                            self.window._send_selected_file(profile, self.alice.address, '/selected/file', None)
                    self.backend.send_message.assert_not_called()
                    self.backend.send_file.assert_not_called()
        self.window._backend = self.backend

    def test_protected_delete_rechecks_message_and_permissions_after_authentication(self) -> None:
        """Do not delete a message whose profile, availability or sending permission has changed."""
        original = self.start_edit()
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        self.backend.settings.auth_delete_message = True
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window.delete_sent_message(original.message_id)
            delete = prompt.call_args.kwargs['on_authenticated']
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Message deletion canceled.')
        for reason in ('backend', 'profile', 'message', 'psk', 'masking'):
            with self.subTest(reason=reason):
                self.window._backend = None if reason == 'backend' else self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = (
                    nick_to_profile_pub_key('Other') if reason == 'profile' else profile)
                with patch.object(EphemeralMsgLogMixin, 'sent_message',
                                  return_value=None if reason == 'message' else original), \
                        patch.object(EphemeralMsgLogMixin, 'contact_waiting_for_receiver_psk',
                                     return_value=reason == 'psk'), \
                        patch.object(TrafficMaskingMixin, 'traffic_masking_allows_write_to_recipient',
                                     return_value=reason != 'masking'):
                    delete()
                self.backend.delete_message.assert_not_called()
        self.window._backend = self.backend
        self.backend.onion_service.profiles.active_profile_pub_key = profile
        delete()
        self.backend.delete_message.assert_called_once_with(self.alice.address, original)

    def test_protected_edit_rechecks_editor_content_message_and_permissions(self) -> None:
        """Keep rejected edits local and send an unchanged authorized edit exactly once."""
        original = self.start_edit()
        self.backend.settings.auth_edit_message = True
        self.window.message_input.setPlainText('Edited')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window.submit_message_edit()
            send = prompt.call_args.kwargs['on_authenticated']
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Message edit canceled.')
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        for reason in ('backend', 'editor', 'profile', 'text', 'message', 'psk', 'masking'):
            with self.subTest(reason=reason):
                self.window._backend = None if reason == 'backend' else self.backend
                self.window._editing_message = None if reason == 'editor' else original
                self.window._editing_address = self.alice.address
                self.backend.onion_service.profiles.active_profile_pub_key = (
                    nick_to_profile_pub_key('Other') if reason == 'profile' else profile)
                self.window.message_input.setPlainText('Changed' if reason == 'text' else 'Edited')
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                with patch.object(EphemeralMsgLogMixin, 'sent_message',
                                  return_value=None if reason == 'message' else original), \
                        patch.object(EphemeralMsgLogMixin, 'contact_waiting_for_receiver_psk',
                                     return_value=reason == 'psk'), \
                        patch.object(TrafficMaskingMixin, 'traffic_masking_allows_write_to_recipient',
                                     return_value=reason != 'masking'):
                    send()
                self.backend.edit_message.assert_not_called()
        self.window._backend = self.backend
        self.window._editing_message = original
        self.backend.onion_service.profiles.active_profile_pub_key = profile
        self.backend.edit_message.return_value = datetime(2026, 1, 2, 13)
        send()
        self.backend.edit_message.assert_called_once_with(self.alice.address, original, 'Edited')

    def test_file_queue_rechecks_psk_and_masking_before_opening_authentication(self) -> None:
        """Do not offer file authentication while the recipient is unavailable."""
        for reason in ('psk', 'masking'):
            with patch.object(EphemeralMsgLogMixin, 'contact_waiting_for_receiver_psk',
                              return_value=reason == 'psk'), \
                    patch.object(TrafficMaskingMixin, 'traffic_masking_allows_write_to_recipient',
                                 return_value=reason != 'masking'):
                self.window._queue_selected_file(self.alice.address, '/selected/file')
        self.backend.send_file.assert_not_called()


if __name__ == '__main__':
    unittest.main()
