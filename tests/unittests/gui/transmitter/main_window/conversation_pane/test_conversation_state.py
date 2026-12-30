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
from datetime import datetime
from typing import cast
from unittest.mock import Mock
from uuid import UUID

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSignalBlocker, Qt
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication, QListWidgetItem

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.entities.group_id import GroupID
from src.common.statics import FieldLength, KexStatus
from src.common.types_custom import BytesMessageID
from src.database.db_scheduled_messages import ScheduledMessage
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import SelectProfileDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from src.gui.transmitter.main_window.conversation_pane.scheduled_messages import SchedulePopover, ScheduledMessagesView
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, PSK_IMPORT_PENDING_PLACEHOLDER, SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestConversationState(unittest.TestCase):
    """Check actual composer/transcript readiness as recipient and embedded workflow state changes."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for focus changes, pending layout and modeless workflows."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a real conversation with isolated backend operations and distinct contacts."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.contacts = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        self.contacts.update({self.alice.address: self.alice, self.bob.address: self.bob})
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, load_message_log_automatically=False,
                                     message_text_contrast=50)
        self.backend.list_contacts.return_value = []
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.window._backend = self.backend
        self.alice_uid = self.window.message_history_uid(self.alice.address)
        self.bob_uid   = self.window.message_history_uid(self.bob.address)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Drain transcript layout while its viewport exists before deleting the window."""
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select(self, address: str, *, ready: bool = False) -> None:
        """Bind one actual model row to the selected account without queueing unrelated backend selection."""
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.clear()
            row = QListWidgetItem('Same row label')
            row.setData(Qt.ItemDataRole.UserRole, address)
            self.window.contacts_widget.addItem(row)
            self.window.contacts_widget.setCurrentItem(row)
        self.window.set_selected_recipient(address, ready=ready)
        self.window.update_conversation_state()

    def show_draft(self) -> None:
        """Select the GUI-only workflow row and synchronize its real controls."""
        self.select(ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.app.processEvents()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Selection state and recipient controls                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_and_pre_backend_states_keep_outbound_controls_unavailable(self) -> None:
        """A constructed window or selected row without a backend cannot claim delivery readiness."""
        self.window.update_conversation_state()
        self.assertEqual(self.window.conversation_title.text(), 'No contact selected')
        self.assertEqual(self.window.message_input.placeholderText(), 'Select contact first')
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertFalse(self.window.send_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())
        self.assertEqual(self.window.message_view.textInteractionFlags(), Qt.TextInteractionFlag.NoTextInteraction)
        self.assertTrue(self.window.message_view.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
        self.window._backend = None
        self.select(self.alice.address)
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertFalse(self.window.send_button.isEnabled())
        self.assertEqual(self.window.message_view.focusPolicy(), Qt.FocusPolicy.StrongFocus)

    def test_editable_draft_requires_backend_selection_before_outbound_actions(self) -> None:
        """Allow drafting for Alice while keeping delivery unavailable until backend selection completes."""
        self.select(self.alice.address)
        self.assertTrue(self.window.message_input.isEnabled())
        self.assertFalse(self.window.send_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())
        self.window.message_input.setPlainText('Draft Alice')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.set_selected_contact_ready(True)
        self.window.update_conversation_state()
        self.assertTrue(self.window.send_button.isEnabled())
        self.assertTrue(self.window.file_button.isEnabled())
        self.assertEqual(self.window.message_input.toPlainText(), 'Draft Alice')
        self.assertEqual(self.window.message_input.focusPolicy(), Qt.FocusPolicy.StrongFocus)
        self.select(self.bob.address)
        self.assertFalse(self.window._selected_contact_ready)
        self.assertFalse(self.window.send_button.isEnabled())
        self.backend.send_message.assert_not_called()
        self.backend.send_file.assert_not_called()

    def test_blocked_contact_clears_draft_and_disables_composer_until_confirmed_unblocked(self) -> None:
        """Give blocking priority over readiness and pending Receiver PSK import."""
        pending = contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PSK_NO_RX_PSK))
        for contact in (self.alice, pending):
            for ready in (False, True):
                with self.subTest(address=contact.address, ready=ready):
                    self.contacts[contact.address] = contact
                    self.select(contact.address, ready=ready)
                    self.window.message_input.setPlainText('Unsaved draft')
                    self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                    blocked = replace(contact, is_blocked=True)
                    self.window.apply_contact_display(blocked)

                    self.assertEqual(self.window.message_input.placeholderText(),
                                     'Contact is currently blocked, no messages can be sent.')
                    self.assertEqual(self.window.message_input.toPlainText(), '')
                    self.assertFalse(self.window.message_input.isEnabled())
                    self.assertFalse(self.window.send_button.isEnabled())
                    self.assertFalse(self.window.file_button.isEnabled())
                    self.assertFalse(self.window.conversation_pane.composer.submit_edit_button.isEnabled())
                    state = self.window._derive_conversation_view_state(self.window)
                    self.assertTrue(state.contact_is_blocked)
                    self.assertFalse(state.recipient_ready)
                    self.backend.send_message.assert_not_called()
                    self.backend.send_file.assert_not_called()

                    self.window.apply_contact_display(contact)
                    self.assertEqual(self.window.message_input.isEnabled(), contact is not pending)
                    self.assertEqual(self.window.message_input.placeholderText(),
                                     PSK_IMPORT_PENDING_PLACEHOLDER if contact is pending else 'Message')
                    self.assertEqual(self.window.send_button.isEnabled(), contact is pending or ready)
                    self.assertEqual(self.window.file_button.isEnabled(), ready and contact is not pending)

    def test_pending_receiver_psk_import_keeps_import_command_available_but_blocks_files(self) -> None:
        """Receiver import readiness, rather than a completed local selection, gates contact delivery."""
        self.contacts[self.bob.address] = contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PSK_NO_RX_PSK))
        self.select(self.bob.address, ready=True)
        self.assertEqual(self.window.message_input.placeholderText(), PSK_IMPORT_PENDING_PLACEHOLDER)
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertTrue(self.window.send_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())
        state = self.window._derive_conversation_view_state(self.window)
        self.assertFalse(state.recipient_ready)
        self.assertTrue(state.psk_import_pending)
        self.contacts[self.bob.address] = contact_display_from_contact(
            create_contact('Bob', kex_status=KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM))
        self.window.update_conversation_state()
        self.assertTrue(self.window.file_button.isEnabled())
        self.assertEqual(self.window.message_input.placeholderText(), 'Message')

    def test_message_edit_controls_track_readiness_and_restore_the_unsent_draft(self) -> None:
        """Show edit actions for sent text, reserving file delivery until editing finishes."""
        self.select(self.alice.address, ready=True)
        message = MessageHistoryDisplay(datetime(2026, 1, 2, 12), 'You', 'Sent text', False,
                                        is_from_user=True, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
        self.window.append_message_history(self.alice.address, message)
        self.window.message_input.setPlainText('Unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)

        self.window.begin_message_edit(message.message_id)

        composer = self.window.conversation_pane.composer
        self.assertTrue(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), 'Sent text')
        self.assertEqual(self.window.message_input.placeholderText(), 'Editing message')
        self.assertTrue(composer.submit_edit_button.isVisible())
        self.assertTrue(composer.submit_edit_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())
        self.window.set_selected_contact_ready(False)
        self.window.update_conversation_state()
        self.assertTrue(self.window.is_editing_message)
        self.assertFalse(composer.submit_edit_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())
        self.window.set_selected_contact_ready(True)
        self.window.update_conversation_state()
        self.assertTrue(composer.submit_edit_button.isEnabled())
        self.window.cancel_message_edit()
        self.window.update_conversation_state()
        self.assertFalse(self.window.is_editing_message)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.assertEqual(self.window.message_input.placeholderText(), 'Message')
        self.assertFalse(composer.submit_edit_button.isVisible())
        self.assertTrue(self.window.file_button.isEnabled())
        self.backend.send_message.assert_not_called()
        self.backend.edit_message.assert_not_called()

    def test_unavailable_composer_cancels_message_edit_before_synchronizing_controls(self) -> None:
        """Cancel editing when masking, hidden composition, or pending PSK import blocks it."""
        for reason in ('masking', 'hidden', 'psk'):
            with self.subTest(reason=reason):
                self.backend.settings.traffic_masking = False

                self.contacts[self.alice.address] = self.alice
                self.select(self.alice.address, ready=True)
                message = MessageHistoryDisplay(datetime(2026, 1, 2, 12), 'You', 'Sent text', False,
                                                is_from_user=True, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
                self.window._message_history_by_uid[self.alice_uid] = [message]
                self.window.message_input.setPlainText('Unsent draft')
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                self.window.begin_message_edit(message.message_id)
                self.assertTrue(self.window.is_editing_message)

                if reason == 'masking':
                    self.backend.settings.traffic_masking = True
                    self.backend.traffic_masking_target_uid = self.bob.address
                    self.backend.traffic_masking_target_name = self.bob.nick
                    self.backend.traffic_masking_allows_recipient.return_value = False
                elif reason == 'hidden':
                    # Let composer synchronization cancel an edit retained across a visibility change.
                    self.window._selected_address = SYSTEM_LOG_ACCOUNT
                else:
                    self.contacts[self.alice.address] = contact_display_from_contact(
                        create_contact(kex_status=KexStatus.PSK_NO_RX_PSK))
                self.window.update_conversation_state()

                self.assertFalse(self.window.is_editing_message)
                self.assertFalse(self.window.conversation_pane.composer.submit_edit_button.isVisible())
                self.assertFalse(self.window.file_button.isEnabled())
                self.assertEqual(self.window.message_input.toPlainText(), '' if reason == 'masking' else 'Unsent draft')
                self.backend.edit_message.assert_not_called()

    def test_empty_group_and_masking_lock_clear_draft_and_explain_block(self) -> None:
        """An empty group or another recipient's masking lock cannot retain a sendable draft."""
        group = GroupDisplay('Empty', GroupID(b'abcd').hr_value, (), True, False)
        cast(dict[str, GroupDisplay], self.window.groups_by_id)[group.group_id] = group
        self.window.message_input.setPlainText('Discard blocked group draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.select(self.window.group_selector(group.group_id), ready=True)
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.assertEqual(self.window.message_input.placeholderText(), 'Add members to this group first')
        self.assertFalse(self.window.send_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())
        self.backend.settings.traffic_masking = True
        self.backend.traffic_masking_target_uid = self.alice.address
        self.backend.traffic_masking_target_name = self.alice.nick
        self.backend.traffic_masking_allows_recipient.return_value = False
        self.window.message_input.setPlainText('Discard wrong recipient draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.select(self.bob.address, ready=True)
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.assertIn('Alice', self.window.message_input.placeholderText())
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertFalse(self.window.send_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())

    def test_selection_saves_scroll_only_for_the_conversation_being_left(self) -> None:
        """Preserve each transcript's own scroll position without overwriting it on readiness updates."""
        self.select(self.alice.address)
        self.window.message_view.setPlainText('\n'.join(f'Line {index}' for index in range(100)))
        self.app.processEvents()
        scrollbar = self.window.message_view.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum() // 2)
        position = scrollbar.value()
        self.assertGreater(position, 0)
        self.window.set_selected_recipient(self.alice.address, ready=True)
        self.assertNotIn(self.alice_uid, self.window._conversation_scroll_by_uid)
        self.window.set_selected_recipient(self.bob.address)
        self.assertEqual(self.window._conversation_scroll_by_uid[self.alice_uid], position)
        self.assertNotIn(self.bob_uid, self.window._conversation_scroll_by_uid)
        self.window._selected_address = self.alice.address
        self.assertEqual(self.window._selected_address, self.alice.address)
        self.window._selected_contact_ready = True
        self.assertTrue(self.window._selected_contact_ready)
        self.assertTrue(self.window.selected_contact_ready)
        self.window._special_window_return_address = self.bob.address
        self.assertEqual(self.window._special_window_return_address, self.bob.address)
        self.assertEqual(self.window.special_window_return_address, self.bob.address)
        self.window.set_special_window_return_target(self.bob.address)
        self.assertEqual(self.window.special_window_return_address, self.bob.address)
        self.window.clear_special_window_return_target()
        self.assertIsNone(self.window.special_window_return_address)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Embedded workflow view transitions                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_address_and_profile_drafts_hide_composer_and_show_only_their_header_actions(self) -> None:
        """Select an actual embedded account form, then replace it with the profile picker."""
        address_form = AddContactDialog(self.window)
        self.window._add_contact_dialog = address_form
        self.show_draft()
        pane = self.window.conversation_pane
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), address_form)
        self.assertTrue(pane.composer.isHidden())
        self.assertTrue(pane.add_contact_cancel_button.isVisible())
        self.assertTrue(pane.add_contact_help_button.isVisible())
        self.assertFalse(pane.add_contact_ok_button.isEnabled())
        self.assertTrue(pane.group_submit_button.isHidden())
        self.window._add_contact_dialog = None
        profile_form = SelectProfileDialog(self.window, [])
        self.window._profile_selection_dialog = profile_form
        self.show_draft()
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), profile_form)
        self.assertEqual(self.window.conversation_title.text(), 'Select Profile For New Contact')
        self.assertTrue(pane.add_contact_cancel_button.isVisible())
        self.assertTrue(pane.add_contact_ok_button.isVisible())
        self.assertFalse(pane.add_contact_ok_button.isEnabled())

    def test_contact_settings_and_schedule_replace_transcript_and_restore_composer(self) -> None:
        """Keep the composer hidden in contact-specific views and restore it on return."""
        self.select(self.alice.address, ready=True)
        self.window.open_contact_details()
        pane = self.window.conversation_pane
        self.assertIsNotNone(self.window.active_contact_settings_card)
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), self.window.active_contact_settings_card)
        self.assertTrue(pane.composer.isHidden())
        self.assertFalse(self.window.message_input.isEnabled())
        self.window.close_contact_settings_card()
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), pane.messages)
        self.assertTrue(pane.composer.isVisible())
        self.assertTrue(self.window.message_input.isEnabled())

        self.backend.settings.auth_view_scheduled_messages = False
        self.backend.scheduled_window.return_value = self.bob_uid
        self.backend.has_scheduled_messages.return_value = True
        self.backend.scheduled_messages_for.return_value = (
            ScheduledMessage(UUID(int=1), 1_900_000_000, nick_to_profile_pub_key('Main'), self.bob_uid, 'Scheduled draft'),
        )
        bob = contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU))
        self.contacts[bob.address] = bob
        self.select(bob.address, ready=True)
        self.window.render_selected_contact(bob)
        self.window.message_input.setPlainText('Unsent draft')
        self.app.processEvents()
        self.assertTrue(pane.header.verification_button.isVisible())
        self.assertTrue(pane.header.traffic_masking_button.isVisible())

        menu_right      = pane.header.conversation_menu_button.geometry().right()
        composer_bottom = pane.message_input.mapTo(pane, pane.message_input.rect().bottomLeft()).y()

        pane.composer.scheduled_button.click()
        self.app.processEvents()
        scheduled = pane.conversation_stack.currentWidget()
        self.assertIsNot(scheduled, pane.messages)
        assert isinstance(scheduled, ScheduledMessagesView)
        self.assertEqual(pane.header.scheduled_title.text(), 'Scheduled messages - Bob')
        self.assertTrue(pane.header.scheduled_back_button.isVisible())
        self.assertEqual(pane.header.scheduled_back_button.geometry().right(), menu_right)
        self.assertTrue(pane.header.conversation_menu_button.isHidden())
        self.assertTrue(pane.header.verification_button.isHidden())
        self.assertTrue(pane.header.traffic_masking_button.isHidden())
        self.assertTrue(pane.composer.isHidden())
        self.assertEqual(scheduled.mapTo(pane, scheduled.rect().bottomLeft()).y(), composer_bottom)

        self.window.render_selected_contact(bob)
        self.assertTrue(pane.header.verification_button.isHidden())

        scheduled.bubbles.reschedule_requested.emit(UUID(int=1))
        popover = self.window.findChild(SchedulePopover)
        assert popover is not None
        title   = pane.header.scheduled_title
        title_x = title.fontMetrics().horizontalAdvance('Scheduled') // 2
        tip     = popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0))
        self.assertEqual(tip, title.mapToGlobal(QPoint(title_x, title.height())))
        self.assertLess(popover._arrow_tip_x, popover.width() // 2)

        pane.header.scheduled_back_button.click()
        self.assertIs(pane.conversation_stack.currentWidget(), pane.messages)
        self.assertTrue(pane.header.conversation_menu_button.isVisible())
        self.assertTrue(pane.header.verification_button.isVisible())
        self.assertTrue(pane.header.traffic_masking_button.isVisible())
        self.assertTrue(pane.composer.isVisible())
        self.assertEqual(pane.message_input.toPlainText(), 'Unsent draft')

    def test_group_draft_uses_group_actions_and_returns_to_transcript_when_selected_elsewhere(self) -> None:
        """Only the selected group draft owns header actions and the embedded surface."""
        group_form = CreateGroupDialog(self.window, cast(TransmitterBackend, self.backend))
        self.window._group_dialog = group_form
        self.show_draft()
        pane = self.window.conversation_pane
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), group_form)
        self.assertTrue(pane.group_cancel_button.isVisible())
        self.assertTrue(pane.group_submit_button.isVisible())
        self.assertTrue(pane.add_contact_ok_button.isHidden())
        self.select(self.alice.address, ready=True)
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), pane.messages)
        self.assertTrue(pane.group_submit_button.isHidden())
        self.assertTrue(pane.composer.isVisible())

    def test_psk_disclaimer_and_setup_replace_the_selected_draft(self) -> None:
        """Switch the real PSK screens without exposing the ordinary conversation composer."""
        disclaimer = PSKDisclaimerDialog(self.window)
        self.window._key_exchange_dialog = disclaimer
        self.show_draft()
        pane = self.window.conversation_pane
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), disclaimer)
        self.assertTrue(pane.psk_disclaimer_proceed_button.isVisible())
        self.assertTrue(pane.psk_disclaimer_go_back_button.isVisible())
        self.assertTrue(pane.add_contact_cancel_button.isHidden())
        setup = PSKKeyExchangeDialog(self.window, cast(TransmitterBackend, self.backend), self.alice.address, self.alice.nick)
        self.window._key_exchange_dialog = setup
        self.show_draft()
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), setup)
        self.assertTrue(pane.psk_disclaimer_proceed_button.isHidden())
        self.assertTrue(pane.add_contact_cancel_button.isVisible())
        self.assertTrue(pane.add_contact_ok_button.isHidden())
        self.assertTrue(pane.composer.isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Special windows and native focus                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_system_log_restores_return_focus_and_disables_chat_controls(self) -> None:
        """The remembered conversation enables Return and its shortcuts only while the log is visible."""
        self.select(self.alice.address, ready=True)
        self.window.remember_special_window_return_target()
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.setCurrentRow(-1)
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.update_conversation_state()
        self.app.processEvents()
        pane = self.window.conversation_pane
        self.assertTrue(pane.return_button.isVisible())
        self.assertTrue(pane.return_button.isEnabled())
        self.assertTrue(pane.return_button.hasFocus())
        self.assertTrue(all(shortcut.isEnabled() for shortcut in self.window.return_shortcuts))
        self.assertTrue(pane.composer.isHidden())
        self.window.clear_special_window_return_target()
        self.window.update_conversation_state()
        self.window.focus_special_window_return_button()
        self.window._restore_special_window_return_focus()
        self.assertFalse(pane.return_button.isEnabled())
        self.assertTrue(all(not shortcut.isEnabled() for shortcut in self.window.return_shortcuts))

    def test_losing_interactivity_releases_input_and_transcript_focus(self) -> None:
        """Noninteractive controls must not keep keyboard focus or selectable transcript text."""
        self.select(self.alice.address, ready=True)
        self.window.message_input.setFocus()
        self.app.processEvents()
        self.assertTrue(self.window.message_input.hasFocus())
        self.window._set_message_input_interactive(self.window, False)
        self.assertFalse(self.window.message_input.hasFocus())
        self.window.message_view.setFocus()
        self.app.processEvents()
        self.assertTrue(self.window.message_view.hasFocus())
        self.window._set_messages_interactive(self.window, False)
        self.assertFalse(self.window.message_view.hasFocus())
        self.assertEqual(self.window.message_view.textInteractionFlags(), Qt.TextInteractionFlag.NoTextInteraction)


if __name__ == '__main__':
    unittest.main()
