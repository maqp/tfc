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

from dataclasses import asdict, replace
from datetime import datetime
from typing import Callable, cast, Optional as O
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QDate, QEvent, QPoint, QTimeZone, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_logs import LogAccessDisplay, MessageHistoryDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.entities.group_id import GroupID
from src.common.entities.profile import ProfileScheduleRow
from src.common.exceptions import ValidationError
from src.common.statics import FileReceptionMode, CryptoVarLength, KexStatus, KexMethod, PublicKeyEncoding
from src.common.utils.encoding import encode_bound_public_key
from src.database.rekeying import RekeyingError
from src.gui.common.message_history_popover import MessageHistoryNotFoundPopover
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_MUTED
from src.gui.common.widgets.dialogs import AboutPopover, ChangeMasterPasswordPopover
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.conversation_pane.history_date_popover import HistoryDatePopover
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard, KeyExchangeMethodPopover
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_mixin import KeyVerificationMixin
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import MLKEM1024X448KeyExchangeDialog
from src.gui.transmitter.main_window.conversation_pane.command_feedback_popover import CommandFeedbackPopover
from src.gui.transmitter.main_window.conversation_pane.message_composer_actions import ComposerActionsMixin
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.main_window.wipe_confirmation_popover import WipeConfirmationPopover
from src.gui.transmitter.settings.settings_dialog import SettingsDialog
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover, ActionConfirmationPopover
from src.gui.transmitter.shared_ui_infrastructure.shared_popovers import PopoverMixin
from src.gui.transmitter.statics import (
    DOUBLE_SPACE_ACTION_CLEAR_LOG,
    DOUBLE_SPACE_ACTION_DESELECT_CONTACT,
    DOUBLE_SPACE_ACTION_EXIT,
    DOUBLE_SPACE_ACTION_LOCK,
    DOUBLE_SPACE_ACTION_NOTHING,
    SYSTEM_LOG_ACCOUNT,
)
from tests.factories import create_contact, nick_to_profile_pub_key


class TestMessageComposerCommands(unittest.TestCase):
    """Exercise native command owners and exact backend commitments across distinct recipients."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for modeless command authorization and real embedded workflows."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build Alice, Bob, and group snapshots with independent policies."""
        self.alice = contact_display_from_contact(create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU))
        self.bob = contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU))
        self.contacts = {self.alice.address: self.alice, self.bob.address: self.bob}
        self.group = GroupDisplay('Friends', GroupID(b'abcd').hr_value, (self.alice.address,), True, False)
        self.other_group = GroupDisplay('Team', GroupID(b'efgh').hr_value, (self.bob.address,), False, True)
        self.groups = {self.group.group_id: self.group, self.other_group.group_id: self.other_group}
        self.backend = Mock(spec=TransmitterBackend)
        self.settings = Mock(**asdict(GuiDisplaySettings()), traffic_masking=False, message_text_contrast=61,
                             load_message_log_automatically=False, ask_password_for_log_access=False,
                             auth_contact_message_logging=False, auth_contact_file_reception=False,
                             auth_contact_message_preview=False,
                             auth_copy_contact_address=False, auth_block_contact=False,
                             auth_contact_notifications=False, auth_contact_nickname=False, auth_start_key_exchange=False,
                             auth_remove_contact=False, auth_remove_logs=False, auth_group_name=False,
                             auth_group_members=False, auth_remove_group=False, auth_wipe=False, auth_send_message=False)
        self.backend.settings = self.settings
        self.backend.list_profiles.return_value = []
        self.backend.list_contacts.side_effect = lambda: list(self.contacts.values())
        self.backend.list_groups.side_effect = lambda: list(self.groups.values())
        self.backend.select_contact.side_effect = lambda address, **_kwargs: self.contacts[address]
        self.backend.select_group.side_effect = lambda group_id, **_kwargs: self.groups[group_id]
        self.backend.authenticate_master_password.return_value = True
        self.backend.change_contact_setting.side_effect = self.change_setting
        self.backend.change_contact_nick.side_effect = self.rename_contact
        self.backend.change_group_name.side_effect = self.rename_group
        self.backend.remove_contact.side_effect = self.remove_contact
        self.backend.remove_group.side_effect = self.remove_group
        self.backend.remove_message_log.return_value = 'Logs removed'
        self.backend.cancel_file_transfer.return_value = 'File canceled'
        self.backend.cancel_message_transfer.return_value = 'Message canceled'
        self.backend.onion_service = Mock(onion_addr_user=create_contact('Local').onion_address)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.timestamp = datetime(2026, 1, 2, 12)
        self.row = MessageHistoryDisplay(self.timestamp, 'Alice', 'Alice stored message', False)
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'Loaded', (self.row,))
        self.backend.send_message.return_value = MessageHistoryDisplay(self.timestamp, 'Me', 'whisper text', True, is_from_user=True)
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.window.set_backend(self.backend)
        self.alice_uid = self.window.message_history_uid(self.alice.address)
        self.bob_uid   = self.window.message_history_uid(self.bob.address)
        self.app.processEvents()
        self.select(self.alice.address)

    def tearDown(self) -> None:
        """Dismiss every owned command surface before releasing its actual window."""
        self.window.dismiss_action_authentication_for_owner(self.window)
        self.window.close_contact_settings_card()
        self.window.clear_embedded_add_contact_form(remove_placeholder=True)
        self.window.clear_embedded_group_form(remove_placeholder=True)
        self.window.clear_embedded_key_exchange(remove_add_placeholder=True)
        for popover in (self.window._wipe_confirmation_popover, self.window._change_master_password_popover,
                        self.window._command_feedback_popover, self.window._message_history_notice_popover):
            if popover is not None:
                popover.reject()
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select(self, address: str) -> None:
        """Select the native recipient row and let its real owner bind backend identity."""
        self.assertTrue(self.window.select_contact_address(address))
        self.app.processEvents()

    def command(self, text: str) -> None:
        """Submit a draft through the public composer-command dispatcher."""
        self.window.message_input.setPlainText(text)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.process_composer_command(text)

    def authentication(self) -> ActionAuthenticationPopover:
        """Require the real current authorization surface before submitting credentials."""
        self.assertIsNotNone(self.window._action_authentication_popover)
        return cast(ActionAuthenticationPopover, self.window._action_authentication_popover)

    def authorize(self, password: str = '') -> None:
        """Submit native credentials without trimming or synthesizing acceptance."""
        prompt = self.authentication()
        prompt.password_input.setText(password)
        prompt.authenticate_button.click()

    def confirmation(self) -> ActionConfirmationPopover:
        """Require a native two-button confirmation before destructive or plaintext operations."""
        self.assertIsNotNone(self.window._action_confirmation_popover)
        return cast(ActionConfirmationPopover, self.window._action_confirmation_popover)

    def editor(self) -> ContactSettingsCard:
        """Open the actual selected contact's modeless editor."""
        self.window.open_contact_details()
        return cast(ContactSettingsCard, self.window._contact_settings_card)

    def change_setting(self, command: str, enabled: bool, apply_all: bool, address: O[str]) -> list[ContactDisplay]:
        """Model backend-confirmed per-contact changes while keeping unrelated values distinct."""
        field = {'logging': 'log_messages', 'store': 'file_reception', 'notify': 'notifications'}[command]
        keys = list(self.contacts) if apply_all else [cast(str, address)]
        for key in keys:
            self.contacts[key] = replace(self.contacts[key], **{field: enabled})
        return [self.contacts[key] for key in keys]

    def rename_contact(self, address: str, nick: str) -> ContactDisplay:
        """Return the updated contact published by a successful rename."""
        self.contacts[address] = replace(self.contacts[address], nick=nick)
        return self.contacts[address]

    def rename_group(self, group_id: str, name: str) -> GroupDisplay:
        """Return the exact group published by a successful name change."""
        self.groups[group_id] = replace(self.groups[group_id], name=name)
        return self.groups[group_id]

    def remove_contact(self, address: str) -> str:
        """Model authoritative deletion of only the supplied contact account."""
        del self.contacts[address]
        return 'Contact removed'

    def remove_group(self, group_id: str) -> str:
        """Model authoritative deletion of only the supplied group ID."""
        del self.groups[group_id]
        return 'Group removed'

    def public_key(self) -> MLKEM1024X448PublicKeyDisplay:
        """Build hybrid keys for Alice and the local account."""
        user = self.backend.onion_service.onion_addr_user
        key = (bytes(range(256)) * 7)[:CryptoVarLength.HYBRID_PUBLIC_KEY]
        encoded = encode_bound_public_key(key, bytes(PublicKeyEncoding.BASE32), self.alice.address, user)
        return MLKEM1024X448PublicKeyDisplay('Alice', user, self.alice.address, encoded)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_noop_feedback_uses_the_exact_recipient_scope_and_retains_only_its_current_owner(self) -> None:
        """An unchanged setting does not prompt or write, and its title-anchored feedback replaces safely."""
        enabled = self.alice.log_messages
        self.command(f'/logging {"on" if enabled else "off"}')
        old = cast(CommandFeedbackPopover, self.window._command_feedback_popover)
        self.assertIn('Alice', self.window.status_text)
        self.assertIsNone(self.window._action_authentication_popover)
        self.backend.change_contact_setting.assert_not_called()
        self.command(f'/logging {"on" if enabled else "off"}')
        current = self.window._command_feedback_popover
        self.window._clear_command_feedback_popover(old)
        self.assertIs(self.window._command_feedback_popover, current)
        cast(CommandFeedbackPopover, current).dismiss()
        self.assertIsNone(self.window._command_feedback_popover)
        self.assertEqual(self.window._contact_setting_scope('store', True, None), 'all contacts')
        self.assertEqual(self.window._contact_setting_scope('notify', True, None), 'all contacts and groups')
        self.assertEqual(self.window._contact_setting_scope('notify', False, 'unknown'), 'the selected contact')
        self.assertEqual(self.window._contact_setting_status('store', FileReceptionMode.REJECT_AUTOMATICALLY, False, 'unknown'),
                         'File reception set to “Reject automatically” for selected contact')

    def test_wipe_authentication_and_confirmation_are_hamburger_anchored_and_cancel_safe(self) -> None:
        """Wipe is never queued by merely opening or canceling either permitted authorization surface."""
        self.command('/wipe')
        old = cast(WipeConfirmationPopover, self.window._wipe_confirmation_popover)
        tip = self.window.mapFromGlobal(self.window.main_menu_button.mapToGlobal(
            QPoint(self.window.main_menu_button.width() // 2, self.window.main_menu_button.height())))
        self.assertEqual(old.x() + old._arrow_tip_x, tip.x())
        self.assertEqual(old.y(), tip.y() + 2)
        self.window.request_wipe()
        self.assertIs(self.window._wipe_confirmation_popover, old)
        old.cancel_button.click()
        self.backend.request_wipe.assert_not_called()
        self.assertEqual(self.window.status_text, 'Wipe command aborted.')
        self.command('/wipe')
        current = self.window._wipe_confirmation_popover
        self.window._clear_wipe_confirmation_popover(old)
        self.assertIs(self.window._wipe_confirmation_popover, current)
        cast(WipeConfirmationPopover, current).reject()
        self.settings.auth_wipe = True
        self.command('/wipe')
        prompt = self.authentication()
        self.assertEqual(prompt.ARROW_EDGE, 'top')
        self.assertEqual(prompt.arrow_alignment, 'right')
        prompt.reject()
        self.assertEqual(self.window.status_text, 'Wipe authentication canceled.')
        self.backend.request_wipe.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_recipient_resolution_detects_ambiguous_names_prefixes_and_missing_visible_rows(self) -> None:
        """Select a recipient only for a unique name, account, group, or exact five-character contact prefix."""
        for selector in ('Alice', self.alice.address, self.alice.address[:5]):
            self.assertEqual(self.window._resolve_msg_recipient(selector), self.alice.address)
        for selector in ('Friends', self.group.group_id):
            self.assertEqual(self.window._resolve_msg_recipient(selector), self.window.group_selector(self.group.group_id))
        self.assertIsNone(self.window._resolve_msg_recipient('missing'))
        self.assertIn('Unknown recipient', self.window.status_text)
        cached = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        cached[self.bob.address] = replace(self.bob, nick='Alice')
        self.assertIsNone(self.window._resolve_msg_recipient('Alice'))
        self.assertIn('ambiguous', self.window.status_text)
        cached[self.bob.address] = replace(self.bob, address=self.alice.address[:5] + self.bob.address[5:])
        self.assertIsNone(self.window._resolve_msg_recipient(self.alice.address[:5]))
        self.assertIn('multiple contacts', self.window.status_text)
        self.assertFalse(self.window._process_msg_command(''))
        self.assertFalse(self.window._process_msg_command('missing'))
        self.assertFalse(self.window.select_contact_address('not visible'))
        self.command('/msg Friends')
        self.assertEqual(self.window.selected_address, self.window.group_selector(self.group.group_id))
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.command('/msg missing')
        self.assertEqual(self.window.message_input.toPlainText(), '/msg missing')
        self.window.select_contact_address(SYSTEM_LOG_ACCOUNT)
        self.assertEqual(self.window.selected_address, SYSTEM_LOG_ACCOUNT)

    def test_adjacent_navigation_wraps_native_rows_and_empty_lists_have_no_recipient(self) -> None:
        """Keyboard navigation chooses contacts and groups without treating drafts or System Log as recipients."""
        self.window.contacts_widget.setCurrentRow(-1)
        self.window._select_adjacent_contact(1)
        self.assertEqual(self.window.contacts_widget.currentRow(), 0)
        self.window._select_adjacent_contact(-1)
        self.assertEqual(self.window.contacts_widget.currentRow(), self.window.contacts_widget.count() - 1)
        self.window.contacts_widget.setCurrentRow(-1)
        self.window._select_adjacent_contact(-1)
        self.assertEqual(self.window.contacts_widget.currentRow(), self.window.contacts_widget.count() - 1)
        self.window.contacts_widget.clear()
        self.window._select_adjacent_contact(1)
        self.assertIsNone(self.window.selected_address)

    def test_double_space_actions_keep_noop_draft_clear_and_lock_distinct(self) -> None:
        """Configured actions do not inherit another action's backend or shutdown effects."""
        self.window.message_input.setPlainText('draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.set_display_settings(replace(GuiDisplaySettings(), double_space_action=DOUBLE_SPACE_ACTION_NOTHING))
        self.window.process_double_space_action()
        self.assertEqual(self.window.message_input.toPlainText(), 'draft')
        self.window.set_display_settings(replace(GuiDisplaySettings(), double_space_action=DOUBLE_SPACE_ACTION_DESELECT_CONTACT))
        self.window.process_double_space_action()
        self.backend.clear_conversation.assert_called_once_with()
        self.select(self.alice.address)
        self.window.set_display_settings(replace(GuiDisplaySettings(), double_space_action=DOUBLE_SPACE_ACTION_CLEAR_LOG))
        self.window.process_double_space_action()
        self.backend.reset_conversation.assert_called_once_with(self.alice.address)
        locked = QSignalSpy(self.window.lock_requested)
        self.window.set_display_settings(replace(GuiDisplaySettings(), double_space_action=DOUBLE_SPACE_ACTION_LOCK))
        self.window.process_double_space_action()
        self.assertEqual(locked.count(), 1)
        self.assertEqual(self.window.message_input.toPlainText(), '')
        self.window.set_display_settings(replace(GuiDisplaySettings(), double_space_action=DOUBLE_SPACE_ACTION_EXIT))
        self.window.process_double_space_action()
        self.backend.request_exit.assert_called_once_with()

    def test_retired_double_space_action_preserves_the_draft_and_recipient(self) -> None:
        """A persisted action unknown to this version cannot trigger a destructive fallback."""
        self.window.set_display_settings(replace(GuiDisplaySettings(), double_space_action='retired'))
        self.window.message_input.setPlainText('draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.process_double_space_action()
        self.assertEqual(self.window.message_input.toPlainText(), 'draft')
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.backend.request_exit.assert_not_called()
        self.backend.clear_conversation.assert_not_called()

    def test_navigation_skips_the_uncommitted_contact_draft_row(self) -> None:
        """An unfinished account form is never selected as the next messaging recipient."""
        self.window.open_add_contact_dialog()
        form = self.window.active_add_contact_dialog
        self.assertTrue(any(self.window.is_add_contact_placeholder_address(
                            str(self.window.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole)))
                            for row in range(self.window.contacts_widget.count())))
        self.window._select_adjacent_contact(1)
        self.assertFalse(self.window.is_special_window_address(self.window.selected_address))
        self.assertIs(self.window.active_add_contact_dialog, form)

    def test_operations_without_backend_or_completion_callbacks_preserve_the_draft(self) -> None:
        """Default callback omission is safe when the operation's backend has detached."""
        self.window._backend = None
        success = Mock()
        self.window.message_input.setPlainText('draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window._start_new_key_exchange_for_address(self.alice.address, KexMethod.PSK)
        self.window._remove_logs_for_selector(self.alice.address)
        self.window._remove_contact_for_address(self.alice.address)
        self.window._authenticate_log_access(success)
        success.assert_not_called()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertEqual(self.window.message_input.toPlainText(), 'draft')
        self.backend.remove_contact.assert_not_called()
        self.backend.remove_message_log.assert_not_called()

    def test_psk_restart_without_callbacks_uses_the_backend_contact_identity(self) -> None:
        """A direct replacement request opens native PSK setup without requiring editor callbacks."""
        self.backend.start_new_psk_key_exchange.return_value = self.bob
        self.window._start_new_key_exchange_for_address(self.bob.address, KexMethod.PSK)
        self.backend.start_new_psk_key_exchange.assert_called_once_with(self.bob.address)
        self.assertIsInstance(self.window.active_key_exchange_dialog, PSKKeyExchangeDialog)
        self.window.clear_embedded_key_exchange()
        self.backend.start_new_psk_key_exchange.side_effect = OSError('Replacement unavailable')
        self.window._start_new_key_exchange_for_address(self.bob.address, KexMethod.PSK)
        self.assertEqual(self.window.status_text, 'Replacement unavailable')
        self.assertIsNone(self.window.active_key_exchange_dialog)

    def test_removal_failures_without_callbacks_preserve_the_contact_and_history(self) -> None:
        """Rejected direct operations retain the recipient and its cached messages for retry."""
        self.window.store_message_history(self.alice.address, [self.row])
        self.backend.remove_message_log.side_effect = OSError('Logs unavailable')
        self.window._remove_logs_for_selector(self.alice.address, confirm=False)
        self.assertEqual(self.window.status_text, 'Logs unavailable')
        self.assertTrue(self.window.has_stored_message_history(self.alice.address))
        self.backend.remove_contact.side_effect = OSError('Contact unavailable')
        self.window._remove_contact_for_address(self.alice.address, confirm=False)
        self.assertEqual(self.window.status_text, 'Contact unavailable')
        self.assertIn(self.alice.address, self.contacts)
        self.assertEqual(self.window.selected_address, self.alice.address)

    def test_native_removal_cancellation_without_callbacks_performs_no_write(self) -> None:
        """A canceled confirmation works independently of a contact-settings editor's completion callback."""
        for remove in (self.window._remove_logs_for_selector, self.window._remove_contact_for_address):
            with patch('src.gui.transmitter.main_window.conversation_pane.message_composer_commands.show_modeless_question') as question:
                remove(self.alice.address)
                question.call_args.args[4]()
        self.backend.remove_contact.assert_not_called()
        self.backend.remove_message_log.assert_not_called()
        self.assertEqual(self.window.selected_address, self.alice.address)

    def test_log_removal_for_a_background_or_absent_conversation_preserves_visible_history(self) -> None:
        """Deleting another recipient's logs cannot redraw the selected recipient's transcript."""
        self.window.store_message_history(self.alice.address, [self.row])
        self.window.store_message_history(self.bob.address, [self.row])
        self.window._remove_logs_for_selector(self.bob.address, confirm=False)
        self.assertFalse(self.window.has_stored_message_history(self.bob.address))
        self.assertTrue(self.window.has_stored_message_history(self.alice.address))
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.window._remove_logs_for_selector('unknown recipient', confirm=False)
        self.assertTrue(self.window.has_stored_message_history(self.alice.address))
        self.assertEqual(self.backend.remove_message_log.call_args_list,
                         [call(self.bob.address), call('unknown recipient')])

    def test_failed_authenticated_renames_preserve_the_draft_for_contact_and_group(self) -> None:
        """Authentication does not discard the command text when Source rejects the captured rename."""
        self.window.message_input.setPlainText('draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.backend.change_contact_nick.side_effect = OSError('Contact rename unavailable')
        self.window._finish_contact_nick_command(self.alice.address, 'New contact')
        self.assertEqual(self.window.message_input.toPlainText(), 'draft')
        self.assertEqual(self.window.status_text, 'Contact rename unavailable')
        selector = self.window.group_selector(self.group.group_id)
        self.select(selector)
        self.window.message_input.setPlainText('group draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.backend.change_group_name.side_effect = OSError('Group rename unavailable')
        self.window._finish_group_nick_command(selector, 'New group')
        self.assertEqual(self.window.message_input.toPlainText(), 'group draft')
        self.assertEqual(self.window.status_text, 'Group rename unavailable')

    def test_missing_group_history_target_has_a_neutral_name(self) -> None:
        """A group removed before history feedback is displayed cannot inherit another group's name."""
        self.assertEqual(self.window._message_history_target_name(self.window.group_selector('missing')),
                         'selected conversation')

    def test_unknown_application_commands_and_native_about_add_settings_and_system_views(self) -> None:
        """Public routing opens its actual owner surfaces while leaving unsupported commands visible."""
        self.command('/')
        self.assertIn('not implemented', self.window.status_text)
        self.command('  /unknown  ')
        self.assertIn('/unknown', self.window.status_text)
        self.command('/about')
        self.assertIsNotNone(self.window._about_popover)
        notices = [label for label in cast(AboutPopover, self.window._about_popover).findChildren(QLabel)
                   if label.property('role') == 'aboutSecurityNotice']
        self.assertEqual(len(notices), 1)
        self.assertIn('does NOT provide endpoint security', notices[0].text())
        self.assertIn('color:', notices[0].styleSheet())
        self.command('/add')
        self.assertIsNotNone(self.window.active_add_contact_dialog)
        self.window.cancel_add_contact_from_header()
        self.backend.list_system_settings.return_value = []
        self.command('/settings')
        self.assertIsNotNone(self.window._settings_dialog)
        cast(SettingsDialog, self.window._settings_dialog).reject()
        self.command('/cmd')
        self.assertEqual(self.window.selected_address, SYSTEM_LOG_ACCOUNT)
        with patch.object(ComposerActionsMixin, 'send_file') as file:
            self.command('/file')
            file.assert_called_once_with()
        with patch.object(PopoverMixin, 'open_onion_service') as onion:
            self.command('/connect')
            onion.assert_called_once_with()
        with patch.object(PopoverMixin, 'request_new_local_key') as key:
            self.command('/localkey')
            key.assert_called_once_with(from_composer=True)
        with patch.object(KeyVerificationMixin, 'open_key_verification') as verification:
            self.command('/verify')
            verification.assert_called_once_with()
        self.window._backend = None
        self.command('/localkey')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_invalid_setting_arguments_cannot_commit_backend_changes(self) -> None:
        """Missing values, unsupported scopes and special-window selection remain visible validation failures."""
        for command, expected in (('/logging', 'missing setting value'), ('/store yes', 'Invalid setting value'),
                                  ('/notify on other', "Second parameter can only be 'all'")):
            with self.subTest(command=command):
                self.command(command)
                self.assertIn(expected, self.window.status_text)
        self.select(self.window.group_selector(self.group.group_id))
        self.command('/logging off')
        self.assertEqual(self.window.status_text, 'No contact selected')
        self.window._backend = None
        self.command('/notify on')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.backend.change_contact_setting.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_all_setting_variants_authenticate_exact_values_and_bind_only_the_captured_address(self) -> None:
        """Each protected policy independently blocks every per-contact and bulk setting commitment."""
        fields = (('logging', 'log_messages', 'auth_contact_message_logging'),
                  ('store', 'file_reception', 'auth_contact_file_reception'),
                  ('notify', 'notifications', 'auth_contact_notifications'))
        for command, field, policy in fields:
            setattr(self.settings, policy, True)
            for enabled in (True, False):
                for apply_all in (False, True):
                    with self.subTest(command=command, enabled=enabled, apply_all=apply_all):
                        if command == 'store':
                            expected = FileReceptionMode.ACCEPT_AUTOMATICALLY if enabled else FileReceptionMode.REJECT_AUTOMATICALLY
                            previous = FileReceptionMode.ACCEPT_MANUALLY
                        else:
                            expected = enabled
                            previous = not enabled
                        self.contacts[self.alice.address] = replace(self.alice, **{field: previous})
                        self.contacts[self.bob.address] = replace(self.bob, **{field: previous})
                        self.window.refresh_contacts(select_address=self.alice.address)
                        self.backend.change_contact_setting.reset_mock()
                        self.command(f'/{command} {"on" if enabled else "off"}{" all" if apply_all else ""}')
                        prompt = self.authentication()
                        self.assertEqual(prompt.ARROW_EDGE, 'top')
                        self.assertEqual(prompt.arrow_alignment, 'left')
                        self.backend.change_contact_setting.assert_not_called()
                        self.authorize(' exact ')
                        self.backend.change_contact_setting.assert_called_once_with(command, expected, apply_all,
                                                                                    None if apply_all else self.alice.address)
                        self.assertEqual(self.window.message_input.toPlainText(), '')
            setattr(self.settings, policy, False)
        self.assertEqual(self.backend.authenticate_master_password.call_count, 12)
        self.assertEqual(self.backend.authenticate_master_password.call_args, call(' exact '))

    def test_bulk_setting_previews_distinguish_mixed_empty_on_and_off_without_group_file_reception(self) -> None:
        """Bulk scopes retain group notification/logging state and omit groups from file-reception aggregation."""
        contacts = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        groups = cast(dict[str, GroupDisplay], self.window.groups_by_id)
        contacts.clear()
        groups.clear()
        self.assertEqual(self.window._contact_setting_change_preview('notify', True, True, None).previous, 'No recipients')
        self.assertFalse(self.window._contact_setting_already_has_state('notify', True, True, None))
        contacts[self.alice.address] = replace(self.alice, notifications=True)
        contacts[self.bob.address] = replace(self.bob, notifications=False)
        self.assertEqual(self.window._contact_setting_change_preview('notify', True, True, None).previous, 'Mixed')
        contacts[self.bob.address] = replace(self.bob, notifications=True)
        self.assertEqual(self.window._contact_setting_change_preview('notify', True, True, None).previous, 'On')
        contacts[self.alice.address] = replace(self.alice, notifications=False)
        contacts[self.bob.address] = replace(self.bob, notifications=False)
        self.assertEqual(self.window._contact_setting_change_preview('notify', True, True, None).previous, 'Off')
        groups[self.group.group_id] = replace(self.group, notifications=True)
        self.assertEqual(self.window._contact_setting_change_preview('notify', True, True, None).previous, 'Mixed')
        preview = self.window._contact_setting_change_preview('store', FileReceptionMode.REJECT_AUTOMATICALLY, True, None)
        self.assertEqual(preview.name, 'File reception (all contacts)')
        self.assertEqual(self.window._contact_setting_change_preview('notify', True, False, 'unknown').previous, 'Off')
        self.window._apply_contact_setting_command('notify', False, True, None)
        self.assertFalse(self.window.groups_by_id[self.group.group_id].notifications)
        self.window._apply_contact_setting_command('logging', False, True, None)
        self.assertFalse(self.window.groups_by_id[self.group.group_id].log_messages)
        self.settings.auth_contact_file_reception = False
        self.command('/store off all')
        self.assertIn('all contacts', self.window.status_text)
        self.backend.change_contact_setting.side_effect = OSError('Setting rejected')
        self.window._apply_contact_setting_command('store', True, True, None)
        self.assertEqual(self.window.status_text, 'Setting rejected')
        self.window._backend = None
        self.window._apply_contact_setting_command('store', True, True, None)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_password_change_without_a_completion_callback_reports_backend_success(self) -> None:
        """Successful direct password changes update their native prompt without an editor callback."""
        self.window.change_transmitter_master_password()
        popover = cast(ChangeMasterPasswordPopover, self.window._change_master_password_popover)
        popover._current_password.setText('current')
        popover._new_password.setText('new')
        popover._confirm_password.setText('new')
        popover._accept_if_valid()
        self.backend.change_transmitter_master_password.assert_called_once()
        self.assertEqual(self.backend.change_transmitter_master_password.call_args.args[:2], ('current', 'new'))
        self.assertEqual(self.window.status_text, 'Master password changed')

    def test_password_change_rekeying_failure_requires_closing_the_session(self) -> None:
        """Keep a failed rekey from reporting success and close the session after its critical warning."""
        self.backend.change_transmitter_master_password.side_effect = RekeyingError('Restart after failed rekeying')
        self.command('/passwd tx')
        popover = cast(ChangeMasterPasswordPopover, self.window._change_master_password_popover)
        popover._current_password.setText('current')
        popover._new_password.setText('new')
        popover._confirm_password.setText('new')
        popover._accept_if_valid()

        self.backend.change_transmitter_master_password.assert_called_once()
        self.assertEqual(popover._status.text(), 'Restart after failed rekeying')
        self.assertIn(TEXT_CAUTION, popover._status.styleSheet())
        self.assertEqual(self.window.message_input.toPlainText(), '/passwd tx')
        self.assertNotEqual(self.window.status_text, 'Master password changed')

        error_boxes = self.window.findChildren(QMessageBox)
        self.assertEqual(len(error_boxes), 1)
        error_box = error_boxes[0]
        self.assertEqual(error_box.icon(), QMessageBox.Icon.Critical)
        self.assertEqual(error_box.windowTitle(), 'Restart required')
        self.assertEqual(error_box.text(), 'Restart after failed rekeying')
        self.assertEqual(error_box.standardButtons(), QMessageBox.StandardButton.Close)
        self.assertTrue(error_box.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose))
        self.assertTrue(error_box.isVisible())
        self.assertTrue(self.window.isVisible())

        error_box.button(QMessageBox.StandardButton.Close).click()
        self.assertFalse(self.window.isVisible())

    def test_password_change_keeps_exact_credentials_progress_and_failure_in_the_owned_popover(self) -> None:
        """Master-password changes preserve whitespace and paint backend progress before reporting success."""
        self.command('/passwd')
        self.assertIn('No target-system', self.window.status_text)
        self.command('/passwd invalid')
        self.assertIn('Invalid target', self.window.status_text)
        self.command('/passwd RX')
        self.backend.queue_receiver_master_password_change.assert_called_once_with()
        self.backend.queue_receiver_master_password_change.side_effect = RuntimeError('Receiver unavailable')
        self.command('/passwd rx')
        self.assertEqual(self.window.status_text, 'Receiver unavailable')
        self.command('/passwd tx')
        popover = cast(ChangeMasterPasswordPopover, self.window._change_master_password_popover)
        self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0)),
                         self.window._main_menu_button.mapToGlobal(QPoint(self.window._main_menu_button.width() // 2,
                                                                         self.window._main_menu_button.height() + 2)))
        self.assertGreater(popover._arrow_tip_x, popover.width() // 2)
        popover._current_password.setText(' current ')
        popover._new_password.setText(' new ')
        popover._confirm_password.setText(' new ')
        self.backend.change_transmitter_master_password.side_effect = RuntimeError('Invalid current password')
        popover._accept_if_valid()
        self.assertEqual(popover._status.text(), 'Invalid current password')
        self.assertIn(TEXT_CAUTION, popover._status.styleSheet())
        self.assertIs(self.window._change_master_password_popover, popover)
        def change(current_password: str, new: str, progress: Callable[[str], None]) -> None:
            """Verify native progress is visible before the backend operation returns."""
            self.assertEqual((current_password, new), (' current ', ' new '))
            progress('Re-keying DB 2/8')
            self.assertEqual(popover._status.text(), 'Re-keying DB 2/8')
            self.assertIn(TEXT_MUTED, popover._status.styleSheet())
        self.backend.change_transmitter_master_password.side_effect = change
        popover._accept_if_valid()
        self.assertEqual(popover._status.text(), 'Master password successfully changed.')
        self.assertEqual(self.window.status_text, 'Master password changed')
        self.window.change_transmitter_master_password()
        self.assertIsNone(self.window._change_master_password_popover)
        self.window.change_transmitter_master_password()
        current = self.window._change_master_password_popover
        self.window.clear_change_master_password_popover(popover)
        self.assertIs(self.window._change_master_password_popover, current)
        cast(ChangeMasterPasswordPopover, current).reject()
        self.assertEqual(self.window.status_text, 'Master password change canceled')
        self.window._backend = None
        self.command('/passwd tx')
        self.window.change_transmitter_master_password()

    def test_cancel_transfer_exit_and_wipe_failures_preserve_draft_and_do_not_emit_shutdown(self) -> None:
        """Recoverable control failures cannot announce shutdown or erase an uncommitted draft."""
        exited = QSignalSpy(self.window.exit_requested)
        for command, method in (('/cf', self.backend.cancel_file_transfer), ('/cm', self.backend.cancel_message_transfer),
                                 ('/exit', self.backend.request_exit)):
            method.side_effect = OSError('Unavailable')
            self.command(command)
            self.assertEqual(self.window.status_text, 'Unavailable')
            self.assertEqual(self.window.message_input.toPlainText(), command)
        self.settings.auth_wipe = True
        self.backend.request_wipe.side_effect = ValidationError('Wipe rejected')
        self.command('/wipe')
        self.authorize()
        self.assertEqual(self.window.status_text, 'Wipe rejected')
        self.assertEqual(exited.count(), 0)
        self.window._backend = None
        for command in ('/cf', '/exit', '/wipe'):
            self.command(command)
            self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._queue_wipe()

    def test_successful_cancel_and_authenticated_wipe_commit_once_and_disable_shutdown_controls(self) -> None:
        """Cancellation reports exact backend feedback and only authorized wipe enters shutdown state."""
        self.command('/cf')
        self.assertEqual(self.window.status_text, 'File canceled')
        self.command('/cm')
        self.assertEqual(self.window.status_text, 'Message canceled')
        self.settings.auth_wipe = True
        self.command('/wipe')
        self.authorize()
        self.backend.request_wipe.assert_called_once_with()
        self.assertEqual(self.window.status_text, 'Wipe queued')
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertFalse(self.window.send_button.isEnabled())
        self.assertFalse(self.window.file_button.isEnabled())

    def test_native_wipe_confirmation_commits_once_without_authentication(self) -> None:
        """Unprotected wipe still requires an explicit destructive click."""
        self.command('/wipe')
        self.backend.request_wipe.assert_not_called()
        cast(WipeConfirmationPopover, self.window._wipe_confirmation_popover).wipe_button.click()
        self.backend.request_wipe.assert_called_once_with()
        self.assertEqual(self.window.status_text, 'Wipe queued')

    def test_contact_settings_export_requires_confirmation_and_preserves_the_message_draft(self) -> None:
        """Export all saved messages for the card's contact after confirmation."""
        self.window.message_input.setPlainText('Unsent draft')
        editor = self.editor()
        editor._nick.setText('Bob')
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'No message logs were found.', (), False)

        editor.export_logs_button.click()
        self.assertIs(self.window._action_confirmation_anchor, editor.export_logs_button)
        self.confirmation().reject()
        self.backend.access_message_log.assert_not_called()

        editor.export_logs_button.click()
        self.backend.access_message_log.assert_not_called()
        self.confirmation().confirm_button.click()
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 0, True)
        self.assertEqual(editor._status.text(), 'No message logs were found.')
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')

        self.window._backend = None
        editor.export_logs_button.click()
        self.assertEqual(editor._status.text(), 'Transmitter backend is not ready')
        self.assertIsNone(self.window._action_confirmation_popover)

    def test_history_export_requires_only_its_policy_specific_authorization_and_keeps_empty_results_owned(self) -> None:
        """Password-protected export skips an extra confirmation and never queries before authentication."""
        self.settings.ask_password_for_log_access = True
        self.settings.traffic_masking = True
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'No messages', (), False)
        self.command('/export 7')
        self.assertIsNone(self.window._action_confirmation_popover)
        self.backend.access_message_log.assert_not_called()
        self.assertEqual(self.authentication().arrow_alignment, 'left')
        self.authorize(' exact ')
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 7, True)
        self.assertFalse(self.window.has_stored_message_history(self.alice.address))
        old = cast(MessageHistoryNotFoundPopover, self.window._message_history_notice_popover)
        self.assertEqual(self.window.message_history_notice_address, self.alice.address)
        self.settings.ask_password_for_log_access = False
        self.command('/export')
        self.assertIsNone(self.window._action_authentication_popover)
        self.confirmation().confirm_button.click()
        current = self.window._message_history_notice_popover
        self.window._clear_message_history_notice_popover(old)
        self.assertIs(self.window._message_history_notice_popover, current)
        cast(MessageHistoryNotFoundPopover, current).dismiss()
        self.assertIsNone(self.window.message_history_notice_address)
        self.assertEqual(self.backend.access_message_log.call_args_list,
                         [call(self.alice.address, 7, True), call(self.alice.address, 0, True)])

    def test_history_load_inflight_deduplication_rejection_empty_notice_and_exact_content(self) -> None:
        """Repeated native history requests cannot duplicate queries or display another contact's stored content."""
        self.settings.ask_password_for_log_access = True
        since = int(datetime(2026, 1, 1).timestamp())

        def select_date() -> None:
            """Choose the first date through the actual history popover."""
            self.window.load_selected_message_history()
            picker = self.window.history_date_picker.popover
            assert isinstance(picker, HistoryDatePopover)
            picker.calendar.setSelectedDate(QDate(2026, 1, 1))
            picker.load_button.click()

        self.window.load_selected_message_history()
        self.assertIsInstance(self.window.history_date_picker.popover, HistoryDatePopover)
        self.window.load_selected_message_history()
        self.assertIsNone(self.window.history_date_picker.popover)
        select_date()
        self.window.load_selected_message_history()
        self.backend.access_message_log.assert_not_called()
        self.assertIn(self.alice.address, self.window._message_history_requests_in_flight)
        prompt = self.authentication()
        self.assertFalse(self.window.conversation_pane.header.load_history_button.isEnabled())
        prompt.reject()
        self.assertNotIn(self.alice.address, self.window._message_history_requests_in_flight)
        select_date()
        self.authorize()
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 0, False, since=since)
        self.assertEqual(self.window._stored_message_history_by_uid[self.alice_uid], [self.row])
        self.assertNotIn(self.bob_uid, self.window._stored_message_history_by_uid)
        self.assertIn('Alice stored message', self.window.message_view.toPlainText())
        self.window.load_selected_message_history()
        self.assertIsInstance(self.window.history_date_picker.popover, HistoryDatePopover)
        self.assertEqual(self.backend.access_message_log.call_count, 1)
        self.select(self.bob.address)
        self.assertIsNone(self.window.history_date_picker.popover)
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'No messages', (), False)
        self.command('/history 0')
        self.authorize()
        self.assertEqual(self.window._stored_message_history_by_uid[self.bob_uid], [])
        self.assertEqual(self.window.message_history_notice_address, self.bob.address)
        self.select(SYSTEM_LOG_ACCOUNT)
        self.window.load_selected_message_history()
        self.assertEqual(self.backend.access_message_log.call_count, 2)

    def test_history_calendar_keeps_a_skipped_local_date_open_for_correction(self) -> None:
        """A missing calendar day cannot submit history until the user picks a valid day."""
        self.window.load_selected_message_history()
        picker = self.window.history_date_picker.popover
        assert isinstance(picker, HistoryDatePopover)
        self.assertEqual(picker.calendar.selectedDate(), QDate.currentDate())
        self.assertEqual(picker.calendar.maximumDate(), QDate.currentDate())

        zone = QTimeZone(b'Pacific/Apia')
        self.assertTrue(zone.isValid())
        with patch.object(QTimeZone, 'systemTimeZone', return_value=zone):
            picker.calendar.setSelectedDate(QDate(2011, 12, 30))
            picker.load_button.click()
            self.backend.access_message_log.assert_not_called()
            self.assertIs(self.window.history_date_picker.popover, picker)
            self.assertIn('skipped', picker._status.text())

    def test_calendar_authorization_cannot_be_applied_to_a_different_conversation(self) -> None:
        """Drop a date request that outlives its profile-scoped recipient selection."""
        self.window._authenticate_history_date(self.bob.address, self.bob_uid, 0)
        self.backend.access_message_log.assert_not_called()
        self.settings.ask_password_for_log_access = True
        with patch.object(self.window, self.window.open_action_authentication.__name__) as authenticate:
            self.window._authenticate_history_date(self.alice.address, self.alice_uid, 0)
        on_authenticated = authenticate.call_args.kwargs['on_authenticated']
        self.select(self.bob.address)
        on_authenticated()
        self.assertNotIn(self.alice.address, self.window._message_history_requests_in_flight)
        self.backend.access_message_log.assert_not_called()

        self.window._backend = None
        self.window.load_selected_message_history()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertIsNone(self.window.history_date_picker.popover)

    def test_automatic_history_loading_and_boundary_failures_release_inflight_ownership(self) -> None:
        """Automatic history requests require the selected ready recipient and always release pending state."""
        self.window.maybe_load_message_history_automatically(self.bob.address)
        self.backend.access_message_log.assert_not_called()
        self.settings.load_message_log_automatically = True
        self.settings.ask_password_for_log_access = True
        self.window.maybe_load_message_history_automatically(self.alice.address)
        self.window.maybe_load_message_history_automatically(self.alice.address)
        self.assertIn(self.alice.address, self.window._message_history_requests_in_flight)
        self.authentication().reject()
        self.window.maybe_load_message_history_automatically(self.alice.address)
        self.backend.access_message_log.side_effect = OSError('Read failed')
        self.authorize()
        self.assertEqual(self.window.status_text, 'Read failed')
        self.assertNotIn(self.alice.address, self.window._message_history_requests_in_flight)
        self.window._backend = None
        self.window._access_message_log(self.alice.address, 1, False)
        rejected = Mock()
        self.window._authenticate_log_access(Mock(), on_rejected=rejected)
        rejected.assert_called_once_with()
        self.window.maybe_load_message_history_automatically(self.alice.address)

    def test_log_count_validation_and_group_history_use_exact_backend_group_identity(self) -> None:
        """Counts fit an unsigned 64-bit range and group export targets its own ID, never a contact."""
        for value in ('bad', '-1', str(2**64)):
            self.command('/history ' + value)
            self.assertEqual(self.window.status_text, 'Error: Invalid number of messages.')
        self.assertEqual(self.window._parse_log_message_count('/history ' + str(2**64 - 1)), 2**64 - 1)
        self.select(self.window.group_selector(self.group.group_id))
        self.command('/export 2')
        self.confirmation().reject()
        self.assertEqual(self.window.status_text, 'Log file export aborted.')
        self.command('/export 2')
        self.confirmation().confirm_button.click()
        self.backend.access_message_log.assert_called_once_with(GroupID.from_string(self.group.group_id), 2, True)
        self.assertEqual(self.window._message_history_target_name(self.window.group_selector(self.group.group_id)), 'Friends')
        self.assertEqual(self.window._message_history_target_name('unknown'), 'selected conversation')
        self.select(SYSTEM_LOG_ACCOUNT)
        self.command('/history')
        self.assertEqual(self.window.status_text, 'No contact selected')
        self.window._backend = None
        self.command('/export')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_destructive_contact_and_log_commands_capture_target_before_authorization(self) -> None:
        """A mutable nickname cannot redirect a confirmed log deletion to another contact."""
        self.command('/rmlogs Bob')
        self.assertEqual(self.window.selected_address, self.bob.address)
        self.backend.remove_message_log.assert_not_called()
        self.contacts[self.alice.address] = replace(self.alice, nick='Bob')
        self.contacts[self.bob.address] = replace(self.bob, nick='Robert')
        self.confirmation().confirm_button.click()
        self.backend.remove_message_log.assert_called_once_with(self.bob.address)
        self.contacts[self.alice.address] = self.alice
        self.contacts[self.bob.address] = self.bob
        self.settings.auth_remove_contact = True
        self.command('/rm Bob')
        self.backend.remove_contact.assert_not_called()
        prompt = self.authentication()
        self.assertEqual(prompt.arrow_alignment, 'left')
        self.authorize()
        self.backend.remove_contact.assert_called_once_with(self.bob.address)
        self.assertNotIn(self.bob.address, self.window.contacts_by_address)
        self.assertIn(self.alice.address, self.window.contacts_by_address)

    def test_group_removal_uses_group_policy_and_contact_nickname_commands_use_their_own_policy(self) -> None:
        """Group and contact authorization policies cannot be substituted for one another."""
        self.settings.auth_group_name = True
        self.settings.auth_contact_nickname = False
        self.select(self.window.group_selector(self.group.group_id))
        self.command('/nick Best friends')
        self.backend.change_group_name.assert_not_called()
        self.assertEqual([label.text() for label in self.authentication().change_names], ['Group name'])
        self.authorize()
        self.backend.change_group_name.assert_called_once_with(self.group.group_id, 'Best friends')
        self.settings.auth_remove_group = True
        self.command('/rm Best friends')
        self.backend.remove_group.assert_not_called()
        self.authorize()
        self.backend.remove_group.assert_called_once_with(self.group.group_id)
        self.select(self.alice.address)
        self.settings.auth_contact_nickname = True
        self.command('/nick Alicia')
        self.assertEqual([label.text() for label in self.authentication().previous_values], ['Alice'])
        self.assertEqual([label.text() for label in self.authentication().new_values], ['Alicia'])
        self.authorize()
        self.backend.change_contact_nick.assert_called_once_with(self.alice.address, 'Alicia')

    def test_nickname_cancel_and_selection_change_discard_stale_rename(self) -> None:
        """A canceled or selection-stale nickname action cannot rename Alice or Bob."""
        self.settings.auth_contact_nickname = True
        self.command('/nick Alicia')
        old = self.authentication()
        old.reject()
        self.assertEqual(self.window.status_text, 'Nickname change authentication canceled.')
        self.command('/nick Alicia')
        old = self.authentication()
        self.select(self.bob.address)
        old.submitted.emit('stale password')
        self.backend.change_contact_nick.assert_not_called()
        self.backend.authenticate_master_password.assert_called_once_with('stale password')
        self.settings.auth_contact_nickname = False
        self.command('/nick Bobby')
        self.backend.change_contact_nick.assert_called_once_with(self.bob.address, 'Bobby')
        self.command('/nick')
        self.assertEqual(self.window.status_text, 'Error: No name specified.')

    def test_recipient_removal_and_rename_failures_preserve_current_backend_identity(self) -> None:
        """Invalid or rejected actions retain the current recipient and leave the command draft intact."""
        for command in ('/rm', '/rmlogs'):
            self.command(command)
            self.assertIn('No ', self.window.status_text)
        self.command('/rm unknown')
        self.assertIn('Unknown recipient', self.window.status_text)
        self.command('/rmlogs unknown')
        self.backend.remove_message_log.assert_not_called()
        self.backend.change_contact_nick.side_effect = ValidationError('Nickname rejected')
        self.command('/nick Invalid')
        self.assertEqual(self.window.status_text, 'Nickname rejected')
        self.assertEqual(self.window.message_input.toPlainText(), '/nick Invalid')
        self.select(self.window.group_selector(self.group.group_id))
        self.backend.change_group_name.side_effect = ValidationError('Group name rejected')
        self.command('/nick Invalid')
        self.assertEqual(self.window.status_text, 'Group name rejected')
        self.window._backend = None
        self.window._rename_selected_group('Name')
        self.window._rename_selected_contact('Nick')
        self.command('/rm Alice')
        self.command('/rmlogs Alice')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_contact_editor_log_and_contact_removal_keep_callbacks_and_domain_identity_bound(self) -> None:
        """Native editor actions authorize their original account and reflect exact backend completion."""
        editor = self.editor()
        self.settings.auth_remove_logs = True
        editor.remove_logs_button.click()
        self.backend.remove_message_log.assert_not_called()
        self.authorize()
        self.backend.remove_message_log.assert_called_once_with(self.alice.address)
        self.settings.auth_remove_contact = False
        editor.remove_contact_button.click()
        self.confirmation().confirm_button.click()
        self.backend.remove_contact.assert_called_once_with(self.alice.address)
        self.assertNotIn(self.alice.address, self.window.contacts_by_address)

    def test_deletion_requests_for_missing_contacts_and_groups_show_an_error(self) -> None:
        """Reject a deletion when its recipient has disappeared before confirmation can open."""
        self.window._contacts_by_address.pop(self.alice.address)
        self.window._groups_by_id.pop(self.group.group_id)
        selector = self.window.group_selector(self.group.group_id)

        self.window.request_recipient_removal(self.alice.address)
        self.assertEqual(self.window.status_text, 'Contact no longer exists.')
        self.window.request_recipient_removal(selector)
        self.assertEqual(self.window.status_text, f"Error: Unknown group '{self.group.group_id}'.")
        self.assertIsNone(self.window._action_confirmation_popover)
        self.backend.remove_contact.assert_not_called()
        self.backend.remove_group.assert_not_called()

    def test_deletion_reports_when_the_backend_is_unavailable(self) -> None:
        """Report backend unavailability before asking the user to confirm deletion."""
        self.window._backend = None
        self.window.request_recipient_removal(self.alice.address)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertIsNone(self.window._action_confirmation_popover)
        self.backend.remove_contact.assert_not_called()

    def test_confirming_deletion_after_profile_changes_preserves_contact_and_draft(self) -> None:
        """Dismiss a stale deletion confirmation after the backend changes active profile."""
        draft = '/rm Alice'
        self.command(draft)
        confirmation = self.confirmation()
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')

        confirmation.confirm_button.click()
        self.assertEqual(self.window.status_text, 'Deletion canceled because the active profile changed.')
        self.assertEqual(self.window.contacts_by_address[self.alice.address], self.alice)
        self.assertEqual(self.window.message_input.toPlainText(), draft)
        self.backend.remove_contact.assert_not_called()

    def test_modeless_removal_callbacks_preserve_history_ownership_on_cancel_failure_and_success(self) -> None:
        """Backend confirmation rejects, errors and completions invoke only the supplied captured operation."""
        done, success = Mock(), Mock()
        self.window.store_message_history(self.alice.address, [self.row])
        with patch('src.gui.transmitter.main_window.conversation_pane.message_composer_commands.show_modeless_question') as question:
            self.window._remove_logs_for_selector(self.alice.address, on_done=done)
            question.call_args.args[4]()
            self.assertEqual(self.window.status_text, 'Log file removal aborted.')
            done.assert_called_once_with()
            done.reset_mock()
            self.window._remove_logs_for_selector(self.alice.address, on_done=done, on_success=success)
            question.call_args.args[3]()
            self.assertFalse(self.window.has_stored_message_history(self.alice.address))
            success.assert_called_once_with()
            done.assert_called_once_with()
            self.window._remove_contact_for_address(self.bob.address, on_done=done)
            question.call_args.args[4]()
            self.assertEqual(self.window.status_text, 'Contact deletion canceled.')
        self.backend.remove_message_log.side_effect = RuntimeError('Log delete failed')
        self.window._remove_logs_for_selector(self.alice.address, confirm=False, on_done=done)
        self.assertEqual(self.window.status_text, 'Log delete failed')
        self.backend.remove_contact.side_effect = RuntimeError('Delete failed')
        self.window._remove_contact_for_address(self.bob.address, confirm=False, on_done=done)
        self.assertEqual(self.window.status_text, 'Delete failed')
        self.window._backend = None
        self.window._remove_logs_for_selector(self.alice.address, on_done=done)
        self.window._remove_contact_for_address(self.bob.address, on_done=done)

    def test_replacement_key_exchange_authenticates_before_native_method_choice_and_binds_accepted_address(self) -> None:
        """Start PSK setup while keeping the saved contact state until setup completes."""
        self.settings.auth_start_key_exchange = True
        editor = self.editor()
        editor.start_key_exchange_button.click()
        self.assertIsNone(self.window._key_exchange_method_popover)
        self.authorize()
        selector = cast(KeyExchangeMethodPopover, self.window._key_exchange_method_popover)
        self.assertFalse(editor.isEnabled())
        self.backend.start_new_psk_key_exchange.return_value = self.alice
        selector.method_selected.emit(KexMethod.PSK)
        self.backend.start_new_psk_key_exchange.assert_called_once_with(self.alice.address)
        self.assertIsInstance(self.window.active_key_exchange_dialog, PSKKeyExchangeDialog)
        self.assertEqual(self.window.contacts_by_address[self.alice.address], self.alice)
        self.assertIsNone(self.window._key_exchange_method_popover)
        self.assertIsNone(self.window._contact_settings_card)

    def test_key_method_cancel_replacement_and_owner_close_cannot_start_a_retired_choice(self) -> None:
        """Method selection only blocks its own editor and cancellation never starts either backend exchange."""
        editor = self.editor()
        editor.start_key_exchange_button.click()
        old = cast(KeyExchangeMethodPopover, self.window._key_exchange_method_popover)
        old.reject()
        self.assertTrue(editor.isEnabled())
        editor.start_key_exchange_button.click()
        current = self.window._key_exchange_method_popover
        self.window._clear_key_exchange_method_popover(old)
        self.assertIs(self.window._key_exchange_method_popover, current)
        self.window.close_contact_settings_card()
        self.assertIsNone(self.window._key_exchange_method_popover)
        self.backend.start_new_psk_key_exchange.assert_not_called()
        self.backend.start_new_mlkem1024x448_key_exchange.assert_not_called()

    def test_public_key_restart_and_contact_deletion_retire_the_exact_embedded_exchange(self) -> None:
        """Public-key restart publishes its captured account; deletion closes that workflow and clears selection."""
        self.contacts[self.alice.address] = replace(self.alice, uses_psk=True, psk_available=True)
        self.window.apply_contact_display(self.contacts[self.alice.address])
        self.backend.start_new_mlkem1024x448_key_exchange.return_value = self.public_key()
        self.window._start_new_key_exchange_for_address(self.alice.address, KexMethod.MLKEM1024_X448)
        self.assertIsInstance(self.window.active_key_exchange_dialog, MLKEM1024X448KeyExchangeDialog)
        self.backend.start_new_mlkem1024x448_key_exchange.assert_called_once_with(self.alice.address)
        dialog = cast(MLKEM1024X448KeyExchangeDialog, self.window.active_key_exchange_dialog)
        self.window._remove_contact_for_address(self.alice.address, confirm=False)
        self.assertIsNone(self.window.active_key_exchange_dialog)
        self.assertEqual(self.window._conversation_stack.indexOf(dialog), -1)
        self.assertIs(self.window._conversation_stack.currentWidget(), self.window.message_view)
        self.assertIsNone(self.window.selected_address)
        self.assertIsNone(self.window.contacts_widget.currentItem())
        self.assertEqual(self.window.conversation_title.text(), 'No contact selected')
        self.assertFalse(self.window._key_exchange_ok_button.isVisible())
        self.assertFalse(self.window._key_exchange_help_button.isVisible())
        self.assertEqual(self.window.conversation_title.text(), 'No contact selected')

    def test_restart_failure_unavailable_backend_and_unsupported_method_notify_only_the_supplied_owner(self) -> None:
        """Rejected key replacement retains the existing contact and always releases its completion owner."""
        done = Mock()
        self.backend.start_new_psk_key_exchange.side_effect = OSError('Key preparation failed')
        self.window._start_new_key_exchange_for_address(self.alice.address, KexMethod.PSK, on_done=done)
        self.assertEqual(self.window.status_text, 'Key preparation failed')
        self.window._start_new_key_exchange_for_address(self.alice.address, 'unsupported', on_done=done)
        self.assertEqual(self.window.status_text, 'Unsupported key-exchange method.')
        self.window._backend = None
        self.window._start_new_key_exchange_for_address(self.alice.address, KexMethod.PSK, on_done=done)
        self.assertEqual(done.call_count, 3)

    def test_psk_command_checks_ready_contact_type_and_imported_key_before_opening_import(self) -> None:
        """PSK import cannot apply to another recipient, a public-key contact or an already imported key."""
        self.command('/psk')
        self.assertIn('current key was exchanged', self.window.status_text)
        imported = replace(self.alice, uses_psk=True, psk_available=True)
        self.contacts[self.alice.address] = imported
        self.window.apply_contact_display(imported)
        self.command('/psk')
        self.assertIn('already been imported', self.window.status_text)
        pending = replace(imported, psk_available=False)
        self.contacts[self.alice.address] = pending
        self.window.apply_contact_display(pending)
        with patch.object(KeyVerificationMixin, 'start_contact_psk_import', return_value=False) as start:
            self.command('/psk')
            start.assert_called_once_with(self.alice.address, self.window.verification_button,
                                          on_success=start.call_args.kwargs['on_success'])
            self.assertEqual(self.window.message_input.toPlainText(), '/psk')
        with patch.object(KeyVerificationMixin, 'start_contact_psk_import', return_value=True) as start:
            self.command('/psk')
            start.assert_called_once_with(self.alice.address, self.window.verification_button,
                                          on_success=start.call_args.kwargs['on_success'])
            self.assertEqual(self.window.message_input.toPlainText(), '/psk')
            callback = start.call_args.kwargs['on_success']
            self.window.message_input.setPlainText('New draft')
            self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
            callback()
            self.assertEqual(self.window.message_input.toPlainText(), 'New draft')
            self.window.message_input.setPlainText('/psk')
            self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
            callback()
            self.assertEqual(self.window.message_input.toPlainText(), '')
        self.select(self.window.group_selector(self.group.group_id))
        self.command('/psk')
        self.assertEqual(self.window.status_text, 'No contact selected')
        self.window._backend = None
        self.command('/psk')

    def test_conversation_clear_reset_and_special_draft_cancellation_preserve_backend_targets(self) -> None:
        """Clear hides the view while reset deletes only the selected contact or system transcript."""
        self.command('/whisper')
        self.assertEqual(self.window.status_text, 'Error: No whisper message specified.')
        self.command('/whisper whisper text')
        self.backend.send_message.assert_called_once_with(self.alice.address, 'whisper text', whisper=True)
        self.window.store_message_history(self.alice.address, [self.row])
        self.command('/reset')
        self.backend.reset_conversation.assert_called_once_with(self.alice.address)
        self.assertFalse(self.window.has_stored_message_history(self.alice.address))
        self.command('/clear')
        self.backend.clear_conversation.assert_called_once_with()
        self.assertIsNone(self.window.selected_address)
        self.command('/reset')
        self.select(SYSTEM_LOG_ACCOUNT)
        self.command('/reset')
        self.backend.reset_system_log.assert_called_once_with()
        self.window.open_add_contact_dialog()
        self.command('/clear')
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.window.open_add_contact_dialog()
        self.command('/reset')
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.backend.clear_conversation.side_effect = RuntimeError('Clear failed')
        self.command('/clear')
        self.assertEqual(self.window.status_text, 'Clear failed')
        self.select(SYSTEM_LOG_ACCOUNT)
        self.backend.reset_system_log.side_effect = OSError('System reset failed')
        self.command('/reset')
        self.assertEqual(self.window.status_text, 'System reset failed')
        self.select(self.bob.address)
        self.backend.reset_conversation.side_effect = OSError('Reset failed')
        self.command('/reset')
        self.assertEqual(self.window.status_text, 'Reset failed')
        self.window._backend = None
        self.command('/reset')
        self.command('/clear')
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.command('/reset')

    def test_history_selector_resolution_and_direct_editor_save_retain_exact_contact_settings(self) -> None:
        """Clear history using resolved selectors and submit separate settings from the editor."""
        for selector in ('Alice', self.alice.address, self.alice.address[:5]):
            self.assertEqual(self.window._message_history_address_for_selector(selector), self.alice.address)
        group_selector = self.window.group_selector(self.group.group_id)
        for selector in ('Friends', self.group.group_id, group_selector):
            self.assertEqual(self.window._message_history_address_for_selector(selector), group_selector)
        for selector in ('', 'unknown', self.window.group_selector('missing')):
            self.assertIsNone(self.window._message_history_address_for_selector(selector))
        editor = self.editor()
        editor._nick.setText('Alicia')
        self.backend.change_contact_details.return_value = replace(self.alice, nick='Alicia')
        self.assertTrue(self.window.save_contact_details(editor, self.alice.address))
        self.backend.change_contact_details.assert_called_once_with(self.alice.address, 'Alicia',
                                                                    log_messages              = editor.log_messages,
                                                                    file_reception            = editor.file_reception,
                                                                    notifications             = editor.notifications,
                                                                    show_message_preview      = editor.show_message_preview,
                                                                    respect_whisper_msg       = True,
                                                                    respect_self_destruct_msg = True,
                                                                    respect_msg_del_req       = True,
                                                                    self_destruct_msg_timer   = editor.self_destruct_msg_timer)
        self.assertFalse(self.window.save_contact_details(editor, SYSTEM_LOG_ACCOUNT))
        self.backend.change_contact_details.side_effect = ValidationError('Details rejected')
        self.assertFalse(self.window.save_contact_details(editor, self.alice.address))
        self.assertEqual(self.window.status_text, 'Details rejected')
        self.window._backend = None
        self.assertFalse(self.window.save_contact_details(editor, self.alice.address))

    def test_contact_editor_commits_blocking_only_on_save_after_other_contact_settings(self) -> None:
        """Keep the toggle as a draft and render the block or unblock returned after Save."""
        for previous in (False, True):
            with self.subTest(previous=previous):
                stored = replace(self.alice, is_blocked=previous)
                self.window.apply_contact_display(stored)
                editor = self.editor()
                confirmed = replace(stored, is_blocked=not previous)
                self.backend.change_contact_details.return_value = stored
                self.backend.set_contact_blocked.return_value = confirmed
                self.backend.change_contact_details.reset_mock()
                self.backend.set_contact_blocked.reset_mock()

                editor._block_contact_toggle.click()
                self.backend.change_contact_details.assert_not_called()
                self.backend.set_contact_blocked.assert_not_called()
                self.assertIs(self.window.contacts_by_address[self.alice.address], stored)
                self.assertFalse(self.window.message_input.isEnabled())
                self.assertTrue(self.window.conversation_pane.composer.isHidden())

                editor.save_button.click()
                self.backend.assert_has_calls([
                    call.change_contact_details(self.alice.address, editor.nick,
                                                log_messages              = editor.log_messages,
                                                file_reception            = editor.file_reception,
                                                notifications             = editor.notifications,
                                                show_message_preview      = editor.show_message_preview,
                                                respect_whisper_msg       = True,
                                                respect_self_destruct_msg = True,
                                                respect_msg_del_req       = True,
                                                self_destruct_msg_timer   = editor.self_destruct_msg_timer),
                    call.set_contact_blocked(self.alice.address, not previous),
                ])
                self.backend.change_contact_details.assert_called_once()
                self.backend.set_contact_blocked.assert_called_once()
                self.assertIs(self.window.contacts_by_address[self.alice.address], confirmed)
                self.assertIs(self.window.contacts_by_address[self.bob.address], self.bob)
                self.assertEqual(self.window.message_input.isEnabled(), previous)
                self.assertEqual(self.window.status_text, 'Contact settings updated')
                self.assertIsNone(self.window._contact_settings_card)

    def test_preview_draft_is_saved_exactly_and_rendered_only_after_backend_success(self) -> None:
        """Preserve the confirmed contact when preview storage fails, then retry both values."""
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                stored    = replace(self.alice, show_message_preview=not enabled)
                confirmed = replace(stored, show_message_preview=enabled)
                self.window.apply_contact_display(stored)
                editor = self.editor()
                self.assertEqual(editor.show_message_preview, not enabled)
                editor._show_message_preview.click()
                self.assertEqual(editor.show_message_preview, enabled)
                self.assertIs(self.window.contacts_by_address[self.alice.address], stored)
                self.backend.change_contact_details.return_value = confirmed
                self.backend.change_contact_details.side_effect = OSError('Preview rejected')
                self.assertFalse(self.window.save_contact_details(editor, self.alice.address))
                self.assertIs(self.window.contacts_by_address[self.alice.address], stored)
                self.assertEqual(editor.show_message_preview, enabled)
                self.assertEqual(self.window.status_text, 'Preview rejected')

                self.backend.change_contact_details.side_effect = None
                self.backend.change_contact_details.reset_mock()
                self.assertTrue(self.window.save_contact_details(editor, self.alice.address))
                self.backend.change_contact_details.assert_called_once_with(
                    self.alice.address, 'Alice',
                    log_messages              = True,
                    file_reception            = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                    notifications             = True,
                    show_message_preview      = enabled,
                    respect_whisper_msg       = True,
                    respect_self_destruct_msg = True,
                    respect_msg_del_req       = True,
                    self_destruct_msg_timer   = 0)
                self.backend.set_contact_blocked.assert_not_called()
                self.assertIs(self.window.contacts_by_address[self.alice.address], confirmed)
                self.assertIs(self.window.contacts_by_address[self.bob.address], self.bob)
                self.assertEqual(self.window.status_text, 'Contact settings updated')
                self.window.close_contact_settings_card()

    def test_rejected_blocking_on_save_keeps_editor_open_and_confirmed_contact_unblocked(self) -> None:
        """Contain blocking failures after saving details without publishing successful blocking."""
        editor = self.editor()
        editor._block_contact_toggle.click()
        self.backend.change_contact_details.return_value = self.alice
        self.backend.set_contact_blocked.side_effect = OSError('Blocking could not be saved')

        editor.save_button.click()

        self.backend.change_contact_details.assert_called_once()
        self.backend.set_contact_blocked.assert_called_once_with(self.alice.address, True)
        self.assertIs(self.window.contacts_by_address[self.alice.address], self.alice)
        self.assertIs(self.window.contacts_by_address[self.bob.address], self.bob)
        self.assertEqual(self.window.status_text, 'Blocking could not be saved')
        self.assertIs(self.window._contact_settings_card, editor)
        self.assertEqual(editor._status.text(), 'Blocking could not be saved')
        self.assertTrue(editor.is_blocked)
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertTrue(self.window.conversation_pane.composer.isHidden())
        self.window.close_contact_settings_card()
        self.assertTrue(self.window.message_input.isEnabled())

    def test_group_draft_commands_and_selected_recipient_rename_guards(self) -> None:
        """Draft cancellation and direct rename commands retain concrete recipient prerequisites."""
        self.assertTrue(self.window.select_contact_address(self.alice.address))
        self.assertFalse(self.window._rename_selected_group('Invalid'))
        for command in ('/clear', '/reset'):
            with self.subTest(command=command):
                self.window._open_create_group_dialog()
                self.assertIsNotNone(self.window.active_group_dialog)
                self.command(command)
                self.assertIsNone(self.window.active_group_dialog)
        self.select(self.window.group_selector(self.group.group_id))
        self.assertFalse(self.window._rename_selected_contact('Invalid'))
        self.command('/nick New group name')
        self.backend.change_group_name.assert_called_once_with(self.group.group_id, 'New group name')
        self.settings.auth_group_name = True
        self.command('/nick Another group name')
        old = self.authentication()
        self.select(self.window.group_selector(self.other_group.group_id))
        old.submitted.emit('group password')
        self.assertEqual(self.backend.change_group_name.call_count, 1)

    def test_history_access_without_password_and_stale_visible_recipient_rows(self) -> None:
        """Unprotected history invokes its exact action, while hidden rows cannot authorize deletion."""
        self.command('/history')
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 0, False)
        self.settings.ask_password_for_log_access = True
        accepted = Mock()
        self.window._authenticate_log_access(accepted)
        self.assertIs(self.window._action_authentication_anchor, self.window.send_button)
        self.authentication().reject()
        accepted.assert_not_called()
        self.window.contacts_widget.clear()
        for command in ('/rm Bob', '/rmlogs Bob'):
            self.command(command)
            self.assertIn('is not visible', self.window.status_text)
        self.backend.remove_contact.assert_not_called()
        self.backend.remove_message_log.assert_not_called()
        self.window.set_selected_recipient(self.bob.address)
        cast(dict[str, ContactDisplay], self.window.contacts_by_address).pop(self.bob.address)
        self.command('/export')
        self.assertIn("Export logs for 'selected recipient' in plaintext.",
                      [label.text() for label in self.authentication().findChildren(QLabel)])
        self.authentication().reject()

    def test_public_key_restart_callbacks_and_replaced_method_owner(self) -> None:
        """Replacement callbacks bracket the native workflow and method replacement restores its living editor."""
        success, done = Mock(), Mock()
        self.backend.start_new_mlkem1024x448_key_exchange.return_value = self.public_key()
        self.window._start_new_key_exchange_for_address(self.alice.address, KexMethod.MLKEM1024_X448,
                                                        on_success=success, on_done=done)
        success.assert_called_once_with()
        done.assert_called_once_with()
        self.window.clear_embedded_key_exchange()
        editor = self.editor()
        self.window._open_key_exchange_method_selector(editor, self.alice.address, 'Alice')
        old = cast(KeyExchangeMethodPopover, self.window._key_exchange_method_popover)
        self.window._open_key_exchange_method_selector(editor, self.alice.address, 'Alice')
        self.assertIsNot(self.window._key_exchange_method_popover, old)
        cast(KeyExchangeMethodPopover, self.window._key_exchange_method_popover).reject()
        self.assertIsNone(self.window._key_exchange_method_popover)
        self.assertTrue(editor.isEnabled())

    def test_native_editor_protection_keeps_each_action_attached_to_its_own_button(self) -> None:
        """Both protection policies anchor log and contact deletion to their distinct native editor controls."""
        editor = self.editor()
        for protected in (True, False):
            for button, policy, alignment, title in (
                    (editor.remove_logs_button, 'auth_remove_logs', 'center', 'Remove logs'),
                    (editor.remove_contact_button, 'auth_remove_contact', 'right', 'Delete contact')):
                with self.subTest(protected=protected, action=title):
                    setattr(self.settings, policy, protected)
                    button.click()
                    prompt = self.authentication() if protected else self.confirmation()
                    self.assertEqual(prompt.ARROW_EDGE, 'bottom')
                    self.assertEqual(prompt.arrow_alignment, alignment)
                    self.assertFalse(editor.isEnabled())
                    self.assertEqual(prompt.mapToGlobal(QPoint(prompt._arrow_tip_x, prompt.height())),
                                     button.mapToGlobal(QPoint(button.width() // 2, 0)))
                    if isinstance(prompt, ActionConfirmationPopover):
                        self.assertEqual(prompt.confirm_button.text(), title)
                        self.assertEqual(prompt.cancel_button.text(), 'Cancel')
                    prompt.reject()
                    self.assertTrue(editor.isEnabled())
        self.backend.remove_message_log.assert_not_called()
        self.backend.remove_contact.assert_not_called()

    def test_noop_policies_and_group_log_deletion_keep_profile_and_recipient_scope(self) -> None:
        """Already-applied settings skip authorization, and group log deletion captures its immutable ID."""
        for command, policy, field in (('logging', 'auth_contact_message_logging', 'log_messages'),
                                       ('store', 'auth_contact_file_reception', 'file_reception'),
                                       ('notify', 'auth_contact_notifications', 'notifications')):
            with self.subTest(command=command):
                setattr(self.settings, policy, True)
                self.command(f'/{command} {"on" if getattr(self.alice, field) else "off"}')
                self.assertIsNone(self.window._action_authentication_popover)
        self.backend.authenticate_master_password.assert_not_called()
        self.backend.change_contact_setting.assert_not_called()
        self.contacts = {address: replace(contact, log_messages=True) for address, contact in self.contacts.items()}
        self.groups = {group_id: replace(group, log_messages=True) for group_id, group in self.groups.items()}
        self.window.refresh_contacts(select_address=self.alice.address)
        self.command('/logging on all')
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertIn('already enabled for all contacts and groups', self.window.status_text)
        self.backend.change_contact_setting.assert_not_called()
        self.command('/rmlogs Friends')
        self.assertEqual(self.window.selected_address, self.window.group_selector(self.group.group_id))
        confirmation = self.confirmation()
        self.assertEqual(confirmation.mapToGlobal(QPoint(confirmation._arrow_tip_x, 0)),
                         self.window.conversation_title.mapToGlobal(QPoint(self.window.conversation_title.width() // 2,
                                                                          self.window.conversation_title.height())))
        confirmation.confirm_button.click()
        self.backend.remove_message_log.assert_called_once_with(GroupID.from_string(self.group.group_id))

    def test_deferred_settings_and_history_authorization_cannot_cross_wire_recipients(self) -> None:
        """Changing selection before acceptance retains the requested account and leaves the other transcript untouched."""
        self.settings.auth_contact_notifications = True
        self.command(f'/notify {"off" if self.alice.notifications else "on"}')
        self.select(self.bob.address)
        self.authorize()
        self.backend.change_contact_setting.assert_called_once_with('notify', not self.alice.notifications,
                                                                    False, self.alice.address)
        self.select(self.alice.address)
        self.settings.ask_password_for_log_access = True
        self.command('/history 9')
        self.assertEqual(self.authentication().ARROW_EDGE, 'top')
        self.assertEqual(self.authentication().arrow_alignment, 'left')
        self.assertIs(self.window._action_authentication_anchor, self.window.conversation_title)
        self.select(self.bob.address)
        self.window.message_input.setPlainText('Bob draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.authorize()
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 9, False)
        self.assertEqual(self.window._stored_message_history_by_uid[self.alice_uid], [self.row])
        self.assertNotIn(self.bob_uid, self.window._stored_message_history_by_uid)
        self.assertNotIn('Alice stored message', self.window.message_view.toPlainText())
        self.assertEqual(self.window.message_input.toPlainText(), 'Bob draft')

    def test_key_restart_callbacks_close_settings_before_opening_psk_setup(self) -> None:
        """PSK replacement finishes its native settings owner before setup and never publishes pending contact state."""
        editor = self.editor()
        self.backend.start_new_psk_key_exchange.return_value = replace(self.alice, uses_psk=True, psk_available=False)
        def close_settings() -> None:
            """Close the editor while the next workflow has not yet been constructed."""
            self.assertIsNone(self.window.active_key_exchange_dialog)
            editor.reject()
        def finished_setup() -> None:
            """Observe the accepted account's actual PSK setup after the owner has closed."""
            self.assertIsNone(self.window._contact_settings_card)
            self.assertIsInstance(self.window.active_key_exchange_dialog, PSKKeyExchangeDialog)
        self.window._start_new_key_exchange_for_address(self.alice.address, KexMethod.PSK,
                                                        on_success=close_settings, on_done=finished_setup)
        self.backend.start_new_psk_key_exchange.assert_called_once_with(self.alice.address)
        self.assertEqual(self.window.contacts_by_address[self.alice.address], self.alice)

    def test_profile_change_retires_protected_commands_and_confirmation_for_shared_peer(self) -> None:
        """A shared remote account cannot carry an old profile's pending command into a new profile."""
        work = ProfileDisplay('a' * 64, 'Work', 'a' * 56, 'U:worka', True, False, True,
                              'Europe/Helsinki', (ProfileScheduleRow(),) * 7)
        home = replace(work, profile_pub_key='b' * 64, name='Home', active=False)
        self.backend.list_profiles.return_value = [work, home]
        self.window.refresh_profiles()
        self.settings.ask_password_for_log_access = True
        self.command('/history')
        old = self.authentication()
        self.window._profiles.setCurrentRow(1)
        self.backend.select_profile.assert_called_once_with(home.profile_pub_key)
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertTrue(self.window.select_contact_address(self.alice.address))
        old.submitted.emit('retired profile password')
        self.backend.access_message_log.assert_not_called()
        self.backend.authenticate_master_password.assert_not_called()
        self.assertNotIn(self.alice.address, self.window._message_history_requests_in_flight)
        self.command('/rmlogs Alice')
        confirmation = self.confirmation()
        self.backend.list_profiles.return_value = [replace(work, active=False), replace(home, active=True)]
        self.window.refresh_profiles()
        self.window._profiles.setCurrentRow(0)
        self.assertIsNone(self.window._action_confirmation_popover)
        confirmation.confirm_button.click()
        self.backend.remove_message_log.assert_not_called()

    def test_extra_command_arguments_preserve_drafts_without_backend_actions(self) -> None:
        """Reject trailing arguments before commands prompt or commit changes."""
        for text, status in (
                ('/file extra', 'Error: /file does not accept arguments.'),
                ('/logging on all extra', 'Error: Usage: /logging on|off [all].'),
                ('/passwd tx extra', "Error: Expected exactly one target system ('tx' or 'rx')."),
                ('/history 1 extra', 'Error: Expected at most one message count.')):
            with self.subTest(text=text):
                self.backend.reset_mock()
                self.command(text)
                self.assertEqual(self.window.status_text, status)
                self.assertEqual(self.window.message_input.toPlainText(), text)
                self.assertIsNone(self.window._action_authentication_popover)
                self.backend.change_contact_details.assert_not_called()
                self.backend.access_message_log.assert_not_called()
                self.backend.queue_receiver_master_password_change.assert_not_called()

    def test_group_id_selector_requires_an_existing_group(self) -> None:
        """Resolve group IDs and reject deleted groups."""
        selector = self.window.group_selector(self.group.group_id)
        self.assertEqual(self.window._resolve_msg_recipient(selector), selector)
        self.window._groups_by_id.pop(self.group.group_id)
        self.assertIsNone(self.window._resolve_msg_recipient(selector))
        self.assertEqual(self.window.status_text, f"Error: Unknown recipient '{selector}'.")

    def test_history_notice_anchors_to_visible_menu_button(self) -> None:
        """Place empty-history feedback at the visible conversation menu."""
        self.select(self.alice.address)
        button = self.window.conversation_pane.header.conversation_menu_button
        self.assertTrue(button.isVisible())
        self.window._show_message_history_not_found(self.alice.address, anchor=button)
        self.assertIs(self.window._message_history_notice_anchor, button)
        notice = self.window._message_history_notice_popover
        assert isinstance(notice, MessageHistoryNotFoundPopover)
        self.assertEqual(notice.arrow_alignment, 'right')
        self.window._show_message_history_not_found(self.alice.address, anchor=self.window.send_button)
        self.assertIs(self.window._message_history_notice_anchor, self.window.send_button)
        notice = self.window._message_history_notice_popover
        assert notice is not None
        self.assertEqual(notice.arrow_alignment, 'center')
