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
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QListWidgetItem, QMessageBox

from src.common.statics import FileReceptionMode
from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_logs import LogAccessDisplay
from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_details.contact_details_mixin import ContactAction, GroupAction
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard
from src.gui.transmitter.group_management.group_details_dialog import GroupDetailDialog
from src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLogMixin
from src.gui.transmitter.main_window.conversation_pane.message_composer_commands import ComposerCommandsMixin
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover, ActionConfirmationPopover
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from src.gui.transmitter.statics import SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestContactDetailsMixin(unittest.TestCase):
    """Verify editor ownership, independent password policy and exact recipient commitments."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for modeless editors and real authorization controls."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build distinct contacts and groups with explicit backend authorization policy."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 800)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.group = GroupDisplay('Friends', GroupID(b'abcd').hr_value, (self.alice.address,), True, True)
        self.other_group = GroupDisplay('Other friends', GroupID(b'efgh').hr_value, (self.bob.address,), True, False)
        self.contacts = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        self.contacts.update({self.alice.address: self.alice, self.bob.address: self.bob})
        self.groups = cast(dict[str, GroupDisplay], self.window.groups_by_id)
        self.groups.update({self.group.group_id: self.group, self.other_group.group_id: self.other_group})
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
        self.settings = Mock(spec=Settings, traffic_masking=False, load_message_log_automatically=False,
                              ask_password_for_log_access=False,
                              message_text_contrast=50, auth_contact_message_logging=False,
                              auth_contact_file_reception=False, auth_contact_notifications=False,
                              auth_contact_message_preview=False, auth_self_destruct_msg_timer=False,
                              auth_copy_contact_address=False, auth_block_contact=False,
                              auth_contact_nickname=False, auth_contact_address=False, auth_start_key_exchange=False,
                              auth_remove_logs=False, auth_remove_contact=False, auth_group_name=False,
                              auth_group_members=False, auth_remove_group=False)
        self.backend.settings = self.settings
        self.backend.list_contacts.return_value = [self.alice, self.bob]
        self.backend.list_profiles.return_value = []
        self.backend.authenticate_master_password.return_value = True
        self.backend.change_contact_details.return_value = replace(self.alice, nick='Alicia')
        self.backend.change_group_details.return_value = replace(self.group, name='Best friends',
                                                                 member_addresses=(self.bob.address,))
        self.backend.remove_group.return_value = 'Group removed'
        self.window._backend = self.backend
        self.select(self.alice.address)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Reject owned authorization and editors before deleting their window."""
        self.window.close_contact_settings_card()
        for question in self.window.findChildren(QMessageBox):
            question.reject()
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select(self, address: str) -> None:
        """Bind an actual model row to its account without unrelated browsing commands."""
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.clear()
            item = QListWidgetItem('Identical row title')
            item.setData(Qt.ItemDataRole.UserRole, address)
            self.window.contacts_widget.addItem(item)
            self.window.contacts_widget.setCurrentItem(item)
        self.window.set_selected_recipient(address, ready=True)
        self.window.update_conversation_state()

    def contact_editor(self) -> ContactSettingsCard:
        """Open the current real contact editor."""
        self.window.open_contact_details()
        self.assertIsNotNone(self.window._contact_settings_card)
        return cast(ContactSettingsCard, self.window._contact_settings_card)

    def group_editor(self) -> GroupDetailDialog:
        """Open the real editor for the first profile-bound group."""
        self.select(self.window.group_selector(self.group.group_id))
        self.window.open_contact_details()
        self.assertIsNotNone(self.window._group_details_popover)
        return cast(GroupDetailDialog, self.window._group_details_popover)

    def authentication(self) -> ActionAuthenticationPopover:
        """Require an owned authentication prompt before approving anything."""
        self.assertIsNotNone(self.window._action_authentication_popover)
        return cast(ActionAuthenticationPopover, self.window._action_authentication_popover)

    def confirmation(self) -> ActionConfirmationPopover:
        """Require an owned two-button action confirmation."""
        self.assertIsNotNone(self.window._action_confirmation_popover)
        return cast(ActionConfirmationPopover, self.window._action_confirmation_popover)

    def authorize(self) -> None:
        """Submit the password using native controls once."""
        prompt = self.authentication()
        prompt.password_input.setText('Exact password')
        QTest.mouseClick(prompt.authenticate_button, Qt.MouseButton.LeftButton)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_editor_placement_and_title_anchor_use_real_geometry(self) -> None:
        """Keep both editor variants inside the page and anchor to its first nonspace character."""
        self.window.position_group_details_popover()
        editor = self.contact_editor()
        self.window.conversation_title.setText('  Alice')
        tip = self.window.contact_settings_anchor_tip()
        self.assertGreater(tip.x(), self.window.conversation_title.x())
        self.assertIs(editor.parent(), self.window.conversation_pane.embedded_workflow_host.stack)
        self.assertTrue(editor.isVisible())
        self.window.conversation_title.setText('')
        self.window.contact_settings_anchor_tip()
        group_editor = self.group_editor()
        self.assertLessEqual(group_editor.geometry().bottom(), self.window.height() - 8)
        self.assertEqual(group_editor.y(), self.window.contact_settings_anchor_tip().y())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_show_without_contact_settings_card_preserves_conversation(self) -> None:
        """Leave the selected conversation interactive when no editor is open."""
        self.assertIsNone(self.window.active_contact_settings_card)

        self.window._show_contact_settings_card()

        pane = self.window.conversation_pane
        self.assertIsNone(self.window.active_contact_settings_card)
        self.assertIs(pane.embedded_workflow_host.stack.currentWidget(), pane.messages)
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.assertTrue(pane.composer.isVisible())
        self.assertTrue(self.window.message_input.isEnabled())
        self.backend.change_contact_details.assert_not_called()

    def test_reopening_retains_editor_and_stale_finished_cannot_clear_replacement(self) -> None:
        """Each modeless editor stays bound to its original identity through replacement."""
        alice_editor = self.contact_editor()
        self.assertIs(self.contact_editor(), alice_editor)
        self.select(self.bob.address)
        bob_editor = self.contact_editor()
        self.assertIsNot(alice_editor, bob_editor)
        self.assertEqual(bob_editor.contact_address, self.bob.address)
        alice_editor.finished.emit(0)
        self.assertIs(self.window._contact_settings_card, bob_editor)
        group_editor = self.group_editor()
        self.assertIsNone(self.window._contact_settings_card)
        self.window.open_contact_details()
        self.assertIs(self.window._group_details_popover, group_editor)
        self.select(self.window.group_selector(self.other_group.group_id))
        self.window.open_contact_details()
        replacement = self.window._group_details_popover
        self.assertIsNot(replacement, group_editor)
        group_editor.finished.emit(0)
        self.assertIs(self.window._group_details_popover, replacement)
        self.select(self.alice.address)
        self.contact_editor()
        self.assertIsNone(self.window._group_details_popover)
        self.window.close_contact_settings_card()
        self.assertIsNone(self.window._contact_settings_card)
        self.window.close_contact_settings_card()

    def test_selection_gates_and_status_mirroring_do_not_affect_other_editors(self) -> None:
        """Empty/special selections and a missing backend cannot open a group editor."""
        self.window.set_selected_recipient(None)
        self.window.open_contact_details()
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.open_contact_details()
        self.assertIsNone(self.window._contact_settings_card)
        self.window._backend = None
        self.window._open_group_details(self.window.group_selector(self.group.group_id))
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._backend = self.backend
        self.select(self.alice.address)
        editor = self.contact_editor()
        self.window.set_status('Visible feedback')
        self.window.set_contact_settings_status_if_open(editor)
        self.assertEqual(editor._status.text(), 'Visible feedback')
        editor.reject()
        self.window.set_status('Stale feedback')
        self.window.set_contact_settings_status_if_open(editor)
        self.assertEqual(editor._status.text(), 'Visible feedback')
        group_editor = self.group_editor()
        self.window._group_details_saved(group_editor)
        self.window.close_contact_settings_card()
        self.assertIsNone(self.window._group_details_popover)

    def test_contact_editor_routes_each_action_once_to_its_captured_address(self) -> None:
        """Signals retain Alice even when her draft nickname resembles Bob."""
        with patch.object(ComposerCommandsMixin, 'start_new_key_exchange_from_contact_settings') as exchange, \
                patch.object(ComposerCommandsMixin, 'remove_logs_from_contact_settings') as logs, \
                patch.object(ComposerCommandsMixin, 'remove_contact_from_contact_settings') as removal:
            editor = self.contact_editor()
            editor._nick.setText('Bob')
            for button in (editor.start_key_exchange_button, editor.remove_logs_button, editor.remove_contact_button):
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            exchange.assert_called_once_with(editor, self.alice.address)
            logs.assert_called_once_with(editor, self.alice.address)
            removal.assert_called_once_with(editor, self.alice.address)

    def test_export_logs_authenticates_for_a_blocked_contact(self) -> None:
        """Keep export available with a blocked composer and retire prompts when the card closes."""
        self.contacts[self.alice.address] = replace(self.alice, is_blocked=True)
        self.select(self.alice.address)
        self.settings.ask_password_for_log_access = True
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'Exported log file', (), True)
        editor = self.contact_editor()

        QTest.mouseClick(editor.export_logs_button, Qt.MouseButton.LeftButton)
        self.assertIs(self.window._action_authentication_anchor, editor.export_logs_button)
        old_prompt = self.authentication()
        editor.reject()
        old_prompt.submitted.emit('Exact password')
        self.backend.access_message_log.assert_not_called()

        editor = self.contact_editor()
        QTest.mouseClick(editor.export_logs_button, Qt.MouseButton.LeftButton)
        self.backend.access_message_log.assert_not_called()
        self.authorize()
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 0, True)
        self.assertEqual(editor._status.text(), 'Exported log file')

    def test_profile_switch_closes_editors_and_retires_their_pending_authorization(self) -> None:
        """A profile switch must not reuse an open editor for the same remote identity in another profile."""
        profile = QListWidgetItem('Other profile')
        profile_id = nick_to_profile_pub_key('Other profile').public_bytes_raw.hex()
        profile.setData(Qt.ItemDataRole.UserRole, profile_id)
        self.settings.auth_contact_nickname = True
        contact_editor = self.contact_editor()
        contact_editor._nick.setText('Alicia')
        contact_editor.save_button.click()
        contact_authentication = self.authentication()
        self.backend.select_profile.side_effect = RuntimeError('Profile switch failed')
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh:
            self.window._select_profile_row(profile, None)
            refresh.assert_not_called()
        self.assertIs(self.window._contact_settings_card, contact_editor)
        self.assertIs(self.window._action_authentication_popover, contact_authentication)
        self.backend.select_profile.side_effect = None
        with patch.object(ContactListMixin, 'refresh_contacts'):
            self.window._select_profile_row(profile, None)
        self.assertIsNone(self.window._contact_settings_card)
        self.assertIsNone(self.window._action_authentication_popover)
        contact_authentication.submitted.emit('Stale approval')
        self.backend.change_contact_details.assert_not_called()
        group_editor = self.group_editor()
        self.settings.auth_group_name = True
        group_editor._name.setText('Edited under original profile')
        group_editor.save_button.click()
        group_authentication = self.authentication()
        with patch.object(ContactListMixin, 'refresh_contacts'):
            self.window._select_profile_row(profile, None)
        self.assertIsNone(self.window._group_details_popover)
        self.assertIsNone(self.window._action_authentication_popover)
        group_authentication.submitted.emit('Stale approval')
        self.backend.change_group_details.assert_not_called()
        self.assertEqual(self.backend.select_profile.call_args_list,
                         [call(profile_id), call(profile_id), call(profile_id)])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_changed_setting_policies_are_independent_and_pre_backend_fail_closed(self) -> None:
        """Only changed settings consult their own contact or group protection policy."""
        contact_policies = (('Message logging', 'auth_contact_message_logging'),
                            ('Respect whisper messages', 'auth_contact_message_logging'),
                            ('Respect self-destructing messages', 'auth_contact_message_logging'),
                            ('Respect message-deletion requests', 'auth_contact_message_logging'),
                            ('Self-destructing messages', 'auth_self_destruct_msg_timer'),
                            ('File reception', 'auth_contact_file_reception'),
                            ('Unread messages counter', 'auth_contact_notifications'),
                            ('Message preview', 'auth_contact_message_preview'),
                            ('Nickname', 'auth_contact_nickname'),
                            ('Block contact', 'auth_block_contact'))
        group_policies = (('Group name', 'auth_group_name'), ('Members added', 'auth_group_members'),
                          ('Members removed', 'auth_group_members'),
                          ('Message logging', 'auth_contact_message_logging'),
                          ('Unread messages counter', 'auth_contact_notifications'),
                          ('Message preview', 'auth_contact_message_preview'))
        for require_authentication, policies in ((self.window._contact_changes_require_authentication, contact_policies),
                                                  (self.window._group_changes_require_authentication, group_policies)):
            self.assertFalse(require_authentication(()))
            other_changes = (SettingChangePreview('Other setting', 'Old', 'New'),)
            for label, policy in policies:
                with self.subTest(label=label, policy=policy):
                    changes = (SettingChangePreview(label, 'Old', 'New'),)
                    self.assertFalse(require_authentication(changes))
                    with patch.object(self.settings, policy, True):
                        self.assertTrue(require_authentication(changes))
                        self.assertFalse(require_authentication(other_changes))
                        self.assertTrue(require_authentication(other_changes + changes))
            self.window._backend = None
            self.assertTrue(require_authentication((SettingChangePreview('Nickname', 'Old', 'New'),)))
            self.window._backend = self.backend

    def test_structural_action_policies_are_independent(self) -> None:
        """Contact and group actions use separate settings fields."""
        contact_policies: tuple[tuple[ContactAction, str], ...] = (
            ('change_address', 'auth_contact_address'),
            ('copy_address', 'auth_copy_contact_address'),
            ('block_contact', 'auth_block_contact'),
            ('start_new_key_exchange', 'auth_start_key_exchange'),
            ('export_logs', 'ask_password_for_log_access'),
            ('remove_logs', 'auth_remove_logs'),
            ('remove_contact', 'auth_remove_contact'),
        )
        for action, policy in contact_policies:
            with self.subTest(action=action):
                self.assertFalse(self.window.contact_action_requires_authentication(action))
                with patch.object(self.settings, policy, True):
                    self.assertTrue(self.window.contact_action_requires_authentication(action))

        group_policies: tuple[tuple[GroupAction, str], ...] = (
            ('change_name', 'auth_group_name'),
            ('change_members', 'auth_group_members'),
            ('remove_group', 'auth_remove_group'),
        )
        for group_action, policy in group_policies:
            with self.subTest(action=group_action):
                self.assertFalse(self.window.group_action_requires_authentication(group_action))
                with patch.object(self.settings, policy, True):
                    self.assertTrue(self.window.group_action_requires_authentication(group_action))
        self.window._backend = None
        self.assertTrue(self.window.contact_action_requires_authentication('remove_contact'))
        self.assertTrue(self.window.group_action_requires_authentication('remove_group'))

    def test_address_change_authenticates_before_opening_the_captured_contacts_replacement(self) -> None:
        """Keep canceled changes editable and retain Alice through a later Bob selection."""
        self.settings.auth_contact_address = True
        editor = self.contact_editor()
        editor._nick.setText('Bob')
        with patch.object(TransmitterMainWindow, 'open_contact_address_change') as open_view:
            QTest.mouseClick(editor.change_address_button, Qt.MouseButton.LeftButton)
            prompt = self.authentication()
            self.assertIn('Enter a replacement address for this contact.',
                          [label.text() for label in prompt.findChildren(QLabel)])
            self.assertEqual(prompt.ARROW_EDGE, 'bottom')
            self.assertEqual(prompt.arrow_alignment, 'center')
            self.assertFalse(editor.isEnabled())
            open_view.assert_not_called()
            prompt.reject()
            self.assertEqual(editor._status.text(), 'Address change authentication canceled.')
            self.assertTrue(editor.isEnabled())
            self.assertIs(self.window._contact_settings_card, editor)
            open_view.assert_not_called()
            QTest.mouseClick(editor.change_address_button, Qt.MouseButton.LeftButton)
            self.select(self.bob.address)
            self.authorize()
            open_view.assert_called_once_with(self.alice.address)
            self.backend.authenticate_master_password.assert_called_once_with('Exact password')

    def test_unprotected_address_change_opens_without_authentication(self) -> None:
        """Honor the account policy without substituting another contact action's policy."""
        self.settings.auth_start_key_exchange = True
        editor = self.contact_editor()
        with patch.object(TransmitterMainWindow, 'open_contact_address_change') as open_view:
            QTest.mouseClick(editor.change_address_button, Qt.MouseButton.LeftButton)
            open_view.assert_called_once_with(self.alice.address)
        self.assertIsNone(self.window._action_authentication_popover)
        self.backend.authenticate_master_password.assert_not_called()

    def test_blocking_renders_only_the_backend_confirmed_state_in_matching_editor(self) -> None:
        """Update the contact and open toggle from the returned state, including a refused block."""
        editor = self.contact_editor()
        for requested, confirmed in ((True, True), (False, False), (True, False)):
            with self.subTest(requested=requested, confirmed=confirmed):
                self.backend.set_contact_blocked.reset_mock()
                result = replace(self.alice, is_blocked=confirmed)
                self.backend.set_contact_blocked.return_value = result
                editor.set_status('Previous error')

                self.window.set_contact_blocked(self.alice.address, requested)

                self.backend.set_contact_blocked.assert_called_once_with(self.alice.address, requested)
                self.assertIs(self.contacts[self.alice.address], result)
                self.assertEqual(editor.is_blocked, confirmed)
                self.assertEqual(editor._status.text(), '')
                self.assertEqual(self.window.status_text, 'Contact is blocked' if confirmed else 'Contact is unblocked')
                self.assertFalse(self.window.message_input.isEnabled())
                self.assertIs(self.contacts[self.bob.address], self.bob)
                self.assertIs(self.window._contact_settings_card, editor)
                self.window.close_contact_settings_card()
                self.assertEqual(self.window.message_input.isEnabled(), not confirmed)
                editor = self.contact_editor()

    def test_copy_address_requires_approval_and_preserves_the_editors_address(self) -> None:
        """Keep the clipboard unchanged until approval and copy Alice after Bob is selected."""
        self.settings.auth_copy_contact_address = True
        editor = self.contact_editor()
        self.app.clipboard().setText('Previous clipboard')
        QTest.mouseClick(editor.copy_address_button, Qt.MouseButton.LeftButton)
        prompt = self.authentication()
        self.assertFalse(editor.isEnabled())
        self.assertEqual(prompt.ARROW_EDGE, 'bottom')
        self.assertEqual(prompt.arrow_alignment, 'right')
        self.assertEqual(self.app.clipboard().text(), 'Previous clipboard')
        prompt.reject()
        self.assertEqual(editor._status.text(), 'Address copy authentication canceled.')
        self.assertTrue(editor.isEnabled())
        self.assertEqual(self.app.clipboard().text(), 'Previous clipboard')

        QTest.mouseClick(editor.copy_address_button, Qt.MouseButton.LeftButton)
        self.select(self.bob.address)
        self.authorize()
        self.backend.authenticate_master_password.assert_called_once_with('Exact password')
        self.assertEqual(self.app.clipboard().text(), self.alice.address)
        self.assertTrue(editor.isEnabled())

        self.settings.auth_copy_contact_address = False
        self.app.clipboard().setText('Previous clipboard')
        self.window.copy_address_from_contact_settings(editor, self.bob.address)
        self.assertEqual(self.app.clipboard().text(), 'Previous clipboard')
        QTest.mouseClick(editor.copy_address_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.app.clipboard().text(), self.alice.address)
        self.assertIsNone(self.window._action_authentication_popover)
        self.backend.authenticate_master_password.assert_called_once()

    def test_blocking_requires_approval_and_keeps_the_requested_contact(self) -> None:
        """Authorize blocking and unblocking only after displaying the exact state change."""
        self.settings.auth_block_contact = True
        editor = self.contact_editor()
        for blocked in (True, False):
            with self.subTest(blocked=blocked):
                self.backend.set_contact_blocked.reset_mock()
                self.backend.set_contact_blocked.return_value = replace(self.alice, is_blocked=blocked)
                self.window.set_contact_blocked(self.alice.address, blocked)
                prompt = self.authentication()
                self.assertEqual([label.text() for label in prompt.change_names], ['Block contact'])
                self.assertEqual([label.text() for label in prompt.previous_values], ['Off' if blocked else 'On'])
                self.assertEqual([label.text() for label in prompt.new_values], ['On' if blocked else 'Off'])
                self.backend.set_contact_blocked.assert_not_called()
                prompt.reject()
                self.assertEqual(self.window.status_text, 'Contact blocking authentication canceled.')
                self.assertEqual(self.contacts[self.alice.address].is_blocked, not blocked)
                self.backend.set_contact_blocked.assert_not_called()

                self.window.set_contact_blocked(self.alice.address, blocked)
                self.select(self.bob.address)
                self.authorize()
                self.backend.set_contact_blocked.assert_called_once_with(self.alice.address, blocked)
                self.assertEqual(self.contacts[self.alice.address].is_blocked, blocked)
                self.assertFalse(self.contacts[self.bob.address].is_blocked)
                self.assertEqual(editor.is_blocked, blocked)
                self.assertEqual(editor.protected_setting_changes(), ())

    def test_blocking_rejects_a_missing_contact_or_backend_lost_during_authentication(self) -> None:
        """Leave contact state unchanged when the requested contact or backend is unavailable."""
        self.window.set_contact_blocked('Missing address', True)
        self.assertEqual(self.window.status_text, 'Contact no longer exists.')
        self.backend.set_contact_blocked.assert_not_called()

        self.settings.auth_block_contact = True
        editor = self.contact_editor()
        self.window.set_contact_blocked(self.alice.address, True)
        self.window._backend = None
        self.authorize()
        self.backend.set_contact_blocked.assert_not_called()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertEqual(editor._status.text(), 'Transmitter backend is not ready')
        self.assertFalse(editor.is_blocked)
        self.assertIs(self.contacts[self.alice.address], self.alice)

    def test_blocking_save_remains_protected_after_context_menu_changes(self) -> None:
        """Use the confirmed blocking state as the baseline for later authenticated Save changes."""
        editor = self.contact_editor()
        self.backend.set_contact_blocked.return_value = replace(self.alice, is_blocked=True)
        self.window.set_contact_blocked(self.alice.address, True)
        self.backend.set_contact_blocked.reset_mock()
        self.settings.auth_block_contact = True
        editor._block_contact_toggle.setChecked(False)
        editor.save_button.click()
        self.assertEqual([label.text() for label in self.authentication().change_names], ['Block contact'])
        self.backend.change_contact_details.assert_not_called()
        self.backend.set_contact_blocked.assert_not_called()
        self.authentication().reject()
        self.assertTrue(self.contacts[self.alice.address].is_blocked)
        self.assertFalse(editor.is_blocked)

        self.backend.change_contact_details.return_value = replace(self.alice, is_blocked=True)
        self.backend.set_contact_blocked.return_value = self.alice
        editor.save_button.click()
        self.authorize()
        self.backend.change_contact_details.assert_called_once()
        self.backend.set_contact_blocked.assert_called_once_with(self.alice.address, False)
        self.assertIs(self.contacts[self.alice.address], self.alice)
        self.assertIsNone(self.window._contact_settings_card)

    def test_blocking_another_contact_keeps_open_editor_draft_and_status(self) -> None:
        """Keep Alice's settings untouched when Bob's context-menu request succeeds or fails."""
        editor = self.contact_editor()
        editor.set_status('Alice draft')
        result = replace(self.bob, is_blocked=True)
        self.backend.set_contact_blocked.return_value = result
        self.window.set_contact_blocked(self.bob.address, True)
        self.backend.set_contact_blocked.assert_called_once_with(self.bob.address, True)
        self.assertIs(self.contacts[self.bob.address], result)

        self.backend.set_contact_blocked.reset_mock()
        self.backend.set_contact_blocked.side_effect = OSError('Save failed')
        self.window.set_contact_blocked(self.bob.address, False)
        self.backend.set_contact_blocked.assert_called_once_with(self.bob.address, False)
        self.assertIs(self.contacts[self.bob.address], result)
        self.assertIs(self.contacts[self.alice.address], self.alice)
        self.assertFalse(editor.is_blocked)
        self.assertEqual(editor._status.text(), 'Alice draft')
        self.assertEqual(self.window.status_text, 'Save failed')
        self.assertFalse(self.window.message_input.isEnabled())
        self.assertIs(self.window._contact_settings_card, editor)
        self.window.close_contact_settings_card()
        self.assertTrue(self.window.message_input.isEnabled())

    def test_failed_blocking_restores_matching_toggle_and_keeps_confirmed_contact_state(self) -> None:
        """Contain expected backend failures and restore either prior blocking state."""
        editor = self.contact_editor()
        for previous in (False, True):
            for error in (KeyError('Missing contact'), OSError('Disk full'), RuntimeError('Not ready'),
                          SoftError('Blocked request failed', output=False), ValidationError('Invalid state'),
                          ValueError('Bad state')):
                with self.subTest(previous=previous, error=type(error).__name__):
                    stored = replace(self.alice, is_blocked=previous)
                    self.window.apply_contact_display(stored)
                    editor.set_contact_blocked(not previous)
                    self.backend.set_contact_blocked.reset_mock()
                    self.backend.set_contact_blocked.side_effect = error
                    with patch.object(ContactListMixin, 'apply_contact_display') as apply_display:
                        self.window.set_contact_blocked(self.alice.address, not previous)

                    self.backend.set_contact_blocked.assert_called_once_with(self.alice.address, not previous)
                    apply_display.assert_not_called()
                    self.assertIs(self.contacts[self.alice.address], stored)
                    self.assertEqual(editor.is_blocked, previous)
                    self.assertEqual(editor._status.text(), str(error))
                    self.assertEqual(self.window.status_text, str(error))
                    self.assertFalse(self.window.message_input.isEnabled())
                    self.assertIs(self.window._contact_settings_card, editor)
                    self.window.close_contact_settings_card()
                    self.assertEqual(self.window.message_input.isEnabled(), not previous)
                    editor = self.contact_editor()

    def test_blocking_without_editor_updates_display_and_contains_missing_backend(self) -> None:
        """Allow context-menu blocking without a settings editor and report an unavailable backend."""
        result = replace(self.alice, is_blocked=True)
        self.backend.set_contact_blocked.return_value = result
        self.window.set_contact_blocked(self.alice.address, True)
        self.backend.set_contact_blocked.assert_called_once_with(self.alice.address, True)
        self.assertIs(self.contacts[self.alice.address], result)
        self.assertIsNone(self.window._contact_settings_card)
        self.assertEqual(self.window.status_text, 'Contact is blocked')

        self.backend.set_contact_blocked.reset_mock()
        self.window._backend = None
        self.window.set_contact_blocked(self.alice.address, False)
        self.backend.set_contact_blocked.assert_not_called()
        self.assertIs(self.contacts[self.alice.address], result)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_contact_save_authenticates_then_commits_alice_after_selection_changes(self) -> None:
        """Authenticate only actual changes and preserve the editor's account through a Bob selection."""
        self.settings.auth_contact_nickname = True
        editor = self.contact_editor()
        editor._nick.setText('Alicia')
        QTest.mouseClick(editor.save_button, Qt.MouseButton.LeftButton)
        prompt = self.authentication()
        self.assertEqual([label.text() for label in prompt.change_names], ['Nickname'])
        self.assertEqual([label.text() for label in prompt.previous_values], ['Alice'])
        self.assertEqual([label.text() for label in prompt.new_values], ['Alicia'])
        self.assertEqual(prompt.ARROW_EDGE, 'top')
        self.assertEqual(prompt.arrow_alignment, 'right')
        self.assertFalse(editor.isEnabled())
        self.backend.change_contact_details.assert_not_called()
        self.select(self.bob.address)
        self.authorize()
        self.backend.change_contact_details.assert_called_once_with(
            self.alice.address, 'Alicia',
            log_messages              = editor.log_messages,
            file_reception            = editor.file_reception,
            notifications             = editor.notifications,
            show_message_preview      = editor.show_message_preview,
            respect_whisper_msg       = True,
            respect_self_destruct_msg = True,
            respect_msg_del_req       = True,
            self_destruct_msg_timer   = editor.self_destruct_msg_timer)
        self.backend.authenticate_master_password.assert_called_once_with('Exact password')
        self.assertIsNone(self.window._contact_settings_card)
        self.assertEqual(self.contacts[self.alice.address].nick, 'Alicia')
        self.assertEqual(self.contacts[self.bob.address].nick, 'Bob')

    def test_contact_save_cancel_and_backend_failure_leave_editor_open(self) -> None:
        """Canceled authentication cannot mutate settings; a later failed direct save remains editable."""
        self.settings.auth_contact_nickname = True
        editor = self.contact_editor()
        editor._nick.setText('Alicia')
        editor.save_button.click()
        self.authentication().reject()
        self.assertEqual(editor._status.text(), 'Authentication canceled.')
        self.assertTrue(editor.isEnabled())
        self.backend.change_contact_details.assert_not_called()
        self.settings.auth_contact_nickname = False
        self.backend.change_contact_details.side_effect = RuntimeError('Save rejected')
        editor.save_button.click()
        self.assertEqual(editor._status.text(), 'Save rejected')
        self.assertIs(self.window._contact_settings_card, editor)
        self.assertEqual(self.contacts[self.alice.address].nick, 'Alice')

    def test_contact_boolean_changes_are_previewed_and_authentication_precedes_save(self) -> None:
        """Display exact old/new preferences and leave the backend untouched until approval."""
        self.settings.auth_contact_message_logging = True
        self.settings.auth_contact_file_reception = True
        editor = self.contact_editor()
        editor._log_messages.setChecked(False)
        editor._file_reception.setCurrentIndex(editor._file_reception.findData(int(FileReceptionMode.REJECT_AUTOMATICALLY)))
        editor.save_button.click()
        prompt = self.authentication()
        self.assertEqual([label.text() for label in prompt.change_names], ['Message logging', 'File reception'])
        self.assertEqual([label.text() for label in prompt.previous_values], ['On', 'Accept automatically'])
        self.assertEqual([label.text() for label in prompt.new_values], ['Off', 'Reject automatically'])
        self.backend.change_contact_details.assert_not_called()
        self.authorize()
        self.backend.change_contact_details.assert_called_once_with(
            self.alice.address, 'Alice',
            log_messages              = False,
            file_reception            = FileReceptionMode.REJECT_AUTOMATICALLY,
            notifications             = True,
            show_message_preview      = False,
            respect_whisper_msg       = True,
            respect_self_destruct_msg = True,
            respect_msg_del_req       = True,
            self_destruct_msg_timer   = 0)

    def test_contact_preview_requires_approval_and_saves_the_captured_contacts_value(self) -> None:
        """Authorize both preview values for Alice even when selection changes to Bob."""
        self.settings.auth_contact_message_preview = True
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.backend.change_contact_details.reset_mock()
                self.contacts[self.alice.address] = replace(self.alice, show_message_preview=not enabled)
                result = replace(self.alice, show_message_preview=enabled)
                self.backend.change_contact_details.return_value = result
                self.select(self.alice.address)
                editor = self.contact_editor()
                self.assertEqual(editor.show_message_preview, not enabled)
                editor._show_message_preview.setChecked(enabled)
                editor.save_button.click()
                prompt = self.authentication()
                self.assertEqual([label.text() for label in prompt.change_names], ['Message preview'])
                self.assertEqual([label.text() for label in prompt.previous_values], ['Off' if enabled else 'On'])
                self.assertEqual([label.text() for label in prompt.new_values], ['On' if enabled else 'Off'])
                self.backend.change_contact_details.assert_not_called()
                prompt.reject()
                self.assertTrue(editor.isEnabled())
                self.assertEqual(self.contacts[self.alice.address].show_message_preview, not enabled)
                self.backend.change_contact_details.assert_not_called()

                editor.save_button.click()
                self.select(self.bob.address)
                self.authorize()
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
                self.assertIs(self.contacts[self.alice.address], result)
                self.assertFalse(self.contacts[self.bob.address].show_message_preview)
                self.assertIsNone(self.window._contact_settings_card)

    def test_contact_action_uses_password_or_confirmation_and_cancellation_is_inert(self) -> None:
        """Approval is required under either policy; rejection never invokes the captured action."""
        editor = self.contact_editor()
        action = Mock()
        for protected in (True, False):
            with self.subTest(protected=protected):
                self.settings.auth_remove_logs = protected
                self.window.authenticate_or_confirm_contact_action(
                    popover         = editor,
                    action          = 'remove_logs',
                    anchor          = editor.remove_logs_button,
                    on_authorized   = action,
                    title           = 'Remove logs',
                    description     = 'Remove Alice logs.',
                    confirm_text    = 'Remove logs',
                    arrow_alignment = 'center')
                prompt = self.authentication() if protected else self.confirmation()
                self.assertEqual(prompt.ARROW_EDGE, 'bottom')
                self.assertEqual(prompt.arrow_alignment, 'center')
                prompt.reject()
                self.assertEqual(editor._status.text(), 'Action canceled.')
                action.assert_not_called()
                self.window.authenticate_or_confirm_contact_action(
                    popover         = editor,
                    action          = 'remove_logs',
                    anchor          = editor.remove_logs_button,
                    on_authorized   = action,
                    title           = 'Remove logs',
                    description     = 'Remove Alice logs.',
                    confirm_text    = 'Remove logs',
                    arrow_alignment = 'center')
                if protected:
                    self.authorize()
                else:
                    self.confirmation().confirm_button.click()
                action.assert_called_once_with()
                action.reset_mock()

    def test_group_save_authentication_and_direct_commit_preserve_group_identity(self) -> None:
        """Apply the group returned by the backend after authorization and refresh its selector."""
        editor = self.group_editor()
        editor._name.setText('Best friends')
        editor._set_member_selected(self.alice.address, False)
        editor._set_member_selected(self.bob.address, True)
        self.settings.auth_group_members = True
        editor.save_button.click()
        self.assertEqual([label.text() for label in self.authentication().change_names],
                         ['Group name', 'Members added', 'Members removed'])
        self.assertFalse(editor.content.isEnabled())
        self.backend.change_group_details.assert_not_called()
        self.authentication().reject()
        self.assertEqual(editor._status.text(), 'Authentication canceled.')
        editor.save_button.click()
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh:
            self.authorize()
            refresh.assert_called_once_with(select_address=self.window.group_selector(self.group.group_id))
        self.backend.change_group_details.assert_called_once_with(
            self.group.group_id, 'Best friends', [self.bob.address],
            log_messages=True, notifications=True, show_message_preview=False)
        self.assertEqual(self.window.status_text, "Updated group 'Best friends'")
        self.assertIsNone(self.window._group_details_popover)
        self.settings.auth_group_members = False
        direct = self.group_editor()
        direct._name.setText('Best friends')
        with patch.object(ContactListMixin, 'refresh_contacts'):
            direct.save_button.click()
        self.assertEqual(self.backend.change_group_details.call_count, 2)

    def test_group_preview_requires_approval_and_saves_the_captured_groups_value(self) -> None:
        """Protect group preview changes with the stored policy while retaining the original group identity."""
        self.settings.auth_contact_message_preview = True
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.backend.change_group_details.reset_mock()
                self.groups[self.group.group_id] = replace(self.group, show_message_preview=not enabled)
                result = replace(self.group, show_message_preview=enabled)
                self.backend.change_group_details.return_value = result
                editor = self.group_editor()
                self.assertEqual(editor._show_message_preview.isChecked(), not enabled)
                editor._show_message_preview.setChecked(enabled)
                editor.save_button.click()
                prompt = self.authentication()
                self.assertEqual([label.text() for label in prompt.change_names], ['Message preview'])
                self.assertEqual([label.text() for label in prompt.previous_values], ['Off' if enabled else 'On'])
                self.assertEqual([label.text() for label in prompt.new_values], ['On' if enabled else 'Off'])
                self.backend.change_group_details.assert_not_called()
                prompt.reject()
                self.assertTrue(editor.content.isEnabled())
                self.assertEqual(self.groups[self.group.group_id].show_message_preview, not enabled)
                self.backend.change_group_details.assert_not_called()

                editor.save_button.click()
                self.select(self.window.group_selector(self.other_group.group_id))
                with patch.object(ContactListMixin, 'refresh_contacts') as refresh:
                    self.authorize()
                    refresh.assert_called_once_with(select_address=self.window.group_selector(self.group.group_id))
                self.backend.change_group_details.assert_called_once_with(
                    self.group.group_id, 'Friends', [self.alice.address],
                    log_messages=True, notifications=True, show_message_preview=enabled)
                self.assertIs(editor.updated_group, result)
                self.assertFalse(self.groups[self.other_group.group_id].show_message_preview)
                self.assertIsNone(self.window._group_details_popover)

    def test_group_remove_uses_own_policy_and_captured_group(self) -> None:
        """Authorize a group removal while another group is browsed, without duplicate commitment."""
        editor = self.group_editor()
        self.settings.auth_remove_group = True
        editor.remove_button.click()
        self.assertIn("Delete group 'Friends'.", [label.text() for label in self.authentication().findChildren(QLabel)])
        self.authentication().reject()
        self.assertEqual(editor._status.text(), 'Group deletion canceled.')
        self.backend.remove_group.assert_not_called()
        editor.remove_button.click()
        self.select(self.window.group_selector(self.other_group.group_id))
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh, \
                patch.object(EphemeralMsgLogMixin, 'clear_message_history') as clear:
            self.authorize()
            clear.assert_called_once_with(self.window.group_selector(self.group.group_id))
            refresh.assert_called_once_with()
        self.backend.remove_group.assert_called_once_with(self.group.group_id)
        self.settings.auth_remove_group = False
        unprotected = self.group_editor()
        unprotected.remove_button.click()
        self.confirmation().reject()
        self.assertEqual(unprotected._status.text(), 'Group deletion canceled.')
        unprotected.remove_button.click()
        with patch.object(ContactListMixin, 'refresh_contacts'), patch.object(EphemeralMsgLogMixin, 'clear_message_history'):
            self.confirmation().confirm_button.click()
        self.assertEqual(self.backend.remove_group.call_count, 2)
        missing = self.group_editor()
        self.groups.pop(self.group.group_id)
        missing.remove_button.click()
        self.assertIn(f"Delete group '{self.group.group_id}'.",
                      [label.text() for label in self.confirmation().findChildren(QLabel)])
        self.confirmation().reject()

    def test_group_removal_question_rejects_by_default_and_runs_callbacks_once(self) -> None:
        """Default No retains the group; Yes queues the exact group and clears only its history."""
        done = Mock()
        success = Mock()
        self.window.remove_group_for_id(self.group.group_id, display_name='Captured name',
                                         on_success=success, on_done=done)
        question = self.window.findChildren(QMessageBox)[-1]
        self.assertIn('Captured name', question.text())
        self.assertIs(question.defaultButton(), question.button(QMessageBox.StandardButton.No))
        question.button(QMessageBox.StandardButton.No).click()
        self.assertEqual(self.window.status_text, 'Group deletion canceled.')
        done.assert_called_once_with()
        success.assert_not_called()
        self.backend.remove_group.assert_not_called()
        self.window.remove_group_for_id(self.group.group_id)
        self.window.findChildren(QMessageBox)[-1].button(QMessageBox.StandardButton.No).click()
        self.window.remove_group_for_id(self.group.group_id)
        with patch.object(ContactListMixin, 'refresh_contacts'), patch.object(EphemeralMsgLogMixin, 'clear_message_history'):
            self.window.findChildren(QMessageBox)[-1].button(QMessageBox.StandardButton.Yes).click()
        self.backend.remove_group.assert_called_once_with(self.group.group_id)
        with patch.object(ContactListMixin, 'refresh_contacts'), patch.object(EphemeralMsgLogMixin, 'clear_message_history'):
            self.window.remove_group_for_id(self.other_group.group_id, on_success=success, on_done=done, confirm=False)
        success.assert_called_once_with()
        self.assertEqual(done.call_count, 2)

    def test_group_removal_failures_do_not_clear_history_or_report_success(self) -> None:
        """Backend errors, missing backend and a removed cached group finish without mutation."""
        done = Mock()
        success = Mock()
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh, \
                patch.object(EphemeralMsgLogMixin, 'clear_message_history') as clear:
            self.backend.remove_group.side_effect = OSError('Removal failed')
            self.window.remove_group_for_id(self.group.group_id, on_done=done, on_success=success, confirm=False)
            self.assertEqual(self.window.status_text, 'Removal failed')
            self.window.remove_group_for_id(self.group.group_id, confirm=False)
            self.groups.pop(self.group.group_id)
            self.window.remove_group_for_id(self.group.group_id, on_done=done)
            self.window.remove_group_for_id(self.group.group_id)
            self.assertIn('Unknown group', self.window.status_text)
            self.window._backend = None
            self.window.remove_group_for_id(self.other_group.group_id, on_done=done)
            self.window.remove_group_for_id(self.other_group.group_id)
            self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
            refresh.assert_not_called()
            clear.assert_not_called()
        self.assertEqual(done.call_count, 3)
        success.assert_not_called()


if __name__ == '__main__':
    unittest.main()
