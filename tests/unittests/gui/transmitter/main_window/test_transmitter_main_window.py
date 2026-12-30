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

from collections.abc import Callable
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from typing import cast, ClassVar, Optional as O
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt, QTime
from PySide6.QtGui import QTextCursor, QContextMenuEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QWidgetAction

from src.backend.transmitter.commands.management.contact_models import ContactDisplay, contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay, group_display_from_group
from src.backend.transmitter.commands.management.manage_logs import LogAccessDisplay, MessageHistoryDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDeletionImpact, ProfileDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.profile import ProfileScheduleRow
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import KexMethod
from src.common.types_custom import BoolLogMessages, BoolShowNotifications, BytesMessageID, IntOrderNoPinned
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import ACCENT
from src.gui.common.widgets.buttons import ActionButton
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.complete_migration_popover import CompleteMigrationPopover
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice, SelectProfileDialog
from src.gui.transmitter.contact_management.contact_details.change_contact_address_view import ChangeContactAddressView
from src.gui.transmitter.create_profile_popover import CreateProfilePopover
from src.gui.transmitter.delete_profile_popover import DeleteProfilePopover
from src.gui.transmitter.main_window.conversation_pane.contact_selection import ContactSelectionMixin
from src.gui.transmitter.main_window.conversation_pane.conversation_state import ConversationStateMixin
from src.gui.transmitter.main_window.conversation_pane.forward_message_panel import ForwardMessagePanel
from src.gui.transmitter.main_window.conversation_pane.message_composer_commands import ComposerCommandsMixin
from src.gui.transmitter.main_window.conversation_pane.message_search_popover import MessageSearchPopover
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.profile_migration_view import ProfileMigrationView
from src.gui.transmitter.profile_settings_dialog import ProfileSettingsDialog
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationMixin, ActionAuthenticationPopover
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from tests.factories import create_contact


class TestTransmitterMainWindow(unittest.TestCase):
    """Protect concrete page composition and profile-bound commands through native widgets."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt while page owners and their native dialogs are alive."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare distinct profile snapshots and a backend without database or worker I/O."""
        self.work_id, self.home_id, self.new_id = 'a' * 64, 'b' * 64, 'c' * 64
        self.active_id = self.work_id
        self.rows = [ProfileDisplay(self.work_id, 'Work', 'a' * 56, 'U:worka', True, False, True,
                                    'Europe/Helsinki', (ProfileScheduleRow(),) * 7),
                     ProfileDisplay(self.home_id, 'Home', 'b' * 56, 'U:homeb', False, True, False,
                                    'America/New_York', (ProfileScheduleRow(),) * 7)]
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(**asdict(GuiDisplaySettings()), traffic_masking=False,
                                     message_text_contrast=63, load_message_log_automatically=False,
                                     ask_password_for_log_access=False, auth_start_key_exchange=False,
                                     auth_create_profile=False, auth_delete_profile=False,
                                     auth_profile_settings=False, auth_profile_online=False, auth_migrate_profile=False)
        self.backend.list_profiles.side_effect = self.profiles
        self.backend.select_profile.side_effect = self.select_profile
        self.backend.list_contacts.return_value = []
        self.backend.list_groups.return_value = []
        self.backend.get_emoji_favorites.return_value = []
        self.backend.create_profile.side_effect = self.create_profile
        self.backend.profile_deletion_impact.return_value = ProfileDeletionImpact(0, 0, 2, 3)
        self.window = TransmitterMainWindow()
        self.window.resize(1100, 750)
        self.window.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Retire native workflows and owned overlays before destroying their page."""
        self.window.clear_embedded_add_contact_form(remove_placeholder=True)
        self.window.clear_embedded_key_exchange(remove_add_placeholder=True)
        self.window.clear_profile_selection(committed=True)
        for dialog in (self.window._create_profile_popover, self.window._delete_profile_popover,
                       self.window._profile_settings_dialog):
            if dialog is not None:
                dialog.reject()
        self.window._close_profile_migration()
        self.window._close_contact_address_change()
        self.window.close_complete_migration_popover()
        self.window._backend = None
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def profiles(self) -> list[ProfileDisplay]:
        """Expose backend-confirmed active identity independently of sidebar position."""
        return [replace(row, active=row.profile_pub_key == self.active_id) for row in self.rows]

    def select_profile(self, profile_id: str) -> None:
        """Model the backend selecting only a known profile."""
        if profile_id not in {row.profile_pub_key for row in self.rows}:
            raise ValidationError('Unknown profile')
        self.active_id = profile_id

    def create_profile(self, name: str) -> ProfileDisplay:
        """Publish a distinct backend-allocated profile without implicitly selecting it."""
        row = replace(self.rows[0], profile_pub_key=self.new_id, name=name, active=False)
        self.rows.append(row)
        return row

    def attach(self) -> None:
        """Attach the real page through its public authenticated backend boundary."""
        self.window.set_backend(self.backend)
        self.app.processEvents()

    def open_draft(self, *, new: bool = False) -> AddContactDialog:
        """Advance a real embedded profile form and retain its distinct account draft."""
        self.window.open_select_profile_dialog()
        chooser = cast(SelectProfileDialog, self.window.active_profile_selection_dialog)
        if new:
            chooser.new_radio.click()
            chooser.name_input.setText('Dedicated')
        else:
            chooser.existing_radio.click()
            chooser.profile_combo.setCurrentIndex(chooser.profile_combo.findData(self.work_id))
        self.window.submit_add_contact_from_header()
        draft = cast(AddContactDialog, self.window.active_add_contact_dialog)
        draft._nick.setText('New Friend')
        draft._address.set_address_text('abc')
        return draft

    def prepare_profile_contacts(self) -> None:
        """Bind real contact and profile identities to the backend's migration snapshots."""
        self.alice = create_contact()
        self.destination = create_contact(profile_name='Home').profile_pub_key
        new_profile = create_contact(profile_name='Dedicated').profile_pub_key
        self.work_id = self.alice.profile_pub_key.public_bytes_raw.hex()
        self.home_id = self.destination.public_bytes_raw.hex()
        self.new_id = new_profile.public_bytes_raw.hex()
        self.active_id = self.work_id
        self.rows = [replace(self.rows[0], profile_pub_key=self.work_id),
                     replace(self.rows[1], profile_pub_key=self.home_id)]
        profiles = {self.work_id: self.alice.profile_pub_key, self.home_id: self.destination, self.new_id: new_profile}
        self.backend.get_profile_public_key.side_effect = profiles.__getitem__
        self.backend.get_profile_contacts.return_value = [self.alice]
        self.backend.onion_service = Mock(profiles=Mock(active_profile_pub_key=self.alice.profile_pub_key))
        self.backend.list_contacts.return_value = [contact_display_from_contact(self.alice)]
        self.backend.select_contact.return_value = contact_display_from_contact(self.alice)
        self.backend.get_pending_migration.return_value = None
        self.backend.awaits_relay_address_code.return_value = False
        self.backend.awaits_receiver_migration_code.return_value = False
        self.attach()
        self.window.contacts_widget.setCurrentRow(0)

    def address_change_view(self) -> ChangeContactAddressView:
        """Open the selected contact's actual replacement-account form."""
        self.window.open_contact_address_change(self.alice.onion_address)
        view = self.window._contact_address_change_view
        assert isinstance(view, ChangeContactAddressView)
        return view

    def prepare_order_recipients(self) -> Group:
        """Bind sidebar selectors to stored contact and group objects."""
        self.prepare_profile_contacts()
        group = Group(GroupName('Friends'), GroupID(b'FRND'), BoolLogMessages(True), BoolShowNotifications(True),
                      [self.alice], Mock(max_number_of_group_members=3), lambda: None, self.alice.profile_pub_key)
        self.backend.contact_list = Mock()
        self.backend.group_list   = Mock()
        self.backend.contact_list.get_contact_by_address_or_nick.return_value = self.alice
        self.backend.group_list.get_group_by_id.return_value = group
        self.backend.list_groups.return_value = [group_display_from_group(group)]
        self.window.refresh_contacts(emit_selection=False)
        return group

    def migration_popover(self) -> CompleteMigrationPopover:
        """Require the currently owned migration confirmation controls."""
        popover = self.window._complete_migration_handle.popover
        assert isinstance(popover, CompleteMigrationPopover)
        return popover

    def prepare_pending_migration(self) -> DatagramMigrationRequest:
        """Expose a pending contact migration through the backend snapshot."""
        self.prepare_profile_contacts()
        record = MigrationRequestRecord(self.alice.profile_pub_key, self.destination, (self.alice.onion_pub_key,))
        request = DatagramMigrationRequest(record, recipient=self.alice.onion_pub_key)
        self.backend.get_pending_migration.return_value = request
        self.window.update_conversation_state()
        return request

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_composition_exposes_the_same_concrete_controls_to_feature_owners(self) -> None:
        """Feature interfaces share one pane, composer, transcript, and navigation graph."""
        window, pane = self.window, self.window.conversation_pane
        self.assertEqual(window.accent_color, ACCENT)
        self.assertIsNone(window.backend)
        self.assertIs(window.display_settings, window._display_settings)
        self.assertIs(window.chat_panel, pane)
        self.assertIs(window.conversation_title, pane.conversation_title)
        self.assertIs(window.message_view, pane.messages)
        self.assertIs(window.messages_viewport, pane.messages_viewport)
        self.assertIs(window.message_input, pane.message_input)
        self.assertIs(window.file_button, pane.file_button)
        self.assertIs(window.send_button, pane.send_button)
        self.assertIs(window.verification_button, pane.verification_button)
        self.assertIs(window.contacts_widget, window._contacts)
        self.assertIs(window.conversation_body, window._body)
        self.assertIs(window.program_logo, window._header_logo)
        self.assertIs(window.main_menu_button, window._main_menu_button)
        self.assertIs(window.add_menu_button, window._add_button)
        self.assertIs(window.system_log_button, window._system_log_button)
        self.assertIs(window.onion_service_restart, window._onion_service_restart)
        self.assertIs(window.message_completer.model(), window.message_completion_model)
        self.assertIs(window.message_completer.widget(), window.message_input)
        self.assertFalse(any(shortcut.isEnabled() for shortcut in window.return_shortcuts))
        self.assertEqual(len(window.return_shortcuts), 2)
        self.assertIsNone(window.traffic_masking_recipient)
        self.assertIsNone(window.message_history_notice_address)
        self.assertIsNone(window.active_group_dialog)
        self.assertEqual(window.appearance_header_controls, (window._lock_button, window._info_button))
        self.assertEqual(window.appearance_popup_menus, (None, None, None, None, pane.header.conversation_menu))
        self.assertEqual(window.appearance_overlays, ())
        self.assertEqual(window._body.count(), 2)
        self.assertFalse(window._body.childrenCollapsible())

    def test_profile_rows_keep_identity_accessibility_and_private_tooltips_distinct(self) -> None:
        """Optional truncated accounts appear in metadata and accessibility, never in tooltips."""
        for show_address in (True, False):
            with self.subTest(show_address=show_address):
                scope = ProfileAddressVisibility.PROFILE_LIST if show_address else ProfileAddressVisibility.HIDDEN
                self.window.set_display_settings(replace(GuiDisplaySettings(), show_truncated_profile_address_in=scope))
                self.window._backend = self.backend
                self.window.refresh_profiles()
                for index, row in enumerate(self.rows):
                    item = self.window._profiles.item(index)
                    state = 'online' if row.desired_online else 'offline'
                    self.assertEqual(item.data(Qt.ItemDataRole.UserRole), row.profile_pub_key)
                    self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), row.name)
                    self.assertEqual(item.data(RecipientListDelegate.META_ROLE), row.truncated_address if show_address else '')
                    self.assertEqual(item.data(RecipientListDelegate.STATUS_ROLE), row.desired_online)
                    self.assertEqual(item.toolTip(), f'Last requested state: {state}')
                    self.assertNotIn(row.onion_address, item.toolTip())
                    expected = f'{row.name}, {row.truncated_address}, last requested {state}' if show_address else f'{row.name}, last requested {state}'
                    self.assertEqual(item.data(Qt.ItemDataRole.AccessibleTextRole), expected)

    def test_profile_menus_separate_online_actions_from_settings_and_removal(self) -> None:
        """Offer the action that reverses each profile's requested online state."""
        for profile, text, variant in ((self.rows[0], 'Bring Profile Online', 'positive'),
                                       (self.rows[1], 'Take Profile Offline', 'gray')):
            with self.subTest(profile=profile.name):
                actions = self.window._build_profile_context_menu(profile).actions()
                online_button = cast(QPushButton, cast(QWidgetAction, actions[0]).defaultWidget())
                delete = cast(QPushButton, cast(QWidgetAction, actions[5]).defaultWidget())
                self.assertEqual(online_button.text(), text)
                self.assertEqual(online_button.property('variant'), variant)
                self.assertTrue(online_button.isEnabled())
                self.assertTrue(actions[2].isSeparator())
                self.assertEqual(actions[3].text(), 'Profile Settings')
                self.assertEqual(actions[4].text(), 'Migrate Profile')
                self.assertEqual(delete.text(), 'Delete Profile')
                self.assertEqual(delete.property('variant'), 'danger')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_header_emits_each_owner_request_once_and_status_retains_backend_feedback(self) -> None:
        """Native header controls do not duplicate lock or connection requests."""
        lock = QSignalSpy(self.window.lock_requested)
        connection = QSignalSpy(self.window.connection_view_requested)
        self.window._lock_button.click()
        self.window._info_button.click()
        self.assertEqual(lock.count(), 1)
        self.assertEqual(connection.count(), 1)
        self.window.set_status('Profile storage unavailable')
        self.assertEqual(self.window.status_text, 'Profile storage unavailable')

    def test_conversation_drop_uses_stored_uid_and_current_pinned_section(self) -> None:
        """Route contact and group drops without selecting the moved conversation."""
        group = self.prepare_order_recipients()
        selected = self.window.selected_address
        changed = QSignalSpy(self.window.contacts_widget.currentItemChanged)
        self.backend.select_contact.reset_mock()
        for pinned_order in (0, 2):
            self.alice.order_no_pinned = IntOrderNoPinned(pinned_order)
            group.order_no_pinned     = IntOrderNoPinned(pinned_order)
            self.backend.list_contacts.return_value = [contact_display_from_contact(self.alice)]
            self.backend.list_groups.return_value   = [group_display_from_group(group)]
            for selector, uid in ((self.alice.onion_address, WindowUID.for_contact(self.alice)),
                                  (self.window.group_selector(group.group_id.hr_value), WindowUID.for_group(group))):
                with self.subTest(selector=selector, pinned_order=pinned_order):
                    self.backend.move_conversation_to_index.reset_mock()
                    self.window._contacts.conversation_moved.emit(selector, 1)
                    self.backend.move_conversation_to_index.assert_called_once_with(uid, 1, pinned=pinned_order > 0)
                    self.assertEqual(self.window.selected_address, selected)
                    self.assertEqual(self.window.contacts_widget.currentItem().data(Qt.ItemDataRole.UserRole), selected)
        self.backend.contact_list.get_contact_by_address_or_nick.assert_called_with(self.alice.onion_address)
        self.backend.group_list.get_group_by_id.assert_called_with(group.group_id)
        self.backend.select_contact.assert_not_called()
        self.backend.select_group.assert_not_called()
        self.backend.select_profile.assert_not_called()
        self.assertEqual(changed.count(), 0)

    def test_conversation_drop_rejection_restores_rows_and_reports_the_error(self) -> None:
        """Discard previews after failed selector lookup or a rejected reorder command."""
        group = self.prepare_order_recipients()
        for selector, lookup in ((self.alice.onion_address, self.backend.contact_list.get_contact_by_address_or_nick),
                                 (self.window.group_selector(group.group_id.hr_value), self.backend.group_list.get_group_by_id)):
            for lookup_fails in (True, False):
                with self.subTest(selector=selector, lookup_fails=lookup_fails):
                    error = KeyError('Conversation removed') if lookup_fails else RuntimeError('Reorder rejected')
                    lookup.side_effect = error if lookup_fails else None
                    self.backend.move_conversation_to_index.side_effect = None if lookup_fails else error
                    self.backend.move_conversation_to_index.reset_mock()
                    self.window.contacts_widget.item(0).setData(RecipientListDelegate.TITLE_ROLE, 'Drag preview')
                    self.window._move_conversation_to_index(selector, 1)
                    self.assertEqual(self.window.status_text, str(error))
                    self.assertEqual(self.window.contacts_widget.item(0).data(RecipientListDelegate.TITLE_ROLE), 'Alice')
                    self.assertEqual(self.window.selected_address, self.alice.onion_address)
                    if lookup_fails:
                        self.backend.move_conversation_to_index.assert_not_called()
                    else:
                        self.backend.move_conversation_to_index.assert_called_once()
            lookup.side_effect = None

    def test_profile_drop_uses_profile_key_and_restores_active_profile(self) -> None:
        """Apply drops in either section and rebuild rows from the backend snapshot."""
        self.prepare_profile_contacts()
        changed = QSignalSpy(self.window._profiles.currentItemChanged)
        for pinned_order in (0, 2):
            with self.subTest(pinned_order=pinned_order):
                self.backend.onion_service.profiles.get_profile.return_value = Mock(order_no_pinned=pinned_order)
                self.backend.move_profile_to_index.reset_mock()
                self.rows.reverse()
                self.window._profiles.conversation_moved.emit(self.home_id, 0)
                self.backend.get_profile_public_key.assert_called_with(self.home_id)
                self.backend.onion_service.profiles.get_profile.assert_called_with(self.destination)
                self.backend.move_profile_to_index.assert_called_once_with(self.destination, 0, pinned=pinned_order > 0)
                self.assertEqual([self.window._profiles.item(index).data(Qt.ItemDataRole.UserRole)
                                  for index in range(self.window._profiles.count())],
                                 [row.profile_pub_key for row in self.rows])
                self.assertEqual(self.window._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.work_id)
        self.backend.select_profile.assert_not_called()
        self.assertEqual(changed.count(), 0)

    def test_profile_pin_menu_changes_the_clicked_profile_and_refreshes_its_symbol(self) -> None:
        """Place pin and unpin below the online action and keep the selected profile."""
        self.prepare_profile_contacts()

        def save_pinned(profile_pub_key : OnionPublicKeyProfile,
                        *,
                        pinned          : bool,
                        ) -> None:
            """Publish the backend-confirmed pin state for the clicked Home profile."""
            self.assertEqual(profile_pub_key, self.destination)
            self.rows[1] = replace(self.rows[1], order_no_pinned=IntOrderNoPinned(1 if pinned else 0))

        self.backend.set_profile_pinned.side_effect = save_pinned
        changed = QSignalSpy(self.window._profiles.currentItemChanged)
        for pinned_order in (0, 2):
            with self.subTest(pinned_order=pinned_order):
                self.rows[1] = replace(self.rows[1], order_no_pinned=IntOrderNoPinned(pinned_order))
                self.window.refresh_profiles()
                self.backend.set_profile_pinned.reset_mock()
                menu = self.window._build_profile_context_menu(self.rows[1])
                action = menu.actions()[1]
                self.assertEqual(action.text(), 'Unpin Profile' if pinned_order else 'Pin Profile')
                self.assertTrue(action.isEnabled())
                action.trigger()
                self.backend.get_profile_public_key.assert_called_with(self.home_id)
                self.backend.set_profile_pinned.assert_called_once_with(self.destination, pinned=pinned_order == 0)
                self.assertEqual(self.window._profiles.item(1).data(RecipientListDelegate.PINNED_ROLE), pinned_order == 0)
                self.assertEqual(self.window._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.work_id)
        self.backend.select_profile.assert_not_called()
        self.assertEqual(changed.count(), 0)

    def test_profile_order_and_pin_rejections_restore_rows_and_keep_active_identity(self) -> None:
        """Refresh authoritative rows after failed profile lookup or command submission."""
        self.prepare_profile_contacts()
        self.backend.onion_service.profiles.get_profile.return_value = Mock(order_no_pinned=0)
        actions: tuple[tuple[str, Callable[[], None], Mock], ...] = (
            ('move', lambda: self.window._move_profile_to_index(self.home_id, 0), self.backend.move_profile_to_index),
            ('pin', lambda: self.window._set_profile_pinned(self.home_id, True), self.backend.set_profile_pinned),
        )
        for name, submit, command in actions:
            for lookup_fails in (True, False):
                with self.subTest(action=name, lookup_fails=lookup_fails):
                    error = KeyError('Profile removed') if lookup_fails else RuntimeError('Order command rejected')
                    self.backend.get_profile_public_key.side_effect = error if lookup_fails else None
                    command.side_effect = None if lookup_fails else error
                    command.reset_mock()
                    self.window._profiles.item(0).setData(RecipientListDelegate.TITLE_ROLE, 'Drag preview')
                    submit()
                    self.assertEqual(self.window.status_text, str(error))
                    self.assertEqual(self.window._profiles.item(0).data(RecipientListDelegate.TITLE_ROLE), 'Work')
                    self.assertEqual(self.window._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.work_id)
                    self.assertEqual(self.active_id, self.work_id)
                    if lookup_fails:
                        command.assert_not_called()
                    else:
                        command.assert_called_once()
            command.side_effect = None
        self.backend.select_profile.assert_not_called()

    def test_order_and_pin_actions_without_backend_report_unavailable(self) -> None:
        """Reject sidebar commands while detached without changing either list."""
        self.prepare_profile_contacts()
        self.window._backend = None
        actions: tuple[Callable[[], None], ...] = (
            lambda: self.window._move_conversation_to_index(self.alice.onion_address, 0),
            lambda: self.window._move_profile_to_index(self.home_id, 0),
            lambda: self.window._set_profile_pinned(self.home_id, True),
        )
        for submit in actions:
            submit()
            self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
            self.assertEqual(self.window.contacts_widget.count(), 1)
            self.assertEqual(self.window._profiles.count(), 2)
        self.backend.move_conversation_to_index.assert_not_called()
        self.backend.move_profile_to_index.assert_not_called()
        self.backend.set_profile_pinned.assert_not_called()

    def test_refresh_blocks_selection_commands_and_restores_prior_signal_blocking(self) -> None:
        """Replacing backend snapshots cannot accidentally switch identity or unblock another owner."""
        self.attach()
        self.backend.select_profile.assert_not_called()
        self.assertEqual(self.window._profiles.currentRow(), 0)
        self.window._profiles.blockSignals(True)
        self.active_id = self.home_id
        self.window.refresh_profiles()
        self.assertTrue(self.window._profiles.signalsBlocked())
        self.assertEqual(self.window._profiles.currentRow(), 1)
        self.window._profiles.blockSignals(False)
        self.backend.list_profiles.side_effect = OSError('Read failed')
        with self.assertRaisesRegex(OSError, 'Read failed'):
            self.window.refresh_profiles()
        self.assertFalse(self.window._profiles.signalsBlocked())
        self.window._backend = None
        self.window.refresh_profiles()
        self.assertEqual(self.window._profiles.count(), 0)

    def test_create_popover_toggle_and_old_finish_do_not_clear_a_replacement(self) -> None:
        """Creation is owned by one popover and cleanup is bound to that instance."""
        self.window.create_profile()
        self.assertIsNone(self.window._create_profile_popover)
        self.attach()
        self.window.create_profile()
        old = cast(CreateProfilePopover, self.window._create_profile_popover)
        self.window.create_profile()
        self.assertIsNone(self.window._create_profile_popover)
        self.window.create_profile()
        current = self.window._create_profile_popover
        self.window._clear_create_profile_popover(old)
        self.assertIs(self.window._create_profile_popover, current)
        self.window.resize(1200, 800)
        self.app.processEvents()
        self.assertTrue(cast(CreateProfilePopover, current).isVisible())
        self.backend.create_profile.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_attach_restores_authenticated_preferences_without_sending_commands(self) -> None:
        """Attach the authenticated backend and initialize the display without changing profiles."""
        self.backend.settings.accent_color = '#D946EF'
        self.backend.settings.show_truncated_profile_address_in = ProfileAddressVisibility.PROFILE_LIST
        self.backend.settings.show_truncated_address_in = SecondaryIdentifierVisibility.HIDDEN
        self.backend.settings.show_group_id_in = SecondaryIdentifierVisibility.HEADER
        signal = QSignalSpy(self.window.accent_color_changed)
        self.attach()
        self.assertIs(self.window.backend, self.backend)
        self.assertEqual(self.window.accent_color, '#D946EF')
        self.assertEqual(signal.count(), 1)
        self.assertEqual(signal.at(0), ['#D946EF'])
        self.backend.select_profile.assert_not_called()
        self.backend.set_profile_online.assert_not_called()

    def test_sidebar_switch_hides_and_restores_the_same_profile_bound_address_draft(self) -> None:
        """Browsing another profile never adopts or discards the retained Work draft."""
        self.attach()
        draft = self.open_draft()
        self.backend.select_profile.reset_mock()
        self.window._profiles.setCurrentRow(1)
        self.backend.select_profile.assert_called_once_with(self.home_id)
        self.assertEqual(self.window.contacts_widget.count(), 0)
        self.assertIsNone(self.window.selected_address)
        self.assertIs(self.window._conversation_stack.currentWidget(), self.window.message_view)
        self.assertEqual(self.window.conversation_title.text(), 'No contact selected')
        self.assertIs(self.window.active_add_contact_dialog, draft)
        self.assertEqual(cast(ContactProfileChoice, self.window._contact_profile_choice).existing_profile_id, self.work_id)
        self.window._profiles.setCurrentRow(0)
        self.assertEqual(self.window.contacts_widget.count(), 1)
        self.assertEqual(self.window.contacts_widget.item(0).data(RecipientListDelegate.TITLE_ROLE), 'New Friend')
        self.assertIs(self.window._conversation_stack.currentWidget(), self.window.message_view)
        self.window.contacts_widget.setCurrentRow(0)
        self.assertIs(self.window._conversation_stack.currentWidget(), draft)
        self.assertEqual(draft._nick.text(), 'New Friend')
        self.assertEqual(draft.address, 'abc')
        self.assertEqual(self.backend.select_profile.call_args_list, [call(self.home_id), call(self.work_id)])
        self.assertIn(call('abc', self.work_id), self.backend.queue_partial_tfc_address.call_args_list)

    def test_other_profiles_contacts_replace_the_list_without_adopting_the_draft(self) -> None:
        """Keep the saved Bob contact under Home while retaining the Work account draft."""
        bob = contact_display_from_contact(create_contact('Bob'))
        self.backend.list_contacts.side_effect = lambda: [bob] if self.active_id == self.home_id else []
        self.attach()
        draft = self.open_draft()
        self.window._profiles.setCurrentRow(1)
        self.assertEqual(self.window.contacts_widget.count(), 1)
        self.assertEqual(self.window.contacts_widget.item(0).data(Qt.ItemDataRole.UserRole), bob.address)
        self.assertEqual(self.window.contacts_widget.item(0).data(RecipientListDelegate.TITLE_ROLE), 'Bob')
        self.assertIsNone(self.window.contacts_widget.currentItem())
        self.assertIs(self.window._conversation_stack.currentWidget(), self.window.message_view)
        self.assertIs(self.window.active_add_contact_dialog, draft)
        self.window._profiles.setCurrentRow(0)
        self.assertEqual(self.window.contacts_widget.count(), 1)
        self.assertEqual(self.window.contacts_widget.item(0).data(RecipientListDelegate.TITLE_ROLE), 'New Friend')

    def test_new_profile_draft_survives_browsing_until_explicit_workflow_cancellation(self) -> None:
        """Only cancellation deletes a newly allocated profile; partial feedback retains its key."""
        self.attach()
        draft = self.open_draft(new=True)
        self.assertEqual(self.window._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.new_id)
        self.window._profiles.setCurrentRow(1)
        self.assertEqual(self.window.contacts_widget.count(), 0)
        self.backend.delete_empty_profile.assert_not_called()
        self.window._profiles.setCurrentRow(2)
        self.window.contacts_widget.setCurrentRow(0)
        self.assertIs(self.window._conversation_stack.currentWidget(), draft)
        self.assertEqual(draft.address, 'abc')
        self.window.cancel_add_contact_from_header()
        self.backend.delete_empty_profile.assert_not_called()
        self.window.cancel_add_contact_from_header()
        self.backend.delete_empty_profile.assert_called_once_with(self.new_id)
        self.assertIn(call('abc', self.new_id), self.backend.queue_partial_tfc_address.call_args_list)

    def test_active_psk_exchange_prevents_sidebar_switching_its_captured_profile(self) -> None:
        """The sidebar restores backend identity while key delivery still owns its profile."""
        self.attach()
        draft = self.open_draft()
        draft._address.set_address_text(create_contact().onion_address)
        draft._kex_type.setCurrentText(KexMethod.PSK)
        self.window.submit_add_contact_from_header()
        self.backend.select_profile.reset_mock()
        self.window._profiles.setCurrentRow(1)
        self.backend.select_profile.assert_not_called()
        self.assertEqual(self.window._profiles.currentRow(), 0)
        self.assertEqual(self.window.status_text, 'Finish or cancel adding the contact before changing profiles.')
        self.assertIsNotNone(self.window.active_key_exchange_dialog)

    def test_selection_failure_keeps_draft_identity_and_reports_the_backend_rejection(self) -> None:
        """A rejected Source selection cannot rebind a contact draft to the clicked row."""
        self.attach()
        draft = self.open_draft()
        self.backend.select_profile.side_effect = ValidationError('Selection rejected')
        self.window._profiles.setCurrentRow(1)
        self.assertEqual(self.window.status_text, 'Selection rejected')
        self.assertIs(self.window.active_add_contact_dialog, draft)
        self.assertEqual(self.active_id, self.work_id)
        self.assertEqual(self.window._profiles.currentRow(), 0)
        self.assertEqual(cast(ContactProfileChoice, self.window._contact_profile_choice).existing_profile_id, self.work_id)
        self.window._backend = None
        self.window._profiles.setCurrentRow(0)
        self.window._profiles.setCurrentRow(-1)

    def test_profile_switch_closes_resumed_key_exchange(self) -> None:
        """Retire an existing contact's resumed exchange when leaving its profile."""
        self.prepare_profile_contacts()
        self.window.open_psk_key_exchange(self.alice.onion_address, 'Alice')
        self.assertIsNotNone(self.window.active_key_exchange_dialog)
        self.assertIsNone(self.window._contact_profile_choice)
        self.window._profiles.setCurrentRow(1)
        self.assertIsNone(self.window.active_key_exchange_dialog)
        self.assertEqual(self.active_id, self.home_id)

    def test_profile_switch_failure_after_identity_change_clears_old_recipient(self) -> None:
        """Refresh the committed profile even when queueing Receiver feedback fails."""
        self.prepare_profile_contacts()
        self.assertEqual(self.window.selected_address, self.alice.onion_address)

        def select_then_fail(profile_id: str) -> None:
            """Model a committed Source selection followed by a queue failure."""
            self.select_profile(profile_id)
            self.backend.onion_service.profiles.active_profile_pub_key = self.destination
            raise OSError('Receiver queue unavailable')

        self.backend.select_profile.side_effect = select_then_fail
        with patch.object(self.window, 'set_status', wraps=self.window.set_status) as status:
            self.window._profiles.setCurrentRow(1)
        status.assert_any_call('Receiver queue unavailable')
        self.assertIsNone(self.window.selected_address)
        self.assertEqual(self.active_id, self.home_id)
        self.assertEqual(self.window._profiles.currentRow(), 1)

    def test_context_menu_resolves_the_clicked_profile_from_the_latest_backend_snapshot(self) -> None:
        """Reject menu requests for removed rows and use the clicked Home profile key."""
        self.window._open_profile_context_menu(QPoint(1, 1))
        self.attach()
        self.window._open_profile_context_menu(QPoint(-1, -1))
        rect = self.window._profiles.visualItemRect(self.window._profiles.item(1))
        position = rect.center()
        with patch('src.gui.transmitter.main_window.transmitter_main_window.QMenu.popup') as popup:
            self.window._open_profile_context_menu(position)
            popup.assert_called_once()
        removed = self.rows.pop()
        with patch('src.gui.transmitter.main_window.transmitter_main_window.QMenu.popup') as popup:
            self.window._open_profile_context_menu(position)
            popup.assert_not_called()
        self.rows.append(removed)
        menu = self.window._build_profile_context_menu(removed)
        cast(QPushButton, cast(QWidgetAction, menu.actions()[0]).defaultWidget()).click()
        self.backend.set_profile_online.assert_called_once_with(self.home_id, False)

    def test_masking_disables_online_actions_and_deletion_but_allows_rename(self) -> None:
        """Masking preserves profile identity and exposes only trusted metadata administration."""
        self.attach()
        self.backend.settings.traffic_masking = True
        menu = self.window._build_profile_context_menu(self.rows[1])
        online_button = cast(QPushButton, cast(QWidgetAction, menu.actions()[0]).defaultWidget())
        delete = cast(QPushButton, cast(QWidgetAction, menu.actions()[5]).defaultWidget())
        self.assertFalse(online_button.isEnabled())
        self.assertEqual(online_button.toolTip(), 'Disabled during Traffic Masking')
        self.assertFalse(delete.isEnabled())
        self.assertFalse(menu.actions()[1].isEnabled())
        self.assertEqual(menu.actions()[3].text(), 'Rename Profile')
        with patch('src.gui.transmitter.main_window.transmitter_main_window.QInputDialog.getText', return_value=('  Personal  ', True)):
            menu.actions()[3].trigger()
        self.backend.rename_profile.assert_called_once_with(self.home_id, 'Personal')
        self.backend.set_profile_online.assert_not_called()
        self.backend.delete_empty_profile.assert_not_called()

    def test_rename_cancel_rejection_and_backend_detachment_do_not_write_another_profile(self) -> None:
        """A canceled modal or rejected rename retains exact profile ownership and error feedback."""
        self.window._rename_profile(self.rows[0])
        self.attach()
        with patch('src.gui.transmitter.main_window.transmitter_main_window.QInputDialog.getText', return_value=('Ignored', False)):
            self.window._rename_profile(self.rows[1])
        self.backend.rename_profile.assert_not_called()
        self.backend.rename_profile.side_effect = OSError('Rename unavailable')
        with patch('src.gui.transmitter.main_window.transmitter_main_window.QInputDialog.getText', return_value=(' Home renamed ', True)):
            self.window._rename_profile(self.rows[1])
        self.backend.rename_profile.assert_called_once_with(self.home_id, 'Home renamed')
        self.assertEqual(self.window.status_text, 'Rename unavailable')

    def test_native_creation_retries_after_rejection_without_duplicate_backend_calls(self) -> None:
        """The popover keeps its draft and validation feedback until Source accepts creation."""
        self.attach()
        QTest.mouseClick(self.window.add_menu_button, Qt.MouseButton.LeftButton)
        menu = cast(AddContactProfileOrGroupMenu, self.window._add_menu)
        self.assertIsInstance(menu, AddContactProfileOrGroupMenu)
        QTest.mouseClick(menu.create_profile_button, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        popover = cast(CreateProfilePopover, self.window._create_profile_popover)
        self.assertIsInstance(popover, CreateProfilePopover)
        self.assertTrue(popover.isVisible())
        self.assertEqual(popover.ARROW_EDGE, 'top')
        anchor = self.window.add_menu_button
        self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0)),
                         anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height())))
        self.assertLess(popover._arrow_tip_x, popover.width() // 2)
        popover.name_input.setText('Dedicated')
        self.backend.create_profile.side_effect = ValidationError('Name rejected')
        popover.submit()
        self.assertIs(self.window._create_profile_popover, popover)
        self.assertEqual(popover.error_label.text(), 'Name rejected')
        self.backend.create_profile.assert_called_once_with('Dedicated')
        self.backend.create_profile.side_effect = self.create_profile
        popover.submit()
        self.assertIsNone(self.window._create_profile_popover)
        self.assertEqual(self.window._profiles.count(), 3)
        self.assertEqual(self.backend.create_profile.call_args_list, [call('Dedicated'), call('Dedicated')])

    def test_creation_rejection_preserves_editable_name_until_cancel_discards_its_owner(self) -> None:
        """Cancel after an authoritative duplicate-name rejection cannot retry or retain the current popover."""
        self.attach()
        self.window.create_profile()
        popover = cast(CreateProfilePopover, self.window._create_profile_popover)
        popover.name_input.setText('Friends')
        self.backend.create_profile.side_effect = ValueError('Profile already exists.')
        popover.ok_button.click()
        self.assertIs(self.window._create_profile_popover, popover)
        self.assertEqual(popover.error_label.text(), 'Profile already exists.')
        self.assertTrue(popover.error_label.isVisible())
        self.assertEqual(popover.name_input.text(), 'Friends')
        popover.cancel_button.click()
        self.assertIsNone(self.window._create_profile_popover)
        self.backend.create_profile.assert_called_once_with('Friends')

    def test_deletion_uses_captured_profile_despite_sidebar_switch_and_keeps_failure_visible(self) -> None:
        """Confirmed deletion targets Home even after Work becomes the selected sidebar row."""
        self.attach()
        menu = self.window._build_profile_context_menu(self.rows[1])
        menu.popup(self.window.mapToGlobal(QPoint(20, 40)))
        self.app.processEvents()
        QTest.mouseClick(cast(QPushButton, cast(QWidgetAction, menu.actions()[5]).defaultWidget()),
                         Qt.MouseButton.LeftButton)
        self.app.processEvents()
        popover = cast(DeleteProfilePopover, self.window._delete_profile_popover)
        self.assertTrue(popover.isVisible())
        anchor = self.window.add_menu_button
        self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0)),
                         anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height())))
        self.backend.profile_deletion_impact.assert_called_once_with(self.home_id)
        self.backend.delete_empty_profile.assert_not_called()
        self.window._profiles.setCurrentRow(1)
        self.window._profiles.setCurrentRow(0)
        self.backend.delete_empty_profile.side_effect = OSError('Deletion unavailable')
        cast(ActionButton, popover.delete_button).click()
        self.assertEqual(popover.error_label.text(), 'Deletion unavailable')
        self.assertTrue(popover.error_label.isVisible())
        self.assertIs(self.window._delete_profile_popover, popover)
        self.backend.delete_empty_profile.assert_called_once_with(self.home_id)
        self.backend.delete_empty_profile.side_effect = None
        cast(ActionButton, popover.delete_button).click()
        self.assertIsNone(self.window._delete_profile_popover)
        self.assertEqual(self.backend.delete_empty_profile.call_args_list, [call(self.home_id), call(self.home_id)])
        self.assertIsNone(self.window.selected_address)

    def test_blocked_deletion_and_replacement_confirmation_preserve_backend_impact_and_owner(self) -> None:
        """Source-owned contacts block confirmation and closing an old popover preserves its replacement."""
        self.window._delete_profile(self.rows[0])
        self.attach()
        self.backend.profile_deletion_impact.return_value = ProfileDeletionImpact(1, 2, 3, 4)
        self.window._delete_profile(self.rows[0])
        old = cast(DeleteProfilePopover, self.window._delete_profile_popover)
        self.assertIsNone(old.delete_button)
        self.backend.delete_empty_profile.assert_not_called()
        self.backend.profile_deletion_impact.return_value = ProfileDeletionImpact(0, 0, 2, 3)
        self.window._delete_profile(self.rows[1])
        current = self.window._delete_profile_popover
        self.window._clear_delete_profile_popover(old)
        self.assertIs(self.window._delete_profile_popover, current)
        self.window.resize(1150, 780)
        self.app.processEvents()
        self.assertTrue(cast(DeleteProfilePopover, current).isVisible())
        self.backend.profile_deletion_impact.side_effect = OSError('Impact unavailable')
        self.window._delete_profile(self.rows[0])
        self.assertEqual(self.window.status_text, 'Impact unavailable')
        self.assertIs(self.window._delete_profile_popover, current)
        cast(DeleteProfilePopover, current).cancel_button.click()
        self.assertIsNone(self.window._delete_profile_popover)
        self.backend.delete_empty_profile.assert_not_called()

    def test_detaching_backend_while_popovers_are_open_prevents_creation_and_deletion(self) -> None:
        """Dialogs surviving backend detachment cannot perform stale domain writes."""
        self.attach()
        self.window.create_profile()
        create = cast(CreateProfilePopover, self.window._create_profile_popover)
        self.window._delete_profile(self.rows[1])
        delete = cast(DeleteProfilePopover, self.window._delete_profile_popover)
        self.window._backend = None
        create.name_input.setText('Detached')
        create.submit()
        cast(ActionButton, delete.delete_button).click()
        self.backend.create_profile.assert_not_called()
        self.backend.delete_empty_profile.assert_not_called()
        self.window._change_profile_online(self.home_id, False)
        self.backend.set_profile_online.assert_not_called()

    def test_online_request_failure_reports_error_and_refreshes_profile_state(self) -> None:
        """Keep showing the saved profile state when an online request fails."""
        self.attach()
        self.backend.set_profile_online.side_effect = RuntimeError('Relay unavailable')
        menu = self.window._build_profile_context_menu(self.rows[1])
        cast(QPushButton, cast(QWidgetAction, menu.actions()[0]).defaultWidget()).click()
        self.backend.set_profile_online.assert_called_once_with(self.home_id, False)
        self.assertEqual(self.window.status_text, 'Relay unavailable')
        self.assertTrue(self.window._profiles.item(1).data(RecipientListDelegate.STATUS_ROLE))

    def test_profile_settings_reuses_its_owner_and_saves_exact_captured_policy(self) -> None:
        """Changing selection cannot redirect an open Home editor's metadata or weekly policy."""
        self.attach()
        menu = self.window._build_profile_context_menu(self.rows[1])
        menu.actions()[3].trigger()
        dialog = cast(ProfileSettingsDialog, self.window._profile_settings_dialog)
        self.window._open_profile_settings(self.rows[0])
        self.assertIs(self.window._profile_settings_dialog, dialog)
        self.assertEqual(self.window.appearance_overlays, (dialog,))
        dialog.profile_name.setText('  Home updated  ')
        dialog.bring_online_on_login.setChecked(True)
        dialog.timezone_name.setCurrentIndex(dialog.timezone_name.findData('Europe/Helsinki'))
        enabled, start, stop = dialog._schedule_rows[2]
        enabled.setChecked(True)
        start.setTime(QTime(9, 17))
        stop.setTime(QTime(18, 23))
        self.window._profiles.setCurrentRow(1)
        self.window._profiles.setCurrentRow(0)
        dialog.accept()
        expected = (ProfileScheduleRow(), ProfileScheduleRow(), ProfileScheduleRow(True, 557, 1103),
                    ProfileScheduleRow(), ProfileScheduleRow(), ProfileScheduleRow(), ProfileScheduleRow())
        self.backend.rename_profile.assert_called_once_with(self.home_id, 'Home updated')
        self.backend.update_profile_schedule.assert_called_once_with(self.home_id, bring_online_on_login=True,
                                                                    timezone_name='Europe/Helsinki', schedule=expected)
        self.assertIsNone(self.window._profile_settings_dialog)

    def test_unchanged_name_and_policy_failure_keep_backend_feedback_without_renaming(self) -> None:
        """An unchanged profile name emits only its policy write, and a rejected policy is reported."""
        self.attach()
        self.window._open_profile_settings(self.rows[0])
        dialog = cast(ProfileSettingsDialog, self.window._profile_settings_dialog)
        self.backend.update_profile_schedule.side_effect = ValidationError('Policy rejected')
        dialog.accept()
        self.backend.rename_profile.assert_not_called()
        self.backend.update_profile_schedule.assert_called_once_with(self.work_id, bring_online_on_login=True,
                                                                    timezone_name='Europe/Helsinki', schedule=self.rows[0].schedule)
        self.assertEqual(self.window.status_text, 'Policy rejected')
        self.window._open_profile_settings(self.rows[1])
        self.window._backend = None
        cast(ProfileSettingsDialog, self.window._profile_settings_dialog).accept()
        self.assertEqual(self.backend.update_profile_schedule.call_count, 1)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Contact account change delivery                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_address_change_rejects_missing_backend_masking_and_contacts_outside_the_active_profile(self) -> None:
        """Do not open an account editor without an authoritative active-profile contact."""
        self.window.open_contact_address_change(create_contact().onion_address)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.prepare_profile_contacts()
        self.backend.settings.traffic_masking = True
        self.window.open_contact_address_change(self.alice.onion_address)
        self.assertEqual(self.window.status_text, 'Changing addresses is disabled during Traffic Masking.')
        self.backend.settings.traffic_masking = False
        self.backend.get_profile_contacts.return_value = []
        self.window.open_contact_address_change(self.alice.onion_address)
        self.assertEqual(self.window.status_text, 'Contact no longer belongs to the selected profile.')
        self.backend.get_profile_contacts.side_effect = OSError('Contact store unavailable')
        self.window.open_contact_address_change(self.alice.onion_address)
        self.assertEqual(self.window.status_text, 'Contact store unavailable')
        self.assertIsNone(self.window._contact_address_change_view)
        self.backend.change_contact_address.assert_not_called()

    def test_address_change_input_and_cancel_remain_bound_to_the_owning_profile(self) -> None:
        """Queue Relay feedback under the captured profile and clear it when canceling."""
        self.prepare_profile_contacts()
        view = self.address_change_view()
        self.assertIs(self.window._right_pane.currentWidget(), view)
        self.assertIs(view.profile_pub_key, self.alice.profile_pub_key)
        self.assertEqual(view.existing_address, self.alice.onion_address)
        self.backend.queue_address_change_input.assert_called_once_with(self.alice.profile_pub_key, '')
        self.backend.onion_service.profiles.active_profile_pub_key = self.destination
        view.address_input.set_address_text('abc')
        self.backend.queue_address_change_input.assert_called_with(self.alice.profile_pub_key, 'abc')
        self.window.accent_color_changed.emit('#123456')
        self.assertIn('#123456', view._scroll.styleSheet())
        view.cancel_button.click()
        self.backend.queue_address_change_input.assert_called_with(self.alice.profile_pub_key, '')
        self.assertIsNone(self.window._contact_address_change_view)
        self.assertIs(self.window._right_pane.currentWidget(), self.window.chat_panel)
        self.backend.change_contact_address.assert_not_called()

    def test_address_change_moves_only_after_receiver_confirmation_then_waits_for_relay(self) -> None:
        """Keep the old account until Receiver confirms and retain the form until Relay confirms."""
        self.prepare_profile_contacts()
        view = self.address_change_view()
        replacement = create_contact('Bob')
        view.address_input.set_address_text(replacement.onion_address)
        view.ok_button.click()
        self.backend.change_contact_address.assert_called_once_with(
            self.alice.profile_pub_key, self.alice.onion_pub_key, replacement.onion_pub_key)
        self.assertEqual(view.existing_address, self.alice.onion_address)
        self.assertEqual(view._confirmation_label.text(), 'Confirmation Code (from Receiver)')
        countdown = view._receiver_delivery_countdown
        view._confirmation_code.setText('a')
        view._confirmation_code.deselect()
        with patch('src.gui.common.widgets.resend_countdown.QElapsedTimer.elapsed', return_value=5000):
            self.assertTrue(QSignalSpy(countdown.resend_requested).wait(1000))
        self.backend.resend_address_change.assert_called_once_with(self.alice.profile_pub_key, self.alice.onion_pub_key)
        self.assertEqual(view._confirmation_code.text(), 'a')
        self.assertEqual(view._confirmation_code.selectedText(), '')
        self.backend.confirm_receiver_address_change.return_value = None
        view._confirmation_code.setText('00')
        self.assertEqual(view._confirmation_status.text(), 'Incorrect confirmation code')
        self.assertEqual(view.existing_address, self.alice.onion_address)
        self.assertIs(self.window._contact_address_change_view, view)
        self.backend.confirm_receiver_address_change.return_value = contact_display_from_contact(replacement)
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh, \
                patch.object(ContactSelectionMixin, 'select_contact') as select:
            view._confirmation_code.setText('AF')
            refresh.assert_called_once_with(select_address=replacement.onion_address, emit_selection=False)
            select.assert_called_once_with(self.window.contacts_widget.currentItem(), None)
        self.backend.confirm_receiver_address_change.assert_called_with(
            self.alice.profile_pub_key, self.alice.onion_pub_key, 'AF')
        self.assertEqual(view.existing_address, replacement.onion_address)
        self.assertEqual(view._confirmation_label.text(), 'Confirmation Code (from Relay)')
        self.assertFalse(countdown._timer.isActive())
        self.assertTrue(view._resend_button.isVisible())
        self.assertEqual(view._confirmation_code.text(), '')
        self.backend.awaits_relay_address_code.return_value = True
        self.backend.confirm_relay_address_change.return_value = False
        view._confirmation_code.setText('00')
        self.assertEqual(view._confirmation_status.text(), 'Incorrect confirmation code')
        self.assertIs(self.window._contact_address_change_view, view)
        self.backend.confirm_relay_address_change.return_value = True
        view._confirmation_code.setText('BE')
        self.backend.confirm_relay_address_change.assert_called_with(
            self.alice.profile_pub_key, replacement.onion_pub_key, 'BE')
        self.assertIsNone(self.window._contact_address_change_view)
        self.assertEqual(self.window.status_text, 'Contact address change confirmed by Receiver and Relay.')

    def test_reopening_address_change_resumes_relay_confirmation_and_resends_the_exact_contact(self) -> None:
        """Reopen a pending Relay stage without starting another Receiver account change."""
        self.prepare_profile_contacts()
        self.backend.awaits_relay_address_code.return_value = True
        view = self.address_change_view()
        self.assertEqual(view._confirmation_label.text(), 'Confirmation Code (from Relay)')
        self.backend.resend_address_change.assert_called_once_with(self.alice.profile_pub_key, self.alice.onion_pub_key)
        view._resend_button.click()
        self.assertEqual(view._confirmation_status.text(), 'Address change sent')
        self.assertEqual(self.backend.resend_address_change.call_count, 2)
        self.backend.change_contact_address.assert_not_called()

    def test_address_change_backend_failures_preserve_the_form_and_delivery_stage(self) -> None:
        """Expose input, delivery, resend and confirmation errors without losing the retry controls."""
        self.prepare_profile_contacts()
        self.backend.queue_address_change_input.side_effect = OSError('Relay input failed')
        view = self.address_change_view()
        self.assertEqual(self.window.status_text, 'Relay input failed')
        self.backend.queue_address_change_input.side_effect = None
        replacement = create_contact('Bob')
        view.address_input.set_address_text(replacement.onion_address)
        self.backend.change_contact_address.side_effect = OSError('Receiver delivery failed')
        view.ok_button.click()
        self.assertEqual(view._status.text(), 'Receiver delivery failed')
        self.assertEqual(self.window.status_text, 'Receiver delivery failed')
        self.assertEqual(view._pages.currentIndex(), 0)
        self.backend.change_contact_address.side_effect = None
        view.ok_button.click()
        self.backend.resend_address_change.side_effect = OSError('Resend failed')
        view._receiver_delivery_countdown.resend_requested.emit()
        self.assertEqual(view._confirmation_status.text(), 'Resend failed')
        self.backend.confirm_receiver_address_change.side_effect = OSError('Confirmation failed')
        view._confirmation_code.setText('AF')
        self.assertEqual(view._confirmation_status.text(), 'Confirmation failed')
        self.assertEqual(self.window.status_text, 'Confirmation failed')
        self.assertEqual(view.existing_address, self.alice.onion_address)
        self.assertIs(self.window._contact_address_change_view, view)
        self.backend.awaits_relay_address_code.return_value = True
        resumed = self.address_change_view()
        self.assertIsNot(resumed, view)
        self.assertEqual(resumed._status.text(), 'Resend failed')
        self.assertEqual(self.window.status_text, 'Resend failed')

    def test_stale_or_detached_address_change_controls_cannot_commit_or_resend(self) -> None:
        """Retire old forms and prevent writes when their backend has been detached."""
        self.prepare_profile_contacts()
        old = self.address_change_view()
        old.address_input.set_address_text(create_contact('Bob').onion_address)
        old.selected_address = create_contact('Bob').onion_pub_key
        current = self.address_change_view()
        self.backend.change_contact_address.reset_mock()
        self.backend.resend_address_change.reset_mock()
        self.window._change_contact_address(current)
        self.window._change_contact_address(old)
        self.window._confirm_contact_address_change(old, 'AF')
        self.window._resend_contact_address_change(old)
        self.window._backend = None
        current.selected_address = old.selected_address
        self.window._change_contact_address(current)
        self.window._confirm_contact_address_change(current, 'AF')
        self.window._resend_contact_address_change(current)
        self.backend.queue_address_change_input.reset_mock()
        self.window._queue_contact_address_change_input(current, 'abc')
        self.backend.queue_address_change_input.assert_not_called()
        self.backend.change_contact_address.assert_not_called()
        self.backend.confirm_receiver_address_change.assert_not_called()
        self.backend.confirm_relay_address_change.assert_not_called()
        self.backend.resend_address_change.assert_not_called()
        self.assertIs(self.window._contact_address_change_view, current)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Profile migration requests                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_migration_request_uses_selected_contacts_and_the_chosen_existing_or_new_profile(self) -> None:
        """Send the full source, destination, and recipient IDs only after both selections."""
        self.prepare_profile_contacts()
        for new in (False, True):
            with self.subTest(new_profile=new):
                self.backend.send_migration_request.reset_mock()
                self.window._build_profile_context_menu(self.rows[0]).actions()[4].trigger()
                view = cast(ProfileMigrationView, self.window._profile_migration_view)
                self.assertIs(self.window._right_pane.currentWidget(), view)
                self.backend.get_profile_contacts.assert_called_with(self.work_id)
                self.assertIs(view.existing_profile, self.alice.profile_pub_key)
                self.window._confirm_migration_profile()
                self.backend.send_migration_request.assert_not_called()
                view.contact_list.item(0).setSelected(True)
                view.ok_button.click()
                chooser = cast(SelectProfileDialog, view._profile_selection)
                self.assertEqual(chooser.profile_combo.findData(self.work_id), -1)
                if new:
                    chooser.new_radio.click()
                    chooser.name_input.setText('Dedicated')
                else:
                    chooser.existing_radio.click()
                    chooser.profile_combo.setCurrentIndex(chooser.profile_combo.findData(self.home_id))
                self.window.accent_color_changed.emit('#123456')
                self.assertEqual(view._accent_color, '#123456')
                view.ok_button.click()
                destination_id = self.new_id if new else self.home_id
                destination = self.backend.get_profile_public_key(destination_id)
                self.backend.send_migration_request.assert_called_once_with(
                    MigrationRequestRecord(self.alice.profile_pub_key, destination, (self.alice.onion_pub_key,)))
                self.assertIsNone(self.window._profile_migration_view)
                self.assertIs(self.window._right_pane.currentWidget(), self.window.chat_panel)
        self.backend.create_profile.assert_called_once_with('Dedicated')

    def test_migration_read_and_send_failures_keep_the_current_selection_for_retry(self) -> None:
        """Retain migration choices when backend profile enumeration or request delivery fails."""
        self.prepare_profile_contacts()
        self.backend.get_profile_contacts.side_effect = OSError('Contact read failed')
        self.window._open_profile_migration(self.rows[0])
        self.assertEqual(self.window.status_text, 'Contact read failed')
        self.assertIsNone(self.window._profile_migration_view)
        self.backend.get_profile_contacts.side_effect = None
        self.window._open_profile_migration(self.rows[0])
        view = cast(ProfileMigrationView, self.window._profile_migration_view)
        view.contact_list.item(0).setSelected(True)
        self.backend.list_profiles.side_effect = OSError('Profile read failed')
        view.ok_button.click()
        self.assertEqual(self.window.status_text, 'Profile read failed')
        self.assertIsNone(view._profile_selection)
        self.backend.list_profiles.side_effect = self.profiles
        view.ok_button.click()
        chooser = cast(SelectProfileDialog, view._profile_selection)
        chooser.existing_radio.click()
        chooser.profile_combo.setCurrentIndex(chooser.profile_combo.findData(self.home_id))
        self.backend.send_migration_request.side_effect = OSError('Request failed')
        view.ok_button.click()
        self.assertEqual(self.window.status_text, 'Request failed')
        self.assertIs(self.window._profile_migration_view, view)
        self.assertEqual(view.selected_contacts, (self.alice.onion_pub_key,))
        self.backend.send_migration_request.side_effect = None
        view.ok_button.click()
        self.assertIsNone(self.window._profile_migration_view)

    def test_migration_and_address_editors_replace_each_other_and_cancel_restores_conversation(self) -> None:
        """Keep one profile workflow visible and retire the previous workflow's controls."""
        self.prepare_profile_contacts()
        address_view = self.address_change_view()
        self.window._open_profile_migration(self.rows[0])
        first = cast(ProfileMigrationView, self.window._profile_migration_view)
        self.assertIsNone(self.window._contact_address_change_view)
        self.assertEqual(self.window._right_pane.indexOf(address_view), -1)
        self.window._open_profile_migration(self.rows[1])
        current = cast(ProfileMigrationView, self.window._profile_migration_view)
        self.assertIsNot(current, first)
        self.assertEqual(self.window._right_pane.indexOf(first), -1)
        current.cancel_button.click()
        self.assertIsNone(self.window._profile_migration_view)
        self.assertIs(self.window._right_pane.currentWidget(), self.window.chat_panel)
        self.window._open_profile_migration(self.rows[0])
        self.address_change_view()
        self.assertIsNone(self.window._profile_migration_view)
        self.backend.send_migration_request.assert_not_called()

    def test_migration_selection_callbacks_do_nothing_without_an_owned_view_or_backend(self) -> None:
        """Prevent detached and already canceled profile workflows from queuing migration."""
        self.window._open_profile_migration(self.rows[0])
        self.window._select_migration_profile()
        self.window._confirm_migration_profile()
        self.prepare_profile_contacts()
        self.window._select_migration_profile()
        self.window._confirm_migration_profile()
        self.window._open_profile_migration(self.rows[0])
        view = self.window._profile_migration_view
        self.window._backend = None
        self.window._select_migration_profile()
        self.window._confirm_migration_profile()
        self.assertIs(self.window._profile_migration_view, view)
        self.backend.send_migration_request.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Contact migration confirmations                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_complete_migration_gates_pending_state_and_toggles_the_owned_popover(self) -> None:
        """Open completion only for a selected contact with a backend migration record."""
        self.window._open_complete_migration()
        self.prepare_profile_contacts()
        self.window.set_selected_recipient(None)
        self.window._open_complete_migration()
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.window.set_selected_recipient(self.alice.onion_address, ready=True)
        with patch.object(ConversationStateMixin, 'update_conversation_state') as refresh:
            self.window._open_complete_migration()
            refresh.assert_called_once_with()
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.backend.get_pending_migration.return_value = DatagramMigrationRequest(
            MigrationRequestRecord(self.alice.profile_pub_key, self.destination, (self.alice.onion_pub_key,)),
            recipient=self.alice.onion_pub_key)
        self.window.update_conversation_state()
        button = self.window.conversation_pane.header.complete_migration_button
        button.click()
        self.assertTrue(self.migration_popover().isVisible())
        button.click()
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.backend.begin_contact_migration.assert_not_called()

    def test_migration_requires_relay_then_receiver_confirmation_before_switching_profiles(self) -> None:
        """Keep completion available until both delivery codes are verified by the backend."""
        self.prepare_pending_migration()
        button = self.window.conversation_pane.header.complete_migration_button
        button.click()
        relay = self.migration_popover()
        self.assertIn('Confirmation Code (from Relay)', [label.text() for label in relay.findChildren(QLabel)])
        relay._resend_button.click()
        self.backend.resend_migration_request.assert_called_once_with(self.alice.onion_address)
        self.backend.begin_contact_migration.return_value = False
        relay._confirmation_code.setText('00')
        self.backend.begin_contact_migration.assert_not_called()
        relay._confirmation_code.setText('000')
        self.assertEqual(relay._status.text(), 'Incorrect confirmation code')
        self.assertTrue(button.isVisible())
        self.backend.select_profile.assert_not_called()
        self.backend.begin_contact_migration.return_value = True
        self.backend.awaits_receiver_migration_code.return_value = True
        relay._confirmation_timer.setInterval(1)
        accepted = QSignalSpy(relay.accepted)
        relay._confirmation_code.setText('0AF')
        self.assertTrue(accepted.wait(1000))
        self.backend.begin_contact_migration.assert_called_with(
            self.alice.profile_pub_key, self.alice.onion_pub_key, '0AF')
        receiver = self.migration_popover()
        self.assertIsNot(receiver, relay)
        self.assertIn('Confirmation Code (from Receiver)', [label.text() for label in receiver.findChildren(QLabel)])
        self.assertEqual(receiver._confirmation_code.text(), '')
        self.assertTrue(button.isVisible())
        self.backend.select_profile.assert_not_called()
        receiver._receiver_delivery_countdown.resend_requested.emit()
        self.backend.resend_contact_migration.assert_called_once_with(
            self.alice.profile_pub_key, self.alice.onion_pub_key)
        self.backend.complete_contact_migration.return_value = False
        receiver._confirmation_code.setText('000')
        self.assertEqual(receiver._status.text(), 'Incorrect confirmation code')
        self.assertTrue(button.isVisible())
        self.backend.select_profile.assert_not_called()
        self.backend.complete_contact_migration.return_value = True
        self.backend.get_pending_migration.return_value = None
        receiver._confirmation_timer.setInterval(1)
        accepted = QSignalSpy(receiver.accepted)
        receiver._confirmation_code.setText('0BE')
        self.assertTrue(accepted.wait(1000))
        self.backend.complete_contact_migration.assert_called_with(
            self.alice.profile_pub_key, self.alice.onion_pub_key, '0BE')
        self.backend.select_profile.assert_called_once_with(self.home_id)
        self.assertEqual(self.window.status_text, 'Contact migration completed.')
        self.assertEqual(self.window._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.home_id)
        self.assertEqual(self.window.selected_address, self.alice.onion_address)
        self.assertFalse(button.isVisible())

    def test_reopening_pending_receiver_migration_skips_relay_confirmation(self) -> None:
        """Resume the existing Receiver stage after the previous confirmation popover was closed."""
        self.prepare_pending_migration()
        self.backend.awaits_receiver_migration_code.return_value = True
        self.window._open_complete_migration()
        receiver = self.migration_popover()
        self.assertIn('Confirmation Code (from Receiver)', [label.text() for label in receiver.findChildren(QLabel)])
        self.window.accent_color_changed.emit('#123456')
        self.assertIn('#123456', receiver.styleSheet())
        self.backend.begin_contact_migration.assert_not_called()
        self.backend.select_profile.assert_not_called()

    def test_migration_popover_backend_and_presentation_errors_are_reported_without_switching_profiles(self) -> None:
        """Keep migration pending when its record or confirmation controls cannot be opened."""
        self.prepare_pending_migration()
        self.backend.get_pending_migration.side_effect = OSError('Migration read failed')
        self.window._open_complete_migration()
        self.assertEqual(self.window.status_text, 'Migration read failed')
        self.backend.get_pending_migration.side_effect = None
        with patch('src.gui.transmitter.main_window.transmitter_main_window.CompleteMigrationPopover',
                   side_effect=OSError('Confirmation unavailable')):
            self.window._open_complete_migration()
            self.assertEqual(self.window.status_text, 'Confirmation unavailable')
            self.window._show_receiver_migration_confirmation(
                self.alice.profile_pub_key, self.alice.onion_pub_key, 'Alice', self.destination)
            self.assertEqual(self.window.status_text, 'Confirmation unavailable')
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.backend.select_profile.assert_not_called()

    def test_receiver_migration_confirmation_and_finish_reject_stale_contact_or_profile(self) -> None:
        """A delayed acceptance must not replace the currently browsed contact or profile."""
        self.prepare_pending_migration()
        self.window._backend = None
        self.window._show_receiver_migration_confirmation(
            self.alice.profile_pub_key, self.alice.onion_pub_key, 'Alice', self.destination)
        self.window._finish_contact_migration(self.destination, self.alice.onion_pub_key)
        self.window._backend = self.backend
        self.window.set_selected_recipient(create_contact('Bob').onion_address, ready=True)
        self.window._show_receiver_migration_confirmation(
            self.alice.profile_pub_key, self.alice.onion_pub_key, 'Alice', self.destination)
        self.window._finish_contact_migration(self.destination, self.alice.onion_pub_key)
        self.window.set_selected_recipient(self.alice.onion_address, ready=True)
        self.backend.onion_service.profiles.active_profile_pub_key = self.destination
        self.window._show_receiver_migration_confirmation(
            self.alice.profile_pub_key, self.alice.onion_pub_key, 'Alice', self.destination)
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.backend.select_profile.assert_not_called()

    def test_completed_migration_reports_destination_profile_selection_failure(self) -> None:
        """Report a rejected destination selection without claiming the GUI has completed its switch."""
        self.prepare_pending_migration()
        self.backend.select_profile.side_effect = OSError('Destination unavailable')
        self.window._finish_contact_migration(self.destination, self.alice.onion_pub_key)
        self.backend.select_profile.assert_called_once_with(self.home_id)
        self.assertEqual(self.window.status_text, 'Destination unavailable')
        self.assertEqual(self.window._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.work_id)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Message Search                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def prepare_message_search(self) -> MessageSearchPopover:
        """Open the actual search control for a backend-confirmed contact and session message."""
        self.prepare_profile_contacts()
        self.search_query = '  Straße <tag> & onion 🧅  '
        self.live_search_message = MessageHistoryDisplay(datetime(2026, 7, 16, 14, 2, 31), 'You',
                                                         self.search_query, False, is_from_user=True)
        self.stored_search_message = replace(self.live_search_message,
                                             timestamp=self.live_search_message.timestamp - timedelta(days=1))
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'Message history loaded',
                                                                       (self.stored_search_message,))
        self.window.message_input.setPlainText('Unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.append_message_history(self.alice.onion_address, self.live_search_message)
        self.window.conversation_pane.header.conversation_menu_button.click()
        QTest.mouseClick(self.window.conversation_pane.header.search_button, Qt.MouseButton.LeftButton)
        popover = self.search_popover()
        popover.search_input.setText(self.search_query)
        self.window.search_loaded_messages(self.search_query)
        self.app.processEvents()
        return popover

    def search_popover(self) -> MessageSearchPopover:
        """Require the currently owned native message-search form."""
        popover = self.window._message_search_handle.popover
        assert isinstance(popover, MessageSearchPopover)
        return popover

    def test_search_ignores_hidden_controls_missing_selection_and_closed_forms(self) -> None:
        """Ignore stale requests without reopening a search or sending a Receiver command."""
        self.window.open_message_search()
        self.window.search_loaded_messages('Query')
        self.window.submit_message_search('Query')
        self.window.toggle_message_search_history(True)
        self.assertIsNone(self.window._message_search_handle.popover)
        self.backend.search_messages.assert_not_called()
        popover = self.prepare_message_search()
        self.window.close_message_search()
        self.window.search_loaded_messages('Query')
        self.window.submit_message_search('Query')
        self.window.toggle_message_search_history(True)
        self.assertTrue(popover.isHidden())
        self.assertIsNone(self.window._message_search_handle.popover)
        self.backend.search_messages.assert_not_called()
        self.backend.access_message_log.assert_not_called()

        # A stale visible header can outlive logical recipient selection for one callback.
        self.window.set_selected_recipient(None)
        self.window.open_message_search()
        self.assertFalse(self.search_popover().history_toggle.isChecked())
        self.window.submit_message_search('Query')
        self.window.toggle_message_search_history(True)
        self.backend.search_messages.assert_not_called()
        self.backend.access_message_log.assert_not_called()
        self.window.open_message_search()
        self.assertIsNone(self.window._message_search_handle.popover)

    def test_search_submits_exact_contact_and_group_queries_and_selects_the_matching_result(self) -> None:
        """Send the full query under the selected recipient and wire result clicks to the transcript."""
        popover = self.prepare_message_search()
        self.assertTrue(self.window._message_search_handle.is_open_for(
            self.window.conversation_pane.header.conversation_menu_button))
        self.assertFalse(popover.history_toggle.isChecked())
        QTest.mouseClick(popover.search_button, Qt.MouseButton.LeftButton)
        self.backend.search_messages.assert_called_once_with(self.alice.onion_address, self.search_query, include_history=False)
        self.assertEqual(popover.results.count(), 1)
        self.assertIs(popover.results.item(0).data(Qt.ItemDataRole.UserRole), self.live_search_message)
        item = popover.results.item(0)
        QTest.mouseClick(popover.results.viewport(), Qt.MouseButton.LeftButton,
                         pos=popover.results.visualItemRect(item).center())
        self.assertIsNone(self.window._message_search_handle.popover)
        self.assertIsNotNone(self.window.message_view._message_highlight_frame)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')

        group = GroupDisplay('Family', GroupID(b'GRP1').hr_value, (self.alice.onion_address,), True, False)
        self.backend.list_groups.return_value = [group]
        self.backend.select_group.return_value = group
        self.window.refresh_contacts(emit_selection=False)
        selector = GROUP_SELECTOR_PREFIX + group.group_id
        self.assertTrue(self.window.select_contact_address(selector))
        self.window.append_message_history(selector, self.live_search_message)
        self.window.open_message_search()
        popover = self.search_popover()
        popover.search_input.setText(self.search_query)
        QTest.keyClick(popover.search_input, Qt.Key.Key_Return)
        self.backend.search_messages.assert_called_with(GroupID.from_string(group.group_id), self.search_query, include_history=False)
        self.assertEqual(popover.results.count(), 1)
        self.assertIs(popover.results.item(0).data(Qt.ItemDataRole.UserRole), self.live_search_message)
        self.backend.access_message_log.assert_not_called()

    def test_already_loaded_history_is_enabled_and_can_be_excluded_without_authenticating(self) -> None:
        """Reuse confirmed history without a password prompt and honor later session-only searches."""
        self.prepare_message_search()
        self.window.store_message_history(self.alice.onion_address, [self.stored_search_message])
        self.backend.settings.ask_password_for_log_access = True
        self.window.close_message_search()
        self.window.open_message_search()
        popover = self.search_popover()
        self.assertTrue(popover.history_toggle.isChecked())
        popover.search_input.setText(self.search_query)
        QTest.mouseClick(popover.search_button, Qt.MouseButton.LeftButton)
        self.assertEqual(popover.results.count(), 2)
        self.backend.search_messages.assert_called_with(self.alice.onion_address, self.search_query, include_history=True)
        for enabled in (False, True):
            QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
            self.assertEqual(popover.history_toggle.isChecked(), enabled)
            self.assertEqual(popover.results.count(), 2 if enabled else 1)
            self.backend.search_messages.assert_called_with(self.alice.onion_address, self.search_query, include_history=enabled)
        self.assertIsNone(self.window._action_authentication_popover)
        self.backend.authenticate_master_password.assert_not_called()
        self.backend.access_message_log.assert_not_called()
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')

    def test_history_toggle_loads_full_history_without_password_when_access_control_is_off(self) -> None:
        """Load once with count zero and retain both the query and unsent draft."""
        popover = self.prepare_message_search()
        QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
        self.backend.access_message_log.assert_called_once_with(self.alice.onion_address, 0, False)
        self.backend.authenticate_master_password.assert_not_called()
        self.assertTrue(popover.history_toggle.isChecked())
        self.assertTrue(self.window.has_stored_message_history(self.alice.onion_address))
        self.assertEqual(popover.results.count(), 2)
        self.assertIs(popover.results.item(0).data(Qt.ItemDataRole.UserRole), self.stored_search_message)
        self.assertEqual(self.window.loaded_message_history(self.alice.onion_address),
                         [self.stored_search_message, self.live_search_message])
        self.assertEqual(self.window.message_view.toPlainText().count('Straße <tag> & onion 🧅'), 2)
        self.assertEqual(popover.search_input.text(), self.search_query)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.assertEqual(self.window.status_text, 'Message history loaded')
        self.backend.search_messages.assert_called_once_with(self.alice.onion_address, self.search_query, include_history=True)

    def test_history_authentication_rejects_then_loads_only_after_password_confirmation(self) -> None:
        """Keep history excluded until the backend accepts the current master password."""
        popover = self.prepare_message_search()
        self.backend.settings.ask_password_for_log_access = True
        self.backend.authenticate_master_password.return_value = False
        QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
        authentication = self.window._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.assertFalse(popover.history_toggle.isChecked())
        self.assertFalse(popover.history_toggle.isEnabled())
        self.assertIs(self.window._action_authentication_anchor, popover.history_toggle)
        self.assertEqual(authentication.ARROW_EDGE, 'top')
        self.assertEqual(authentication.arrow_alignment, 'left')
        self.assertIn('Search in stored message history.', [label.text() for label in authentication.findChildren(QLabel)])
        authentication.password_input.setText('Wrong password')
        QTest.mouseClick(authentication.authenticate_button, Qt.MouseButton.LeftButton)
        self.assertEqual(authentication.status_label.text(), 'Invalid master password.')
        self.assertTrue(authentication.isVisible())
        self.assertFalse(self.window.has_stored_message_history(self.alice.onion_address))
        self.assertEqual(popover.results.count(), 1)
        self.backend.access_message_log.assert_not_called()
        self.backend.search_messages.assert_not_called()
        self.backend.authenticate_master_password.return_value = True
        authentication.password_input.setText('Correct password')
        QTest.mouseClick(authentication.authenticate_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.backend.authenticate_master_password.call_args_list,
                         [call('Wrong password'), call('Correct password')])
        self.backend.access_message_log.assert_called_once_with(self.alice.onion_address, 0, False)
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertTrue(popover.history_toggle.isEnabled())
        self.assertTrue(popover.history_toggle.isChecked())
        self.assertEqual(popover.results.count(), 2)
        self.assertEqual(popover.search_input.text(), self.search_query)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.backend.search_messages.assert_called_once_with(self.alice.onion_address, self.search_query, include_history=True)

    def test_canceling_history_authentication_or_search_leaves_history_unloaded(self) -> None:
        """Dismiss the pending password action and restore the toggle without loading plaintext."""
        popover = self.prepare_message_search()
        self.backend.settings.ask_password_for_log_access = True
        for close_search in (False, True):
            with self.subTest(close_search=close_search):
                QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
                authentication = self.window._action_authentication_popover
                assert isinstance(authentication, ActionAuthenticationPopover)
                if close_search:
                    self.window.close_message_search()
                    self.assertIsNone(self.window._message_search_handle.popover)
                else:
                    QTest.mouseClick(authentication.cancel_button, Qt.MouseButton.LeftButton)
                    self.assertIs(self.window._message_search_handle.popover, popover)
                self.assertIsNone(self.window._action_authentication_popover)
                self.assertTrue(authentication.isHidden())
                self.assertTrue(popover.history_toggle.isEnabled())
                self.assertFalse(popover.history_toggle.isChecked())
                authentication.submitted.emit('Late password')
                self.backend.authenticate_master_password.assert_not_called()
                self.backend.access_message_log.assert_not_called()
                self.backend.search_messages.assert_not_called()
        self.assertFalse(self.window.has_stored_message_history(self.alice.onion_address))
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')

    def test_delayed_history_completion_does_not_load_for_replaced_search_or_changed_recipient(self) -> None:
        """Reject a captured completion if its original form or recipient no longer owns the search."""
        self.prepare_message_search()
        self.backend.settings.ask_password_for_log_access = True
        for change in ('replace', 'recipient'):
            with self.subTest(change=change):
                with patch.object(ActionAuthenticationMixin, 'open_action_authentication',
                                  wraps=self.window.open_action_authentication) as open_authentication:
                    self.window.toggle_message_search_history(True)
                complete: Callable[[], None] = open_authentication.call_args.kwargs['on_authenticated']
                if change == 'replace':
                    self.window.close_message_search()
                    self.window.open_message_search()
                else:
                    # Simulate a selection-state update arriving before the form's closure callback.
                    self.window._selected_address = create_contact('Bob').onion_address
                complete()
                self.backend.access_message_log.assert_not_called()
                self.backend.search_messages.assert_not_called()
                self.assertFalse(self.window.has_stored_message_history(self.alice.onion_address))
                self.assertFalse(self.search_popover().history_toggle.isChecked())
                self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')
        self.window.close_message_search()

    def test_search_and_history_backend_failures_keep_scope_draft_and_results_intact(self) -> None:
        """Report recoverable command and log-read failures without enabling unconfirmed history."""
        popover = self.prepare_message_search()
        for error in (OSError('Search unavailable'), ValidationError('Invalid search')):
            with self.subTest(error=type(error).__name__):
                self.backend.search_messages.side_effect = error
                QTest.mouseClick(popover.search_button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.window.status_text, str(error))
                self.assertEqual(popover.results.count(), 1)
                self.assertFalse(popover.history_toggle.isChecked())
                self.assertTrue(popover.isVisible())
        self.backend.search_messages.side_effect = None
        self.backend.search_messages.reset_mock()
        for error in (OSError('Log unavailable'), ValidationError('Invalid log')):
            with self.subTest(error=type(error).__name__):
                self.backend.access_message_log.side_effect = error
                QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
                self.assertEqual(self.window.status_text, str(error))
                self.assertFalse(popover.history_toggle.isChecked())
                self.assertFalse(self.window.has_stored_message_history(self.alice.onion_address))
                self.assertEqual(popover.results.count(), 1)
                self.backend.search_messages.assert_not_called()
        self.assertEqual(popover.search_input.text(), self.search_query)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')

    def test_detached_backend_reports_search_and_history_requests_without_loading(self) -> None:
        """Retain local matches when command submission or history access loses its backend."""
        popover = self.prepare_message_search()
        self.window._backend = None
        QTest.mouseClick(popover.search_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertEqual(popover.results.count(), 1)
        QTest.mouseClick(popover.history_toggle, Qt.MouseButton.LeftButton)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertFalse(popover.history_toggle.isChecked())
        self.assertFalse(self.window.has_stored_message_history(self.alice.onion_address))
        self.backend.access_message_log.assert_not_called()
        self.backend.search_messages.assert_not_called()
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertEqual(self.window.message_input.toPlainText(), 'Unsent draft')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Message Forwarding                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def prepare_forward_recipients(self) -> None:
        """Bind contacts and a reused group ID to the profiles that own them."""
        self.prepare_profile_contacts()
        work_alice = contact_display_from_contact(self.alice)
        home_alice = contact_display_from_contact(create_contact(profile_pub_key=self.destination))
        home_bob   = contact_display_from_contact(create_contact('Bob', profile_pub_key=self.destination))

        shared_group_id = GroupID(b'GRP1').hr_value
        contacts        = {self.work_id: [work_alice], self.home_id: [home_alice, home_bob]}
        groups          = {self.work_id: [GroupDisplay('Work room', shared_group_id, (work_alice.address,), True, False)],
                           self.home_id: [GroupDisplay('Home room', shared_group_id, (home_alice.address,), True, False)]}

        def list_contacts(profile: O[OnionPublicKeyProfile] = None) -> list[ContactDisplay]:
            """Read a chosen profile without changing the backend's active owner."""
            return contacts[self.active_id if profile is None else profile.public_bytes_raw.hex()]

        def list_groups(profile: O[OnionPublicKeyProfile] = None) -> list[GroupDisplay]:
            """Keep identical group IDs separated by profile."""
            return groups[self.active_id if profile is None else profile.public_bytes_raw.hex()]

        def select_contact(address: str, *, queue_receiver: O[bool]) -> ContactDisplay:
            """Confirm the selected contact under the active profile."""
            self.assertTrue(queue_receiver is None or isinstance(queue_receiver, bool))
            return next(contact for contact in contacts[self.active_id] if contact.address == address)

        def select_group(group_id: str, *, queue_receiver: O[bool]) -> GroupDisplay:
            """Confirm the selected group under the active profile."""
            self.assertTrue(queue_receiver is None or isinstance(queue_receiver, bool))
            return next(group for group in groups[self.active_id] if group.group_id == group_id)

        self.backend.list_contacts.side_effect  = list_contacts
        self.backend.list_groups.side_effect    = list_groups
        self.backend.select_contact.side_effect = select_contact
        self.backend.select_group.side_effect   = select_group
        self.window.refresh_contacts(select_address=self.alice.onion_address, emit_selection=False)
        self.assertTrue(self.window.select_contact_address(self.alice.onion_address))
        self.window.message_input.setPlainText('Original unsent draft')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)

    def forward_panel(self) -> ForwardMessagePanel:
        """Require the currently owned native forwarding chooser."""
        panel = self.window._forward_message_panel
        assert isinstance(panel, ForwardMessagePanel)
        return panel

    def test_bubble_forward_menu_opens_chooser_and_cancel_preserves_conversation_and_draft(self) -> None:
        """Check that the full message text reaches the panel from the transcript."""
        self.prepare_forward_recipients()
        text = '  First line\n<tag> & "quotes" %20 🧅  '
        message = MessageHistoryDisplay(datetime(2026, 7, 16, 14, 2, 31), 'You', text, False,
                                         is_from_user=True, message_id=BytesMessageID(b'FORWARD1'))
        self.window.append_message_history(self.alice.onion_address, message)
        self.app.processEvents()
        cursor = self.window.message_view.document().find('First line')
        self.assertFalse(cursor.isNull())
        cursor.setPosition(cursor.selectionStart() + 1)
        point = self.window.message_view.cursorRect(cursor).center() + QPoint(2, 0)
        event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                  self.window.message_view.viewport().mapToGlobal(point))
        self.window.message_view.contextMenuEvent(event)
        menu = self.window.message_view._message_context_menu
        assert menu is not None
        forward = next(action for action in menu.actions() if action.text() == 'Forward')
        self.assertTrue(forward.isEnabled())
        forward.trigger()
        panel = self.forward_panel()
        self.assertEqual(panel.message_text, text)
        self.assertIs(self.window._right_pane.currentWidget(), panel)
        panel.profiles.setCurrentRow(1)
        self.assertEqual(self.active_id, self.work_id)
        self.assertEqual(self.window.selected_address, self.alice.onion_address)
        panel.cancel_button.click()
        self.assertIsNone(self.window._forward_message_panel)
        self.assertEqual(panel.message_text, '')
        self.assertIs(self.window._right_pane.currentWidget(), self.window.conversation_pane)
        self.assertEqual(self.active_id, self.work_id)
        self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')
        self.backend.send_message.assert_not_called()

    def test_forward_ok_selects_contacts_and_groups_across_profiles_and_copies_exact_text(self) -> None:
        """Commit the confirmed conversation and leave the copied message ready for review."""
        self.prepare_forward_recipients()
        text = '  First line\n<tag> & "quotes" %20 🧅  '
        for profile_row, recipient_row in ((0, 0), (1, 0), (1, 2)):
            with self.subTest(profile_row=profile_row, recipient_row=recipient_row):
                self.window.open_message_forwarding(text, 0)
                panel = self.forward_panel()
                panel.profiles.setCurrentRow(profile_row)
                panel.contacts.setCurrentRow(recipient_row)
                item = panel.contacts.currentItem()
                assert item is not None
                selector = str(item.data(Qt.ItemDataRole.UserRole))
                panel.ok_button.click()
                self.assertIsNone(self.window._forward_message_panel)
                self.assertEqual(self.active_id, self.work_id if profile_row == 0 else self.home_id)
                self.assertEqual(self.window.selected_address, selector)
                self.assertTrue(self.window.selected_contact_ready)
                self.assertEqual(self.window.message_input.toPlainText(), text)
                self.assertEqual(self.window.message_input.textCursor().position(), len(text.encode('utf-16-le')) // 2)
                self.assertEqual(panel.message_text, '')
        group = self.window.group_for_id(GroupID(b'GRP1').hr_value)
        assert group is not None
        self.assertEqual(group.name, 'Home room')
        self.backend.send_message.assert_not_called()
        self.backend.send_file.assert_not_called()

    def test_forward_open_rejects_missing_backend_expired_source_and_backend_failure(self) -> None:
        """Report opening failures without creating a partial workflow."""
        self.window.open_message_forwarding('Source', 0)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertIsNone(self.window._forward_message_panel)
        self.prepare_forward_recipients()
        with patch('src.gui.transmitter.main_window.transmitter_main_window.time.time', return_value=100):
            self.window.open_message_forwarding('Source', 100)
        self.assertEqual(self.window.status_text, 'The message to forward has expired.')
        self.assertIsNone(self.window._forward_message_panel)
        self.backend.list_profiles.side_effect = OSError('Profiles unavailable')
        self.window.open_message_forwarding('Source', 0)
        self.assertEqual(self.window.status_text, 'Profiles unavailable')
        self.assertIsNone(self.window._forward_message_panel)

    def test_reopening_forwarding_releases_previous_copy_and_ignores_stale_callbacks(self) -> None:
        """Let only the currently owned panel accept recipients or expiry callbacks."""
        self.prepare_forward_recipients()
        self.window.open_message_forwarding('First source', 0)
        old = self.forward_panel()
        self.window.open_message_forwarding('Second source', 0)
        current = self.forward_panel()
        self.assertIsNot(current, old)
        self.assertEqual(old.message_text, '')
        self.window._accept_forward_recipient(old, self.work_id, self.alice.onion_address)
        self.window._expire_forward_message(old)
        self.assertIs(self.window._forward_message_panel, current)
        self.assertEqual(current.message_text, 'Second source')
        self.window._backend = None
        self.window._accept_forward_recipient(current, self.work_id, self.alice.onion_address)
        self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')
        self.window._close_forward_message_panel()
        self.window._close_forward_message_panel()
        self.assertIsNone(self.window._forward_message_panel)

    def test_forward_expiry_closes_the_panel_before_destination_selection(self) -> None:
        """Discard the forwarding copy at the original deadline, including late OK requests."""
        self.prepare_forward_recipients()
        with patch('src.gui.transmitter.main_window.transmitter_main_window.time.time', return_value=100) as clock:
            for expiry_path in ('timer', 'accept'):
                with self.subTest(expiry_path=expiry_path):
                    clock.return_value = 100
                    self.window.open_message_forwarding('Source', 101)
                    panel = self.forward_panel()
                    panel.contacts.setCurrentRow(0)
                    clock.return_value = 101
                    if expiry_path == 'timer':
                        panel._expiry_timer.timeout.emit()
                    else:
                        self.window._accept_forward_recipient(panel, self.work_id, self.alice.onion_address)
                    self.assertIsNone(self.window._forward_message_panel)
                    self.assertEqual(panel.message_text, '')
                    self.assertFalse(panel._expiry_timer.isActive())
                    self.assertEqual(self.window.status_text, 'The message to forward has expired.')
                    self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')

    def test_forward_checks_destination_ownership_again_before_switching_profiles(self) -> None:
        """Reject disappeared contacts and groups without switching the active owner."""
        self.prepare_forward_recipients()
        for selector in ('missing-contact', GROUP_SELECTOR_PREFIX + GroupID(b'GONE').hr_value):
            with self.subTest(selector=selector):
                self.window.open_message_forwarding('Source', 0)
                panel = self.forward_panel()
                self.window._accept_forward_recipient(panel, self.home_id, selector)
                self.assertEqual(panel.notice.text(), 'The selected contact or group is no longer available.')
                self.assertEqual(self.active_id, self.work_id)
                self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')
                self.assertIs(self.window._forward_message_panel, panel)

    def test_forward_reports_profile_switch_and_conversation_activation_failures(self) -> None:
        """Keep the chooser and its source when backend activation cannot complete."""
        self.prepare_forward_recipients()
        self.window.open_message_forwarding('Source', 0)
        panel = self.forward_panel()
        self.backend.select_profile.side_effect = OSError('Profile unavailable')
        self.window._accept_forward_recipient(panel, self.home_id, self.alice.onion_address)
        self.assertEqual(panel.notice.text(), 'Profile unavailable')
        self.assertEqual(self.window.status_text, 'Profile unavailable')
        self.assertEqual(self.active_id, self.work_id)
        self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')

        self.backend.select_contact.side_effect = ValidationError('Contact unavailable')
        self.window._accept_forward_recipient(panel, self.work_id, self.alice.onion_address)
        self.assertEqual(panel.notice.text(), 'Contact unavailable')
        self.assertFalse(self.window.selected_contact_ready)
        self.assertIs(self.window._forward_message_panel, panel)
        self.assertEqual(panel.message_text, 'Source')

    def test_forward_retains_source_when_the_conversation_row_disappears_during_refresh(self) -> None:
        """Avoid filling the original composer after a destination vanishes mid-selection."""
        self.prepare_forward_recipients()
        self.window.open_message_forwarding('Source', 0)
        panel = self.forward_panel()
        self.backend.list_contacts.side_effect = [[contact_display_from_contact(self.alice)], []]
        self.window._accept_forward_recipient(panel, self.work_id, self.alice.onion_address)
        self.assertIs(self.window._forward_message_panel, panel)
        self.assertEqual(panel.message_text, 'Source')
        self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')
        self.assertEqual(self.window.contacts_widget.count(), 1)  # The group remains available.

    def test_forward_does_not_fill_a_disabled_or_hidden_composer(self) -> None:
        """Retain the forwarding source when the selected conversation cannot accept text."""
        self.prepare_forward_recipients()
        for unavailable in ('disabled', 'hidden'):
            with self.subTest(unavailable=unavailable):
                self.window.open_message_forwarding('Source', 0)
                panel = self.forward_panel()

                def make_composer_unavailable(*_args: object) -> bool:
                    """Model readiness changing after the backend accepts the conversation."""
                    self.window.set_selected_contact_ready(True)
                    self.window.message_input.setEnabled(unavailable != 'disabled')
                    self.window.conversation_pane.composer.setVisible(unavailable != 'hidden')
                    return True

                with patch.object(ComposerCommandsMixin, 'select_contact_address',
                                  side_effect=make_composer_unavailable):
                    self.window._accept_forward_recipient(panel, self.work_id, self.alice.onion_address)
                self.assertEqual(panel.notice.text(), 'The selected conversation is currently unavailable for messages.')
                self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')
                self.assertEqual(panel.message_text, 'Source')

    def test_forward_rechecks_expiry_after_conversation_activation(self) -> None:
        """Avoid restoring expired text if selecting the destination takes too long."""
        self.prepare_forward_recipients()
        with patch('src.gui.transmitter.main_window.transmitter_main_window.time.time', return_value=100) as clock:
            self.window.open_message_forwarding('Source', 101)
            panel = self.forward_panel()

            def finish_after_expiry(*_args: object) -> bool:
                """Model an otherwise ready conversation completing at the source deadline."""
                self.window.set_selected_contact_ready(True)
                clock.return_value = 101
                return True

            with patch.object(ComposerCommandsMixin, 'select_contact_address', side_effect=finish_after_expiry):
                self.window._accept_forward_recipient(panel, self.work_id, self.alice.onion_address)
            self.assertIsNone(self.window._forward_message_panel)
            self.assertEqual(panel.message_text, '')
            self.assertEqual(self.window.status_text, 'The message to forward has expired.')
            self.assertEqual(self.window.message_input.toPlainText(), 'Original unsent draft')

    def test_left_navigation_and_other_right_pane_workflows_dismiss_forwarding(self) -> None:
        """Release the source whenever another navigation action replaces its chooser."""
        self.prepare_forward_recipients()
        for action in ('contact', 'profile', 'system log', 'add', 'migration', 'address change'):
            with self.subTest(action=action):
                self.window.open_message_forwarding('Source', 0)
                panel = self.forward_panel()
                if action == 'contact':
                    self.window.contacts_widget.itemClicked.emit(self.window.contacts_widget.item(0))
                elif action == 'profile':
                    self.window._profiles.itemClicked.emit(self.window._profiles.item(0))
                elif action == 'system log':
                    self.window._system_log_button.click()
                elif action == 'add':
                    self.window._add_button.click()
                    menu = self.window._add_menu
                    assert menu is not None
                    menu.close()
                elif action == 'migration':
                    self.window._open_profile_migration(self.profiles()[0])
                    self.window._close_profile_migration()
                else:
                    self.window.open_contact_address_change(self.alice.onion_address)
                    self.window._close_contact_address_change()
                self.assertIsNone(self.window._forward_message_panel)
                self.assertEqual(panel.message_text, '')

    def test_profile_creation_and_rename_wait_for_authentication(self) -> None:
        """Require acceptance before showing creation or persisting a captured rename."""
        self.window.set_backend(self.backend)
        self.backend.settings.auth_create_profile   = True
        self.backend.settings.auth_profile_settings = True
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window.create_profile()
            self.assertIsNone(self.window._create_profile_popover)
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile creation canceled.')
            prompt.call_args.kwargs['on_authenticated']()
            self.assertIsInstance(self.window._create_profile_popover, CreateProfilePopover)
            with patch('src.gui.transmitter.main_window.transmitter_main_window.QInputDialog.getText',
                       return_value=(' Renamed ', True)):
                self.window._rename_profile(self.rows[0])
            self.backend.rename_profile.assert_not_called()
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile rename canceled.')
            prompt.call_args.kwargs['on_authenticated']()
            self.backend.rename_profile.assert_called_once_with(self.work_id, 'Renamed')

    def test_profile_availability_authentication_handles_missing_and_unreadable_profiles(self) -> None:
        """Read the active identity before asking to change a profile's online state."""
        self.window.set_backend(self.backend)
        self.backend.settings.auth_profile_online = True

        self.backend.list_profiles.side_effect = OSError('Cannot read profiles')
        self.window._change_profile_online(self.work_id, True)
        self.assertEqual(self.window.status_text, 'Cannot read profiles')
        self.backend.list_profiles.side_effect  = None
        self.backend.list_profiles.return_value = []
        self.window._change_profile_online(self.work_id, True)
        self.assertEqual(self.window.status_text, 'Profile no longer exists.')
        self.backend.list_profiles.side_effect = self.profiles
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window._change_profile_online(self.work_id, True)
            self.backend.set_profile_online.assert_not_called()
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile availability change canceled.')
            prompt.call_args.kwargs['on_authenticated']()
        self.backend.set_profile_online.assert_called_once_with(self.work_id, True)

    def test_profile_deletion_and_settings_wait_for_authentication(self) -> None:
        """Apply captured settings and deletion only after their separate protected prompts."""
        self.window.set_backend(self.backend)
        self.backend.settings.auth_profile_settings = True
        self.backend.settings.auth_delete_profile   = True
        self.window._open_profile_settings(self.rows[0])
        dialog = self.window._profile_settings_dialog
        assert dialog is not None
        dialog.profile_name.setText('Renamed')
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window._save_profile_settings(self.rows[0], dialog)
            self.backend.rename_profile.assert_not_called()
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile settings change canceled.')
            prompt.call_args.kwargs['on_authenticated']()
            self.backend.rename_profile.assert_called_once_with(self.work_id, 'Renamed')
            self.backend.update_profile_schedule.assert_called_once_with(
                self.work_id, bring_online_on_login=self.rows[0].bring_online_on_login,
                timezone_name=self.rows[0].timezone_name, schedule=self.rows[0].schedule)
            self.window._delete_profile(self.rows[0])
            popover = self.window._delete_profile_popover
            assert popover is not None
            self.window._confirm_profile_deletion(popover, self.work_id)
            self.backend.delete_empty_profile.assert_not_called()
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile deletion canceled.')
            prompt.call_args.kwargs['on_authenticated']()
            self.backend.delete_empty_profile.assert_called_once_with(self.work_id)
            self.window._confirm_profile_deletion(popover, self.work_id)
            self.window._delete_confirmed_profile(popover, self.work_id)
            self.assertEqual(self.backend.delete_empty_profile.call_count, 1)

    def test_migration_chooser_and_request_require_separate_authentication(self) -> None:
        """Authorize destination selection before independently authorizing the captured migration."""
        self.prepare_profile_contacts()
        self.backend.settings.auth_create_profile  = True
        self.backend.settings.auth_migrate_profile = True
        self.window._open_profile_migration(self.rows[0])
        view = self.window._profile_migration_view
        assert view is not None
        view.contact_list.item(0).setSelected(True)
        self.window._send_profile_migration(view)
        self.backend.send_migration_request.assert_not_called()
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            view.ok_button.click()
            self.assertIsNone(view._profile_selection)
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile selection canceled.')
            show_profiles = prompt.call_args.kwargs['on_authenticated']
            show_profiles()
            chooser = view._profile_selection
            assert chooser is not None
            chooser.existing_radio.click()
            chooser.profile_combo.setCurrentIndex(chooser.profile_combo.findData(self.home_id))
            view.ok_button.click()
            self.backend.send_migration_request.assert_not_called()
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile migration canceled.')
            send = prompt.call_args.kwargs['on_authenticated']
            send()
            self.backend.send_migration_request.assert_called_once()
            show_profiles()
            send()
            self.assertEqual(self.backend.send_migration_request.call_count, 1)

    def test_complete_migration_authentication_cannot_follow_a_changed_recipient(self) -> None:
        """Discard a delayed completion request after its selected contact changes."""
        self.prepare_pending_migration()
        self.backend.settings.auth_migrate_profile = True
        with patch.object(ActionAuthenticationMixin, 'open_action_authentication') as prompt:
            self.window._request_complete_migration()
            self.assertIsNone(self.window._complete_migration_handle.popover)
            prompt.call_args.kwargs['on_rejected']()
            self.assertEqual(self.window.status_text, 'Profile migration canceled.')
            complete = prompt.call_args.kwargs['on_authenticated']
            self.window.set_selected_recipient(None)
            complete()
            self.assertIsNone(self.window._complete_migration_handle.popover)
            self.window.set_selected_recipient(self.alice.onion_address, ready=True)
            complete()
            self.assertIsInstance(self.window._complete_migration_handle.popover, CompleteMigrationPopover)
        self.window._open_complete_migration()
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.window.close_complete_migration_popover()
        self.window.set_selected_recipient(None)
        self.window._request_complete_migration()
        self.assertIsNone(self.window._complete_migration_handle.popover)
        self.window.set_selected_recipient(self.alice.onion_address, ready=True)
        with patch.object(ContactListMixin, 'contact_for_address', return_value=None):
            self.window._open_complete_migration()
        self.assertIsNone(self.window._complete_migration_handle.popover)

    def test_delayed_profile_actions_do_nothing_after_backend_detachment(self) -> None:
        """Retire authorized callbacks when their owning page loses its backend."""
        self.window.set_backend(self.backend)
        self.window.create_profile()
        popover = self.window._create_profile_popover
        assert popover is not None
        self.window._backend = None
        self.window._open_create_profile()
        self.window._apply_profile_name(self.work_id, 'Ignored')
        self.window._apply_profile_online(self.work_id, True)
        self.window._apply_profile_settings(self.rows[0], 'Ignored', True, 'UTC', self.rows[0].schedule)
        self.backend.create_profile.assert_not_called()
        self.backend.rename_profile.assert_not_called()
        self.backend.set_profile_online.assert_not_called()
        self.backend.update_profile_schedule.assert_not_called()


if __name__ == '__main__':
    unittest.main()
