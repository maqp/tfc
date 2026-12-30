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
from typing import cast
from unittest.mock import call, Mock

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QAbstractItemView, QApplication, QDialog, QMainWindow, QMenu, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.group_id import GroupID
from src.common.statics import KexStatus
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import accent_palette, TEXT_MUTED, WHITE
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import SelectProfileDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.profile_settings_dialog import ProfileSettingsDialog
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.shared_ui_infrastructure.display_appearance import DisplaySettingChanges
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, GROUP_SELECTOR_PREFIX, SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestAppearanceMixin(unittest.TestCase):
    """Exercise real themed widgets and authenticated setting changes through their owning page."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real styles, popup children and native signals."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build a window with stored contact identities and a test backend."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.group = GroupDisplay('Alice', GroupID(b'abcd').hr_value, (self.alice.address,), True, False)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, message_text_contrast=50,
                                     load_message_log_automatically=False)
        self.backend.list_profiles.return_value = []
        self.backend.list_contacts.return_value = [self.alice]
        self.backend.list_groups.return_value = [self.group]
        self.stored = {
            'show_truncated_profile_address_in': 'profile_list',
            'show_truncated_address_in': 'both',
            'show_group_id_in': 'both',
            'double_space_action': 'deselect_contact',
            'accent_color': self.window.display_settings.accent_color,
        }
        self.backend.settings.get_setting_value.side_effect = self.stored.__getitem__
        self.window._backend = self.backend
        self.window.refresh_contacts(emit_selection=False)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Drain layout while widgets still exist, then delete their real owner."""
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_theme_reaches_page_and_nearest_application_shell(self) -> None:
        """Theme the nearest shell and embedded page without restyling its outside wrapper."""
        wrapper = QWidget()
        shell = QMainWindow(wrapper)
        shell.setCentralWidget(self.window)
        wrapper.setStyleSheet('QWidget { color: #123456; }')
        self.window.set_display_settings(replace(self.window.display_settings, accent_color='#4f8cff'))
        self.window.apply_accent_theme('#4f8cff')
        self.assertIn('#4f8cff', shell.styleSheet())
        self.assertIn('#4f8cff', self.window.styleSheet())
        self.assertEqual(wrapper.styleSheet(), 'QWidget { color: #123456; }')
        self.window.setParent(None)
        wrapper.deleteLater()

    def test_completion_menus_and_local_controls_refresh_from_active_palette(self) -> None:
        """Existing native popup children and locally styled controls receive the newly accepted palette."""
        menu = QMenu(self.window)
        self.window._add_menu = menu
        menu.addAction('Add address')
        menu.addMenu('Existing submenu')
        self.window._main_menu = QMenu(self.window)
        self.window._contact_context_menu = QMenu(self.window)
        self.window._send_context_menu = QMenu(self.window)
        settings = replace(self.window.display_settings, accent_color='#4f8cff')
        self.window.apply_display_settings(settings)
        accent, highlight, muted = accent_palette('#4f8cff')
        self.assertEqual(self.window.active_accent_color(), accent)
        self.assertEqual(self.window.accent_muted_color(), muted)
        popup = cast(QAbstractItemView, self.window.message_completer.popup())
        self.assertIn(f'selection-background-color: {muted}', popup.styleSheet())
        self.assertIn(f'background: {highlight}', popup.styleSheet())
        for menu in self.window.appearance_popup_menus:
            self.assertIn(accent, cast(QMenu, menu).styleSheet())
        self.assertIn(accent, self.window.message_view.styleSheet())
        self.assertIn(accent, self.window.conversation_pane.add_contact_help_button.styleSheet())
        self.window.set_verification_button_style('#abcdef')
        self.assertIn('color: #abcdef', self.window.verification_button.styleSheet())
        self.assertIn(TEXT_MUTED, self.window.verification_button.styleSheet())

    def test_contrast_uses_actual_bubble_background_and_caps_timestamp(self) -> None:
        """Zero contrast blends into each bubble, while full contrast reaches white with subdued metadata."""
        self.backend.settings.message_text_contrast = 0
        for background in ('#0e8071', '#394454'):
            with self.subTest(background=background):
                self.assertEqual(self.window.message_bubble_text_color(background), background)
                self.assertEqual(self.window.message_bubble_timestamp_color(background), background)
        self.backend.settings.message_text_contrast = 100
        self.assertEqual(self.window.message_text_color(), WHITE)
        self.assertEqual(self.window.message_bubble_text_color('#0e8071'), WHITE)
        self.assertNotEqual(self.window.message_timestamp_color(), WHITE)
        self.assertNotEqual(self.window.message_bubble_timestamp_color('#0e8071'), WHITE)
        self.assertEqual(self.window.message_html('<b>Escaped content</b>'),
                         f'<div style="color:{WHITE};"><b>Escaped content</b></div>')
        self.assertIn(TEXT_MUTED, self.window.no_conversation_selected_html())
        self.window._backend = None
        self.assertTrue(self.window.message_text_color().startswith('#'))

    def test_placeholder_and_dynamic_properties_refresh_real_widget_styles(self) -> None:
        """Muted placeholder intent persists through theme refresh, independently of selectable message text."""
        self.backend.settings.message_text_contrast = 100
        self.window.set_message_input_placeholder('Locked', muted=True)
        self.assertEqual(self.window.message_input.placeholderText(), 'Locked')
        self.assertIn(f'placeholder-text-color: {TEXT_MUTED}', self.window.message_input.styleSheet())
        self.window.set_message_input_placeholder('Message')
        self.assertIn(f'placeholder-text-color: {WHITE}', self.window.message_input.styleSheet())
        self.window.set_contacts_property('recipientState', 'ready')
        self.window.set_contacts_property('recipientState', 'ready')
        self.assertEqual(self.window.contacts_widget.property('recipientState'), 'ready')
        self.window.set_widget_property(self.window.send_button, 'readyToSend', 'false')
        self.assertEqual(self.window.send_button.property('readyToSend'), 'false')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_live_workflows_and_detached_overlays_receive_accent_once(self) -> None:
        """Update actual workflow and overlay state without opening replacement dialogs."""
        profile = ProfileDisplay(nick_to_profile_pub_key('Work').public_bytes_raw.hex(), 'Work', '', '',
                                 True, False, False, 'UTC', ())
        self.window._add_contact_dialog = AddContactDialog(self.window)
        self.window._profile_selection_dialog = SelectProfileDialog(self.window, [profile])
        self.window._key_exchange_dialog = PSKDisclaimerDialog(self.window)
        self.window._group_dialog = CreateGroupDialog(self.window, self.backend)
        self.window._open_profile_settings(profile)
        profile_overlay = cast(ProfileSettingsDialog, self.window._profile_settings_dialog)
        previous_timezone_style = profile_overlay.timezone_name.view().styleSheet()
        previous_timezone = profile_overlay.timezone_name.timezone_name()
        self.window._help_popover = TransmitterHelpPopover(self.window)
        self.window._about_popover = AboutPopover(self.window)
        signal = QSignalSpy(self.window.accent_color_changed)
        self.window.apply_display_settings(replace(self.window.display_settings, accent_color='#4f8cff'))
        self.assertEqual(signal.count(), 1)
        self.assertEqual(signal.at(0), ['#4f8cff'])
        self.assertEqual(cast(AddContactDialog, self.window.active_add_contact_dialog)._accent_color, '#4f8cff')
        self.assertEqual(cast(SelectProfileDialog, self.window.active_profile_selection_dialog)._accent_color, '#4f8cff')
        self.assertEqual(cast(PSKDisclaimerDialog, self.window.active_key_exchange_dialog)._accent_color, '#4f8cff')
        self.assertIn('#4f8cff', cast(CreateGroupDialog, self.window.active_group_dialog)._member_scroll.styleSheet())
        self.assertNotEqual(profile_overlay.timezone_name.view().styleSheet(), previous_timezone_style)
        self.assertIn(f'selection-background-color: {accent_palette("#4f8cff")[2]}',
                      profile_overlay.timezone_name.view().styleSheet())
        self.assertEqual(profile_overlay.timezone_name.timezone_name(), previous_timezone)
        self.assertEqual(cast(AboutPopover, self.window._about_popover)._accent_color, '#4f8cff')
        self.assertIn('#4f8cff', cast(TransmitterHelpPopover, self.window._help_popover).styleSheet())
        self.backend.set_accent_color.assert_called_once_with('#4f8cff')
        self.window._key_exchange_dialog = QDialog(self.window)
        self.window.apply_display_settings(replace(self.window.display_settings, accent_color='#15ad99'))
        self.assertEqual(signal.count(), 2)

    def test_visibility_refresh_keeps_contact_group_and_draft_identity(self) -> None:
        """Change scoped metadata while preserving each row's UserRole identity and label."""
        self.window.show_add_contact_placeholder('Draft', self.alice.address, 'Pending address')
        before = [self.window.contacts_widget.item(index).data(Qt.ItemDataRole.UserRole)
                  for index in range(self.window.contacts_widget.count())]
        settings = replace(self.window.display_settings, show_truncated_address_in=SecondaryIdentifierVisibility.HIDDEN,
                           show_group_id_in=SecondaryIdentifierVisibility.HIDDEN)
        self.window.apply_display_settings(settings)
        self.assertEqual([self.window.contacts_widget.item(index).data(Qt.ItemDataRole.UserRole)
                          for index in range(self.window.contacts_widget.count())], before)
        self.assertEqual(before, [self.alice.address, GROUP_SELECTOR_PREFIX + self.group.group_id,
                                  ADD_CONTACT_PLACEHOLDER_ACCOUNT])
        self.assertEqual([self.window.contacts_widget.item(index).data(RecipientListDelegate.META_ROLE)
                          for index in range(self.window.contacts_widget.count())], ['', '', 'Pending address'])

    def test_selected_recipient_refresh_respects_group_pending_key_flow_and_special_views(self) -> None:
        """Refresh the right native header without replacing a pending key-exchange workflow."""
        self.window.set_selected_recipient(GROUP_SELECTOR_PREFIX + self.group.group_id)
        self.window.apply_display_settings(replace(self.window.display_settings, double_space_action='lock'))
        self.assertEqual(self.window.conversation_title.text(), 'Alice')
        self.window.set_selected_recipient(self.alice.address)
        self.window.apply_display_settings(replace(self.window.display_settings, double_space_action='deselect_contact'))
        self.assertEqual(self.window.conversation_title.text(), self.alice.nick)
        pending = replace(self.alice, kex_status=KexStatus.PUB_KEY_PENDING)
        self.window.apply_contact_display(pending)
        self.window._key_exchange_dialog = QDialog(self.window)
        self.window.apply_display_settings(replace(self.window.display_settings, double_space_action='lock'))
        self.assertIn('Key Exchange', self.window.conversation_title.text())
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.conversation_title.setText('System Log')
        self.window.apply_display_settings(replace(self.window.display_settings, double_space_action='deselect_contact'))
        self.assertEqual(self.window.conversation_title.text(), 'System Log')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unchanged_settings_do_not_persist_emit_or_rebuild(self) -> None:
        """An equal snapshot has no backend operations or accent notification."""
        signal = QSignalSpy(self.window.accent_color_changed)
        self.window.apply_display_settings(replace(self.window.display_settings))
        self.backend.change_system_setting.assert_not_called()
        self.backend.settings.get_setting_value.assert_not_called()
        self.assertEqual(signal.count(), 0)
        self.assertEqual(DisplaySettingChanges.between(self.window.display_settings, self.window.display_settings),
                         DisplaySettingChanges(False, False, False, False))

    def test_display_preferences_are_saved_before_scope_and_accent_updates(self) -> None:
        """Commit only changed encrypted values, then notify each affected consumer once."""
        settings = GuiDisplaySettings(ProfileAddressVisibility.HIDDEN, SecondaryIdentifierVisibility.HEADER,
                                      SecondaryIdentifierVisibility.CONTACT_LIST, 'lock', '#4f8cff')
        operations = Mock()
        operations.attach_mock(self.backend.change_system_setting, 'persist')
        operations.attach_mock(self.backend.set_profile_address_scope, 'profile')
        operations.attach_mock(self.backend.set_contact_address_scope, 'contact')
        operations.attach_mock(self.backend.set_group_id_scope, 'group')
        operations.attach_mock(self.backend.set_accent_color, 'accent')
        self.window.apply_display_settings(settings)
        self.assertEqual(operations.mock_calls, [
            call.persist('show_truncated_profile_address_in', 'nowhere'),
            call.persist('show_truncated_address_in', 'conversation_window'),
            call.persist('show_group_id_in', 'contact_list'),
            call.persist('double_space_action', 'lock'),
            call.persist('accent_color', '#4f8cff'),
            call.profile(ProfileAddressVisibility.HIDDEN), call.contact(SecondaryIdentifierVisibility.HEADER),
            call.group(SecondaryIdentifierVisibility.CONTACT_LIST), call.accent('#4f8cff')])
        self.assertIs(self.window.display_settings, settings)

    def test_only_changed_value_is_persisted(self) -> None:
        """Unchanged database values are compared without redundant settings writes."""
        self.window.apply_display_settings(replace(self.window.display_settings, double_space_action='lock'))
        self.backend.change_system_setting.assert_called_once_with('double_space_action', 'lock')
        self.backend.set_accent_color.assert_not_called()
        self.backend.set_contact_address_scope.assert_not_called()

    def test_masking_freezes_accent_but_allows_local_visibility_and_shortcut_changes(self) -> None:
        """The accepted snapshot retains the masking accent while persisting other presentation choices."""
        self.backend.settings.traffic_masking = True
        original_accent = self.window.display_settings.accent_color
        signal = QSignalSpy(self.window.accent_color_changed)
        self.window.apply_display_settings(replace(self.window.display_settings, accent_color='#4f8cff',
                                                  double_space_action='lock'))
        self.assertEqual(self.window.display_settings.accent_color, original_accent)
        self.assertEqual(self.window.display_settings.double_space_action, 'lock')
        self.backend.change_system_setting.assert_called_once_with('double_space_action', 'lock')
        self.backend.set_accent_color.assert_not_called()
        self.assertEqual(signal.count(), 0)

    def test_backend_failure_does_not_publish_new_gui_snapshot(self) -> None:
        """A failed authenticated write leaves the visible preference snapshot and dependent scopes unchanged."""
        original = self.window.display_settings
        self.backend.change_system_setting.side_effect = OSError('Encrypted settings unavailable')
        with self.assertRaisesRegex(OSError, 'Encrypted settings unavailable'):
            self.window.apply_display_settings(replace(original, accent_color='#4f8cff'))
        self.assertIs(self.window.display_settings, original)
        self.backend.set_accent_color.assert_not_called()

    def test_local_startup_without_backend_and_authenticated_settings_loading(self) -> None:
        """Apply startup theme settings and preserve the enum values from authenticated settings."""
        self.window._backend = None
        settings = GuiDisplaySettings(ProfileAddressVisibility.HIDDEN, SecondaryIdentifierVisibility.CONTACT_LIST,
                                      SecondaryIdentifierVisibility.HEADER, 'lock', '#4f8cff')
        self.window.apply_display_settings(settings)
        self.assertIs(self.window.display_settings, settings)
        stored = Mock(spec=Settings, show_truncated_profile_address_in='nowhere',
                      show_truncated_address_in='contact_list', show_group_id_in='conversation_window',
                      double_space_action='lock', accent_color='#4f8cff')
        self.assertEqual(self.window.load_display_settings(stored), settings)
