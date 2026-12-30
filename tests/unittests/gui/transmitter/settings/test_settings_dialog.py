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
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDoubleSpinBox, QGridLayout, QLabel, QLineEdit, QPushButton, QSpinBox, QWidget,
)

from src.backend.transmitter.commands.management.manage_settings_system import SystemSettingDisplay
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FileReceptionMode, STANDARD_SERIAL_BAUDRATES, TFCSettingKey
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.settings.accent_color_selector.accent_color_selector import AccentColorSelector
from src.gui.transmitter.settings.settings_authentication_popover import SettingsAuthenticationPopover
from src.gui.transmitter.settings.settings_cancel_popover import SettingsCancelPopover
from src.gui.transmitter.settings.settings_controls import AccessControlInfoPopover, MessageTextContrastSlider
from src.gui.transmitter.settings.settings_dialog import SettingsDialog
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.statics import (
    ACCESS_CONTROLS_GROUP,
    DATABASE_PADDING_GROUP,
    DATABASE_PADDING_WARNING,
    GUI_SETTING_DOUBLE_SPACE_ACTION,
    SETTINGS_GROUPS,
)


class TestSettingsDialog(unittest.TestCase):
    """Exercise native editors and authorization against a typed backend boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for settings and its owned popovers."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Build all setting groups from separate backend snapshots."""
        self.root = QWidget()
        self.root.resize(1000, 800)
        self.root.show()
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(traffic_masking=False)
        self.backend.authenticate_master_password.return_value = True
        integer_values = {'serial_baudrate': 19200, 'serial_error_correction': 5, 'message_text_contrast': 35,
                          'max_number_of_contacts': 300, 'max_number_of_groups': 30,
                          'max_number_of_group_members': 20, 'max_number_of_profiles': 10,
                          'max_decompress_size_mb': 100, 'autoreplay_times': 3, 'hash_ratchet_max_limit': 4096,
                          'psk_time_cost': 25, 'psk_memory_cost': 512 * 1024, 'psk_parallelism': 2}
        float_values = {'tm_static_delay': 1.0, 'tm_random_delay': 2.5, 'new_message_notify_duration': 1.0}
        self.settings: list[SystemSettingDisplay] = []
        for title, keys in SETTINGS_GROUPS:
            for key in keys:
                if not isinstance(key, TFCSettingKey):
                    continue
                kind, value = 'bool', False
                if key in integer_values:
                    kind, value = 'int', integer_values[key]
                elif key in float_values:
                    kind, value = 'float', float_values[key]
                elif key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
                    kind, value = 'file_reception', FileReceptionMode.REJECT_AUTOMATICALLY
                minimum = 0
                maximum = 100 if key == 'message_text_contrast' else 1000000
                if key == TFCSettingKey.PSK_TIME_COST:
                    minimum, maximum = 1, 2**32 - 1
                self.settings.append(SystemSettingDisplay(key, title, value, value, kind,
                                                           f'Configure {key}', minimum, maximum))
        self.backend.list_system_settings.return_value = self.settings
        self.dialog = SettingsDialog(self.root, self.backend, GuiDisplaySettings())
        self.dialog.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Retire all child popovers before releasing their anchors."""
        self.root.close()
        self.root.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def toggle(self, key: TFCSettingKey) -> QCheckBox:
        """Select the exact native toggle bound to one backend key."""
        return cast(QCheckBox, self.dialog._controls[key][1])

    def authenticate(self, password: str = '') -> None:
        """Submit the current native prompt without stripping the password."""
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        popover.password_input.setText(password)
        popover.authenticate_button.click()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_complete_group_graph_retains_identity_scope_defaults_and_padding_warning(self) -> None:
        """Every supplied backend key has its own control, and database padding stays last."""
        self.assertEqual(set(self.dialog._controls), {setting.key for setting in self.settings})
        self.assertTrue(self.dialog.DRAW_ARROW_JOIN)
        warning = cast(QLabel, self.dialog.findChild(QLabel, 'databasePaddingWarning'))
        self.assertEqual(warning.text(), DATABASE_PADDING_WARNING)
        self.assertIn(TEXT_CAUTION, warning.styleSheet())
        self.assertEqual(SETTINGS_GROUPS[-1][0], DATABASE_PADDING_GROUP)
        labels = [label.text() for label in self.dialog.findChildren(QLabel)]
        self.assertIn('Show truncated contact addresses in', labels)
        self.assertIn('Show truncated profile address in', labels)
        self.assertEqual(labels.count('Default: Both'), 2)
        self.assertIn('Default: Profile list', labels)
        self.assertEqual(self.dialog.display_settings, GuiDisplaySettings())
        self.backend.change_system_setting.assert_not_called()
        self.backend.authenticate_master_password.assert_not_called()
        for key in self.dialog._controls:
            self.assertNotIn('_', self.dialog._setting_label(key))
        self.assertEqual(self.dialog._setting_label('retired_key'), 'Retired key')

    def test_hash_ratchet_limit_has_a_numeric_editor_and_saves_to_the_backend(self) -> None:
        """Set the Receiver catch-up threshold through the Transmitter dialog."""
        key     = TFCSettingKey.HASH_RATCHET_MAX_LIMIT
        control = self.dialog._controls[key][1]
        assert isinstance(control, QSpinBox)
        self.assertEqual(self.dialog._setting_label(key), 'Hash ratchet catch-up limit')
        self.assertEqual(control.value(), 4096)

        control.setValue(5000)
        self.dialog._save_button.click()

        self.backend.change_system_setting.assert_called_once_with(key, '5000')

    def test_access_controls_have_explicit_two_column_sections_and_exact_labels(self) -> None:
        """General, profile, contact and group permissions stay visibly distinct."""
        surface = cast(QWidget, self.dialog.findChild(QWidget, 'accessControlsGrid'))
        grid = cast(QGridLayout, surface.layout())
        self.assertEqual([cast(tuple[int, int, int, int], grid.getItemPosition(i))[:2] for i in range(grid.count())],
                         [(0, 0), (1, 0), (1, 1), (2, 0), (3, 0), (3, 1),
                          (4, 0), (5, 0), (5, 1), (6, 0), (7, 0), (7, 1)])
        sections = self.dialog.findChildren(QLabel, 'accessControlSectionTitle')
        self.assertEqual([label.text() for label in sections], ['General', 'Profile settings', 'Contact settings', 'Group settings'])
        self.assertTrue(all(label.font().bold() for label in sections))
        self.assertEqual([label.text() for label in cast(QWidget, self.dialog.findChild(QWidget, 'accessControlGeneralColumn2')).findChildren(QLabel)],
                         ['Resend Relay setup data *', 'Send file *', 'Delete message *',
                          'Change Relay settings *', 'Declassify *', 'Wipe TFC data *'])
        left = cast(QWidget, self.dialog.findChild(QWidget, 'accessControlGeneralColumn1'))
        self.assertEqual([label.text() for label in left.findChildren(QLabel)][-2:], ['Classify *', 'Passthrough *'])
        self.assertTrue(set(cast(TFCSettingKey, key) for key in dict(SETTINGS_GROUPS)[ACCESS_CONTROLS_GROUP]) <= set(self.dialog._controls))

    def test_missing_backend_rows_are_omitted_without_removing_gui_settings(self) -> None:
        """Sparse backend snapshots do not fabricate backend controls or lose local display editors."""
        self.backend.list_system_settings.return_value = []
        sparse = SettingsDialog(self.root, self.backend, GuiDisplaySettings())
        self.assertEqual(sparse._controls, {})
        self.assertEqual(sparse.display_settings, GuiDisplaySettings())
        sparse.close()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_escape_closes_access_control_help_and_keeps_the_settings_draft(self) -> None:
        """Show help for the selected permission and return to the draft on Escape."""
        toggle = self.toggle(TFCSettingKey.AUTH_WIPE)
        toggle.click()
        help_button = self.dialog.findChild(QPushButton, 'auth_wipeHelpButton')
        assert help_button is not None
        self.dialog._scroll.ensureWidgetVisible(help_button)
        QTest.mouseClick(help_button, Qt.MouseButton.LeftButton)

        popover = self.dialog.findChild(AccessControlInfoPopover)
        assert popover is not None
        self.assertTrue(popover.isVisible())
        self.assertEqual(popover.findChildren(QLabel)[0].text(), 'Wipe TFC data')

        QTest.keyClick(self.dialog, Qt.Key.Key_Escape)
        self.assertFalse(popover.isVisible())
        self.assertTrue(self.dialog.isVisible())
        self.assertIsNone(self.dialog._settings_cancel_popover)
        self.assertTrue(toggle.isChecked())
        self.backend.change_system_setting.assert_not_called()

    def test_serial_editor_uses_standard_values_and_scrolls_its_own_row_before_popup(self) -> None:
        """Opening the long baudrate list exposes the correct setting rather than another numeric row."""
        combo = cast(QComboBox, self.dialog._controls['serial_baudrate'][1])
        self.assertEqual([combo.itemData(i) for i in range(combo.count())], list(STANDARD_SERIAL_BAUDRATES))
        combo.setCurrentIndex(combo.findData(921600))
        self.assertEqual(self.dialog._control_value(self.dialog._controls['serial_baudrate'][0], combo), 921600)
        self.dialog.resize(760, 360)
        self.app.processEvents()
        combo.showPopup()
        self.app.processEvents()
        container = self.dialog._scroll.widget()
        scrollbar = self.dialog._scroll.verticalScrollBar()
        self.assertEqual(scrollbar.value(), min(cast(QWidget, combo.parentWidget()).mapTo(container, QPoint()).y(), scrollbar.maximum()))
        combo.hidePopup()

    def test_masking_disables_external_changes_but_preserves_local_confirmation_controls(self) -> None:
        """Masking cannot accidentally enable Relay or timing settings through the settings surface."""
        self.backend.settings.traffic_masking = True
        masked = SettingsDialog(self.root, self.backend, GuiDisplaySettings())
        local_keys = {'message_text_contrast', 'confirm_tm_files', 'ask_password_for_log_access',
                      'load_message_log_automatically', 'psk_time_cost', 'psk_memory_cost', 'psk_parallelism'}
        for key, (_setting, control) in masked._controls.items():
            with self.subTest(key=key):
                self.assertEqual(control.isEnabled(), key.startswith('auth_') or key in local_keys)
        self.assertFalse(cast(AccentColorSelector, masked._accent_color_selector).isEnabled())
        self.assertEqual(cast(AccentColorSelector, masked._accent_color_selector).toolTip(), 'Disabled during Traffic Masking')
        masked.close()

    def test_display_edits_return_visibility_enums_and_retired_composer_action_uses_safe_default(self) -> None:
        """Each identity scope remains independent, and retired string actions fall back to deselection."""
        for combo, value in ((self.dialog._show_truncated_profile_address_in, ProfileAddressVisibility.HIDDEN),
                             (self.dialog._show_truncated_address_in, SecondaryIdentifierVisibility.HIDDEN),
                             (self.dialog._show_group_id_in, SecondaryIdentifierVisibility.HEADER)):
            combo.setCurrentIndex(combo.findData(value))
        snapshot = self.dialog.display_settings
        self.assertEqual(snapshot.show_truncated_profile_address_in, ProfileAddressVisibility.HIDDEN)
        self.assertEqual(snapshot.show_truncated_address_in, SecondaryIdentifierVisibility.HIDDEN)
        self.assertEqual(snapshot.show_group_id_in, SecondaryIdentifierVisibility.HEADER)
        combo = self.dialog._double_space_action_combo('retired')
        self.assertEqual(combo.currentData(), GuiDisplaySettings().double_space_action)
        combo.deleteLater()

    def test_escape_cancel_and_close_retire_owned_accent_and_authentication_popovers(self) -> None:
        """Closing settings cannot leave an actionable child prompt or accent picker behind."""
        selector = cast(AccentColorSelector, self.dialog._accent_color_selector)
        selector._button.click()
        self.assertIsNotNone(selector._popover)
        self.toggle(TFCSettingKey.AUTH_WIPE).setChecked(True)
        self.dialog._save_button.click()
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.dialog.resize(900, 700)
        self.app.processEvents()
        QTest.keyClick(self.dialog, Qt.Key.Key_A)
        QTest.keyClick(self.dialog, Qt.Key.Key_Escape)
        self.assertTrue(self.dialog.isVisible())
        confirmation = cast(SettingsCancelPopover, self.dialog._settings_cancel_popover)
        self.assertTrue(confirmation.isVisible())
        self.assertFalse(popover.isVisible())
        self.assertIsNone(self.dialog._settings_authentication_popover)
        confirmation.yes_button.click()
        self.assertFalse(self.dialog.isVisible())
        self.assertFalse(popover.isVisible())
        self.assertIsNone(self.dialog._settings_authentication_popover)
        self.backend.change_system_setting.assert_not_called()

    def test_cancel_unchanged_settings_closes_without_confirmation(self) -> None:
        """Close an untouched draft directly without backend writes."""
        rejected = QSignalSpy(self.dialog.rejected)
        self.dialog._cancel_button.click()
        self.assertEqual(rejected.count(), 1)
        self.assertFalse(self.dialog.isVisible())
        self.assertIsNone(self.dialog._settings_cancel_popover)
        self.backend.change_system_setting.assert_not_called()

    def test_window_close_dismisses_pending_authentication_without_saving(self) -> None:
        """Retire authentication before the settings window releases its anchors."""
        self.toggle(TFCSettingKey.AUTH_WIPE).setChecked(True)
        self.dialog._save_button.click()
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.dialog.close()
        self.assertFalse(popover.isVisible())
        self.assertIsNone(self.dialog._settings_authentication_popover)
        self.backend.authenticate_master_password.assert_not_called()
        self.backend.change_system_setting.assert_not_called()

    def test_cancel_confirmation_keeps_draft_on_no_or_escape_and_reuses_open_prompt(self) -> None:
        """Restore editable changes when discard is declined without duplicating prompts."""
        self.toggle(TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT).click()
        for escape in (False, True):
            with self.subTest(escape=escape):
                self.dialog.reject()
                confirmation = cast(SettingsCancelPopover, self.dialog._settings_cancel_popover)
                self.dialog.reject()
                self.assertIs(self.dialog._settings_cancel_popover, confirmation)
                self.assertFalse(self.dialog._scroll.isEnabled())
                self.assertFalse(self.dialog._save_button.isEnabled())
                self.assertFalse(self.dialog._cancel_button.isEnabled())
                self.dialog.resize(850, 650)
                self.app.processEvents()
                self.assertGreaterEqual(confirmation.x(), 8)
                if escape:
                    QTest.keyClick(self.dialog, Qt.Key.Key_Escape)
                else:
                    confirmation.no_button.click()
                self.assertIsNone(self.dialog._settings_cancel_popover)
                self.assertTrue(self.dialog.isVisible())
                self.assertTrue(self.dialog._scroll.isEnabled())
                self.assertTrue(self.dialog._save_button.isEnabled())
                self.assertTrue(self.dialog._cancel_button.isEnabled())
                self.assertTrue(self.toggle(TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT).isChecked())
                self.backend.change_system_setting.assert_not_called()

    def test_cancel_summarizes_invalid_numbers_display_scopes_and_accent_without_saving(self) -> None:
        """Retain invalid text and exact GUI-only drafts in the discard preview."""
        cast(QLineEdit, self.dialog._controls['serial_error_correction'][1]).setText('invalid')
        self.dialog._show_truncated_profile_address_in.setCurrentIndex(0)
        self.dialog._show_truncated_address_in.setCurrentIndex(0)
        self.dialog._show_group_id_in.setCurrentIndex(0)
        self.dialog._double_space_action.setCurrentIndex(0)
        selector = cast(AccentColorSelector, self.dialog._accent_color_selector)
        selector._button.set_color('#ff0000')
        previews = self.dialog._unsaved_change_previews()
        self.assertEqual(len(previews), 6)
        self.assertEqual((previews[0].previous, previews[0].new), ('5', 'invalid'))
        self.assertEqual([preview.new for preview in previews[1:5]],
                         [self.dialog._show_truncated_profile_address_in.currentText(),
                          self.dialog._show_truncated_address_in.currentText(),
                          self.dialog._show_group_id_in.currentText(),
                          self.dialog._double_space_action.currentText()])
        self.assertEqual((previews[-1].name, previews[-1].previous, previews[-1].new),
                         ('Accent color', GuiDisplaySettings().accent_color, '#ff0000'))
        self.dialog.reject()
        confirmation = cast(SettingsCancelPopover, self.dialog._settings_cancel_popover)
        self.dialog.close()
        self.assertFalse(confirmation.isVisible())
        self.backend.change_system_setting.assert_not_called()

    def test_repositioning_a_hidden_authentication_prompt_does_not_reopen_it(self) -> None:
        """Geometry maintenance leaves a hidden privileged-change prompt inactive."""
        self.toggle(TFCSettingKey.AUTH_WIPE).setChecked(True)
        self.dialog._save_button.click()
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        popover.hide()
        self.dialog._position_settings_authentication_popover()
        self.assertFalse(popover.isVisible())
        self.assertIs(self.dialog._settings_authentication_popover, popover)
        self.backend.change_system_setting.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unprotected_save_sends_only_changed_keys_with_exact_boolean_and_integer_values(self) -> None:
        """One save serializes each actual editor once, without sending untouched settings."""
        self.toggle(TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT).setChecked(True)
        cast(QLineEdit, self.dialog._controls['serial_error_correction'][1]).setText('7')
        self.dialog._save_button.click()
        self.assertEqual(self.backend.change_system_setting.call_args_list,
                         [call('show_notifications_by_default', 'true'), call('serial_error_correction', '7')])
        self.assertFalse(self.dialog.isVisible())
        self.backend.authenticate_master_password.assert_not_called()

    def test_default_file_reception_editor_applies_the_approved_mode(self) -> None:
        """Show all three modes and authenticate a change to manual reception."""
        key     = TFCSettingKey.ACCEPT_FILES_BY_DEFAULT
        control = cast(QComboBox, self.dialog._controls[key][1])
        self.assertEqual([control.itemText(i) for i in range(control.count())],
                         ['Accept automatically', 'Accept manually', 'Reject automatically'])
        self.assertEqual(control.currentText(), 'Reject automatically')

        control.setCurrentIndex(control.findData(int(FileReceptionMode.ACCEPT_MANUALLY)))
        self.dialog._save_button.click()
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.assertEqual([label.text() for label in popover.previous_values], ['Reject automatically'])
        self.assertEqual([label.text() for label in popover.new_values], ['Accept manually'])
        self.backend.change_system_setting.assert_not_called()

        self.authenticate('password')
        self.backend.change_system_setting.assert_called_once_with(key, '1')

    def test_privileged_save_applies_nothing_until_authentication_and_captures_exact_changes(self) -> None:
        """Wrong passwords cannot leak either protected or unprotected changes into the backend."""
        self.toggle(TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT).setChecked(True)
        self.toggle(TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS).setChecked(True)
        cast(QDoubleSpinBox, self.dialog._controls['tm_static_delay'][1]).setValue(3.25)
        self.dialog._save_button.click()
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.assertEqual([label.text() for label in popover.previous_values], ['Off', '1.0'])
        self.assertEqual([label.text() for label in popover.new_values], ['On', '3.25'])
        self.assertFalse(self.dialog._scroll.isEnabled())
        self.assertFalse(self.dialog._save_button.isEnabled())
        self.backend.change_system_setting.assert_not_called()
        self.backend.authenticate_master_password.return_value = False
        self.authenticate(' wrong ')
        self.assertEqual(popover.status_label.text(), 'Invalid master password.')
        self.backend.change_system_setting.assert_not_called()
        self.backend.authenticate_master_password.return_value = True
        self.authenticate(' correct ')
        self.assertEqual(self.backend.authenticate_master_password.call_args_list, [call(' wrong '), call(' correct ')])
        self.assertEqual(self.backend.change_system_setting.call_args_list,
                         [call('show_notifications_by_default', 'true'), call('ask_password_for_log_access', 'true'),
                          call('tm_static_delay', '3.25')])
        self.assertFalse(self.dialog.isVisible())

    def test_preview_policy_requires_authentication_for_enabling_and_disabling(self) -> None:
        """Save the exact preview policy only after the backend accepts the password."""
        key = TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.backend.change_system_setting.reset_mock()
                self.backend.authenticate_master_password.reset_mock()
                self.backend.list_system_settings.return_value = [
                    replace(setting, value=not enabled) if setting.key == key else setting
                    for setting in self.settings]
                dialog = SettingsDialog(self.root, self.backend, GuiDisplaySettings())
                dialog.show()
                accepted = QSignalSpy(dialog.accepted)
                control  = cast(QCheckBox, dialog._controls[key][1])
                self.assertEqual(control.isChecked(), not enabled)
                control.click()
                dialog._save_button.click()
                prompt = cast(SettingsAuthenticationPopover, dialog._settings_authentication_popover)
                self.assertEqual([label.text() for label in prompt.change_names], [SettingsDialog._setting_label(key)])
                self.assertEqual([label.text() for label in prompt.previous_values], ['Off' if enabled else 'On'])
                self.assertEqual([label.text() for label in prompt.new_values], ['On' if enabled else 'Off'])
                self.backend.change_system_setting.assert_not_called()
                self.assertEqual(accepted.count(), 0)

                self.backend.authenticate_master_password.return_value = False
                prompt.password_input.setText('wrong')
                prompt.authenticate_button.click()
                self.backend.change_system_setting.assert_not_called()
                self.assertEqual(accepted.count(), 0)
                self.assertEqual(prompt.status_label.text(), 'Invalid master password.')

                self.backend.authenticate_master_password.return_value = True
                prompt.password_input.setText('policy password')
                prompt.authenticate_button.click()
                self.backend.authenticate_master_password.assert_has_calls([call('wrong'), call('policy password')])
                self.backend.change_system_setting.assert_called_once_with('auth_contact_message_preview',
                                                                           'true' if enabled else 'false')
                self.assertEqual(accepted.count(), 1)
                self.assertFalse(dialog.isVisible())

    def test_empty_password_and_contrast_change_authenticate_with_numeric_preview(self) -> None:
        """An intentionally empty password remains valid only through backend authentication."""
        contrast = cast(MessageTextContrastSlider, self.dialog._controls['message_text_contrast'][1])
        contrast._slider.setValue(90)
        self.dialog._save_button.click()
        self.assertEqual([label.text() for label in cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover).new_values], ['90'])
        self.authenticate()
        self.backend.authenticate_master_password.assert_called_once_with('')
        self.backend.change_system_setting.assert_called_once_with('message_text_contrast', '90')

    def test_psk_cost_editors_save_after_authentication(self) -> None:
        """Submit all three integer costs, including the largest four-byte time cost."""
        time_cost   = cast(QDoubleSpinBox, self.dialog._controls[TFCSettingKey.PSK_TIME_COST][1])
        memory_cost = cast(QComboBox, self.dialog._controls[TFCSettingKey.PSK_MEMORY_COST][1])
        parallelism = cast(QSpinBox, self.dialog._controls[TFCSettingKey.PSK_PARALLELISM][1])
        self.assertEqual(memory_cost.currentData(), 512 * 1024)
        self.assertEqual([memory_cost.itemText(index) for index in range(memory_cost.count())],
                         ['128 MiB', '256 MiB', '512 MiB', '768 MiB'])

        time_cost.lineEdit().selectAll()
        QTest.keyClicks(time_cost.lineEdit(), '4294967295')
        memory_cost.setCurrentIndex(memory_cost.findData(256 * 1024))
        parallelism.setValue(4)
        self.dialog._save_button.click()
        self.backend.change_system_setting.assert_not_called()
        self.authenticate('master password')
        self.assertEqual(self.backend.change_system_setting.call_args_list,
                         [call('psk_time_cost', '4294967295'),
                          call('psk_memory_cost', '262144'),
                          call('psk_parallelism', '4')])

    def test_psk_memory_editor_preserves_unavailable_selection(self) -> None:
        """Filter the choices without accidentally saving a different preset."""
        setting, _ = self.dialog._controls[TFCSettingKey.PSK_MEMORY_COST]
        for limit, choices in ((256 * 1024, ['128 MiB', '256 MiB']), (0, [])):
            with self.subTest(limit=limit):
                limited = replace(setting, maximum=limit)
                control = cast(QComboBox, self.dialog._setting_control(limited))
                self.assertEqual([control.itemText(index) for index in range(control.count())], choices)
                self.assertEqual(control.placeholderText(), '512 MiB (unavailable)')
                self.assertEqual(control.isEnabled(), bool(choices))
                self.assertEqual(self.dialog._control_value(limited, control), setting.value)

    def test_psk_memory_editor_displays_all_presets_when_ram_allows(self) -> None:
        """Show all preset labels and preserve the largest values in the editor."""
        setting, _ = self.dialog._controls[TFCSettingKey.PSK_MEMORY_COST]
        control    = cast(QComboBox, self.dialog._setting_control(replace(setting, maximum=2**32 - 1)))
        self.assertEqual([control.itemText(index) for index in range(control.count())],
                         ['128 MiB', '256 MiB', '512 MiB', '768 MiB', '1024 MiB', '1536 MiB',
                          '2 GiB', '3 GiB', '4 GiB', '6 GiB', '8 GiB', '12 GiB',
                          '16 GiB', '24 GiB', '32 GiB', '48 GiB', '64 GiB', '96 GiB',
                          '128 GiB', '192 GiB', '256 GiB', '512 GiB', '768 GiB', '1024 GiB',
                          '2 TiB', '4 TiB'])

        for row, cost in ((24, 2 * 1024**3), (25, 2**32 - 1)):
            with self.subTest(cost=cost):
                control.setCurrentIndex(row)
                self.assertEqual(self.dialog._control_value(setting, control), cost)

                limited = cast(QComboBox, self.dialog._setting_control(replace(setting, maximum=cost - 1)))
                self.assertEqual(limited.count(), row)

    def test_composer_action_is_privileged_and_previews_show_human_labels(self) -> None:
        """GUI-only composer policy cannot bypass authentication merely because it has no system control."""
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog._double_space_action.setCurrentIndex(0)
        self.dialog._save_button.click()
        popover = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.assertEqual([label.text() for label in popover.previous_values], ['Deselects contact window'])
        self.assertEqual([label.text() for label in popover.new_values], ['Does nothing'])
        self.assertEqual(accepted.count(), 0)
        self.authenticate()
        self.assertEqual(accepted.count(), 1)
        self.backend.change_system_setting.assert_not_called()

    def test_cancellation_replacement_and_stale_submission_cannot_commit_an_old_save(self) -> None:
        """Only the current prompt can authorize its immutable captured backend changes."""
        self.toggle(TFCSettingKey.AUTH_WIPE).setChecked(True)
        self.dialog._save()
        old = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.toggle(TFCSettingKey.AUTH_WIPE).setChecked(False)
        self.toggle(TFCSettingKey.AUTH_NEW_LOCAL_KEY).setChecked(True)
        self.dialog._save()
        current = cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover)
        self.assertIsNot(old, current)
        old.submitted.emit('old password')
        self.dialog._clear_settings_authentication_popover(old)
        self.assertFalse(self.dialog._save_button.isEnabled())
        self.backend.authenticate_master_password.assert_not_called()
        current.cancel_button.click()
        self.assertTrue(self.dialog._scroll.isEnabled())
        self.assertEqual(self.dialog._status.text(), 'Setting changes were not saved.')
        self.backend.change_system_setting.assert_not_called()

    def test_authentication_errors_leave_the_prompt_open_and_save_failures_stop_at_first_rejection(self) -> None:
        """Expected boundary failures preserve the draft and cannot announce a successful save."""
        self.toggle(TFCSettingKey.AUTH_WIPE).setChecked(True)
        self.dialog._save()
        for error in (RuntimeError('unavailable'), SoftError('locked', output=False)):
            with self.subTest(error=type(error).__name__):
                self.backend.authenticate_master_password.side_effect = error
                self.authenticate()
                self.assertEqual(cast(SettingsAuthenticationPopover, self.dialog._settings_authentication_popover).status_label.text(), str(error))
                self.backend.change_system_setting.assert_not_called()
        self.backend.authenticate_master_password.side_effect = None
        self.backend.change_system_setting.side_effect = ValueError('rejected')
        self.authenticate()
        self.assertEqual(self.dialog._status.text(), 'rejected')
        self.assertTrue(self.dialog.isVisible())
        for error in (RuntimeError('failed'), SoftError('denied', output=False), ValidationError('invalid')):
            with self.subTest(error=type(error).__name__):
                self.backend.change_system_setting.side_effect = error
                self.dialog._apply_system_setting_changes(tuple(self.dialog._changed_system_settings()))
                self.assertEqual(self.dialog._status.text(), str(error))

    def test_schema_validation_rejects_missing_numeric_limits_or_unknown_kinds(self) -> None:
        """The backend schema is validated before any editor or save is created."""
        integer = self.dialog._controls['serial_error_correction'][0]
        for setting in (replace(integer, minimum=None), replace(integer, kind='unknown')):
            with self.subTest(kind=setting.kind):
                with self.assertRaises(RuntimeError):
                    self.dialog._setting_control(setting)
        float_setting = self.dialog._controls['tm_static_delay'][0]
        self.assertFalse(self.dialog._setting_changed(float_setting, 1.0 + 1e-10))
        self.assertEqual(self.dialog._value_to_string(self.dialog._controls['auth_wipe'][0], False), 'false')

    def test_invalid_serial_error_correction_prevents_entire_save(self) -> None:
        """Keep malformed numeric input editable without applying other pending changes."""
        control = cast(QLineEdit, self.dialog._controls['serial_error_correction'][1])
        for text in ('', '-1', '1.5', '１２', 'abc'):
            with self.subTest(text=text):
                control.setText(text)
                self.dialog._save()
                self.assertEqual(self.dialog._status.text(),
                                 'Serial error correction must be a whole number using digits 0-9.')
                self.assertFalse(self.dialog._status.isHidden())
                self.assertIsNone(self.dialog._settings_authentication_popover)
                self.backend.change_system_setting.assert_not_called()

    def test_privileged_setting_policy_keeps_all_protected_actions_marked(self) -> None:
        """Keep the independently specified authorization policy visible on every protected row."""
        privileged_keys = {
            TFCSettingKey.AUTO_LOCK_TIMEOUT,
            TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
            TFCSettingKey.ACCEPT_FILES_BY_DEFAULT,
            TFCSettingKey.LOG_MESSAGES_BY_DEFAULT,
            TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
            TFCSettingKey.MESSAGE_TEXT_CONTRAST,
            TFCSettingKey.CONFIRM_TM_FILES,
            TFCSettingKey.TRAFFIC_MASKING,
            TFCSettingKey.TM_STATIC_DELAY,
            TFCSettingKey.TM_RANDOM_DELAY,
            TFCSettingKey.LOG_FILE_MASKING,
            TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
            TFCSettingKey.MAX_NUMBER_OF_GROUPS,
            TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
            TFCSettingKey.MAX_NUMBER_OF_PROFILES,
            TFCSettingKey.MAX_DECOMPRESS_SIZE_MB,
            TFCSettingKey.PSK_TIME_COST,
            TFCSettingKey.PSK_MEMORY_COST,
            TFCSettingKey.PSK_PARALLELISM,
            TFCSettingKey.DEL_MSG_ON_REQUEST,
            TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT,
            TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT,
            TFCSettingKey.AUTH_RESEND_RELAY_SETUP,
            TFCSettingKey.AUTH_MIGRATE_PROFILE,
            TFCSettingKey.AUTH_SEND_FILE,
            TFCSettingKey.AUTH_SHARE_CONTACT,
            TFCSettingKey.AUTH_TRAFFIC_MASKING,
            TFCSettingKey.AUTH_DELETE_PROFILE,
            TFCSettingKey.AUTH_PROFILE_ONLINE,
            TFCSettingKey.AUTH_START_PSK_IMPORT,
            TFCSettingKey.AUTH_CLASSIFY,
            TFCSettingKey.AUTH_DECLASSIFY,
            TFCSettingKey.AUTH_PASSTHROUGH,
            TFCSettingKey.AUTH_CREATE_JOIN_GROUP,
            TFCSettingKey.AUTH_EDIT_MESSAGE,
            TFCSettingKey.AUTH_DELETE_MESSAGE,
            TFCSettingKey.AUTH_CREATE_PROFILE,
            TFCSettingKey.AUTH_PROFILE_SETTINGS,
            TFCSettingKey.AUTH_RELAY_SETTINGS,
            TFCSettingKey.AUTH_SEND_MESSAGE,
            TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES,
            TFCSettingKey.AUTH_NEW_LOCAL_KEY,
            TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY,
            TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING,
            TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION,
            TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS,
            TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
            TFCSettingKey.AUTH_CONTACT_NICKNAME,
            TFCSettingKey.AUTH_CONTACT_ACCOUNT,
            TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT,
            TFCSettingKey.AUTH_START_KEY_EXCHANGE,
            TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER,
            TFCSettingKey.AUTH_REMOVE_LOGS,
            TFCSettingKey.AUTH_BLOCK_CONTACT,
            TFCSettingKey.AUTH_REMOVE_CONTACT,
            TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION,
            TFCSettingKey.AUTH_WIPE,
            TFCSettingKey.AUTH_GROUP_NAME,
            TFCSettingKey.AUTH_GROUP_MEMBERS,
            TFCSettingKey.AUTH_REMOVE_GROUP,
            GUI_SETTING_DOUBLE_SPACE_ACTION,
        }

        self.assertEqual(SettingsDialog.PRIVILEGED_SETTING_KEYS, privileged_keys)
        self.assertTrue(all(SettingsDialog._setting_label(key).endswith(' *') for key in privileged_keys))
        self.assertFalse(SettingsDialog._setting_label(TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT).endswith(' *'))

    def test_access_controls_can_place_toggles_first_without_stripes(self) -> None:
        """Keep labels bound to their toggles with the alternate presentation options."""
        setting = next(setting for setting in self.settings if setting.key == TFCSettingKey.AUTH_WIPE)
        with patch('src.gui.transmitter.settings.settings_dialog.ENABLE_ACCESS_CONTROL_STRIPES', False), \
             patch('src.gui.transmitter.settings.settings_dialog.ACCESS_CONTROL_TOGGLES_ON_LEFT', True):
            cell = self.dialog._access_control_cell(setting)
        layout = cell.layout()
        assert layout is not None
        control = self.dialog._controls[setting.key][1]
        control_item = layout.itemAt(0)
        label_item   = layout.itemAt(1)
        assert control_item is not None
        assert label_item is not None
        self.assertIs(control_item.widget(), control)
        label = cast(QLabel, label_item.widget())
        self.assertIs(label.buddy(), control)
        self.assertEqual(layout.contentsMargins().left(), 0)
        cell.deleteLater()

    def test_relay_settings_need_authentication_only_when_the_policy_is_enabled(self) -> None:
        """Preview Relay changes for authentication according to the current policy."""
        self.toggle(TFCSettingKey.REQUIRE_RESENDS).setChecked(True)
        changes = self.dialog._changed_system_settings()
        self.backend.settings.auth_relay_settings = False
        self.assertEqual(self.dialog._privileged_change_previews(changes), ())
        self.backend.settings.auth_relay_settings = True
        previews = self.dialog._privileged_change_previews(changes)
        self.assertEqual(len(previews), 1)
        self.assertEqual((previews[0].previous, previews[0].new), ('Off', 'On'))
