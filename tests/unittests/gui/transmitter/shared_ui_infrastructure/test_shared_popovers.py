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

import tempfile
import unittest

from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QPalette
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QLabel, QPushButton

from src.backend.transmitter.commands.management.manage_settings_system import SystemSettingDisplay
from src.common.exceptions import SoftError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.statics import DataDir, TFCSettingKey
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.help.help_files import (
    TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE,
    TRANSMITTER_HELP_GENERAL_PAGE,
    TRANSMITTER_HELP_LOCAL_KEY_PAGE,
)
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from src.gui.transmitter.main_window.on_screen_keyboard import OnScreenKeyboard
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.onion_service_setup.onion_service_restart import OnionServiceDialog
from src.gui.transmitter.settings.settings_dialog import SettingsDialog
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover, ActionConfirmationPopover
from src.gui.transmitter.shared_ui_infrastructure.shared_popovers import TRANSMITTER_HELP_SHOWN_MARKER


class TestSharedPopovers(unittest.TestCase):
    """Exercise real Transmitter-owned popovers and their explicit public host bindings."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real popovers and menu events."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a host and supply settings snapshots through the backend."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(traffic_masking=False, auth_new_local_key=True, auth_classify=False,
                                     auth_declassify=True, auth_passthrough=True)
        self.backend.onion_address = 'a' * 56
        self.backend.gateway = Mock(spec=Gateway)
        self.backend.gateway.settings = Mock(local_testing_mode=True, qubes=False)
        self.backend.list_system_settings.return_value = [
            SystemSettingDisplay(TFCSettingKey.ACCENT_COLOR, 'User Interface', '#5798e8', '#5798e8', 'str', 'Accent'),
            SystemSettingDisplay(TFCSettingKey.AUTH_NEW_LOCAL_KEY, 'Access controls', True, True, 'bool', 'Local key'),
        ]
        self.window._backend = self.backend
        self.window.show()
        QApplication.processEvents()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def tearDown(self) -> None:
        """Drain queued positioning and transcript work before deleting the host."""
        QApplication.processEvents()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_settings_covers_real_conversation_body_and_arrow_matches_hamburger(self) -> None:
        """Cover the split pane and keep the hamburger arrow inside its painted edge clearance."""
        self.window.open_settings()
        dialog = self.window._settings_dialog
        self.assertIsInstance(dialog, SettingsDialog)
        self.assertIs(dialog._backend, self.backend)
        self.assertEqual(dialog.geometry(), self.window.conversation_body.geometry().adjusted(0, -dialog.ARROW_HEIGHT, 0, 0))
        anchor = self.window.main_menu_button
        tip = self.window.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height())))
        expected_arrow = max(dialog.ARROW_WIDTH, min(tip.x() - dialog.x(), dialog.width() - dialog.ARROW_WIDTH))
        self.assertEqual(dialog._arrow_tip_x, expected_arrow)
        self.window.open_settings()
        self.assertIsNone(self.window._settings_dialog)
        self.window.position_settings_dialog()

    def test_about_and_help_reuse_surfaces_with_current_display_accent(self) -> None:
        """Reused presentation follows the current appearance while keeping its own surface identity."""
        self.window.toggle_about()
        about = self.window._about_popover
        self.assertIsInstance(about, AboutPopover)
        self.assertTrue(about.isVisible())
        self.assertIs(self.window.program_logo, self.window._header_logo)
        self.window._display_settings = replace(self.window.display_settings, accent_color='#b77cda')
        with patch.object(about, 'set_accent_color', wraps=about.set_accent_color) as update_accent:
            self.window.open_about()
            update_accent.assert_called_once_with('#b77cda')
        self.assertIs(self.window._about_popover, about)
        self.window.toggle_about()
        self.assertIsNone(self.window._about_popover)
        self.window.position_about_popover()
        self.window._backend = None
        self.window.open_about()
        self.assertIsNotNone(self.window._about_popover)
        self.window.toggle_about()
        self.window.open_transmitter_help()
        help_popover = self.window._help_popover
        self.assertIsInstance(help_popover, TransmitterHelpPopover)
        with patch.object(help_popover, 'set_accent_color', wraps=help_popover.set_accent_color) as update_accent:
            self.window.open_transmitter_help(TRANSMITTER_HELP_LOCAL_KEY_PAGE)
            update_accent.assert_called_once_with('#b77cda')
        self.assertIs(self.window._help_popover, help_popover)
        self.assertEqual(help_popover.current_page, TRANSMITTER_HELP_LOCAL_KEY_PAGE)
        self.assertEqual(help_popover.geometry(), self.window.rect())
        self.window.close_transmitter_help_page(TRANSMITTER_HELP_GENERAL_PAGE)
        self.assertIs(self.window._help_popover, help_popover)
        self.window.close_transmitter_help_page(TRANSMITTER_HELP_LOCAL_KEY_PAGE)
        self.assertIsNone(self.window._help_popover)
        self.window.close_transmitter_help_page(TRANSMITTER_HELP_LOCAL_KEY_PAGE)
        self.window.position_transmitter_help()

    def test_onion_replay_geometry_is_bounded_and_owned_by_the_current_backend(self) -> None:
        """Immediate and queued placement keep the replay dialog inside the page and on the same account."""
        self.window.open_onion_service()
        QApplication.processEvents()
        dialog = self.window.onion_service_restart.dialog
        self.assertIsInstance(dialog, OnionServiceDialog)
        self.assertIs(dialog._backend, self.backend)
        self.assertEqual(dialog._address.text(), 'a' * 56)
        self.assertGreaterEqual(dialog.x(), 8)
        self.assertGreaterEqual(dialog.y(), 8)
        self.assertLessEqual(dialog.geometry().right(), self.window.width() - 8)
        anchor = self.window.main_menu_button
        tip = self.window.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height())))
        self.assertEqual(dialog.x() + dialog._arrow_tip_x, tip.x())
        self.window._toggle_onion_service()
        self.assertIsNone(self.window.onion_service_restart.dialog)
        self.window._position_onion_service_dialog()
        self.window._toggle_onion_service()
        self.assertIsInstance(self.window.onion_service_restart.dialog, OnionServiceDialog)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Opening and Closing Popovers                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_first_launch_help_marks_before_open_and_notifies_only_on_close(self) -> None:
        """First-run help writes its marker once and holds the captured continuation until closure."""
        self.assertEqual(TRANSMITTER_HELP_SHOWN_MARKER, Path(DataDir.USER_DATA) / '.tx_gui_help_shown')
        marker = self.root / TRANSMITTER_HELP_SHOWN_MARKER.name
        continued = Mock()
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.TRANSMITTER_HELP_SHOWN_MARKER', marker):
            self.assertTrue(self.window.show_help_on_first_launch(continued))
            self.assertTrue(marker.is_file())
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            continued.assert_not_called()
            self.assertFalse(self.window.show_help_on_first_launch(continued))
            help_popover = self.window._help_popover
            self.assertIsInstance(help_popover, TransmitterHelpPopover)
            help_popover.close()
        continued.assert_called_once_with()
        self.assertIsNone(self.window._help_popover)

    def test_existing_marker_skips_help_and_marker_write_failure_still_opens_it(self) -> None:
        """Help persistence is best effort; an already shown profile bypasses only the help overlay."""
        marker = self.root / 'help-shown'
        marker.touch()
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.TRANSMITTER_HELP_SHOWN_MARKER', marker):
            self.assertFalse(self.window.show_help_on_first_launch())
        self.assertIsNone(self.window._help_popover)
        # A new window represents a distinct launch that has not checked its help marker.
        other = TransmitterMainWindow()
        other.setParent(self.window)
        blocked_directory = self.root / 'not-a-directory'
        blocked_directory.write_text('file', encoding='utf-8')
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.TRANSMITTER_HELP_SHOWN_MARKER', blocked_directory / 'marker'):
            self.assertTrue(other.show_help_on_first_launch())
        self.assertIsNotNone(other._help_popover)

    def test_help_button_checked_argument_opens_general_page(self) -> None:
        """A direct Qt clicked signal keeps the help action on its default page."""
        button = QPushButton('Help', self.window)
        button.clicked.connect(self.window.open_transmitter_help)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        help_popover = self.window._help_popover
        self.assertIsInstance(help_popover, TransmitterHelpPopover)
        self.assertEqual(help_popover.current_page, TRANSMITTER_HELP_GENERAL_PAGE)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_classify_menu_requests_backend_authorization_and_reports_relay_picker(self) -> None:
        """Request a file import once and direct the user to Relay's file picker."""
        self.window.open_main_menu()
        menu = self.window._main_menu
        assert isinstance(menu, HamburgerMenu)
        self.backend.classify_file.assert_not_called()
        menu.classify_item.click()
        self.backend.classify_file.assert_called_once_with()
        self.assertIsNone(self.window._main_menu)
        self.assertEqual(self.window.status_text, 'Select the file to classify on Relay Program')

    def test_classify_without_backend_reports_unavailable(self) -> None:
        """Reject an import request when no backend is attached."""
        self.window._backend = None
        self.window.request_classify()
        self.backend.classify_file.assert_not_called()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_classify_reports_backend_failures_without_prompting_for_selection(self) -> None:
        """Contain expected authorization failures and display their exact status."""
        for error in (OSError('Unavailable'), RuntimeError('Stopped'), SoftError('Busy'),
                      ValidationError('Rejected')):
            with self.subTest(error=type(error).__name__):
                self.backend.classify_file.side_effect = error
                self.window.request_classify()
                self.backend.classify_file.assert_called_once_with()
                self.assertEqual(self.window.status_text, str(error))
                self.backend.classify_file.reset_mock()

    def test_declassify_request_during_traffic_masking_reports_restriction(self) -> None:
        """Reject a direct activation before prompting for authentication."""
        self.backend.settings.traffic_masking = True
        self.window.request_declassify()

        self.assertIsNone(self.window._action_authentication_popover)
        self.backend.declassify_file.assert_not_called()
        self.assertEqual(self.window.status_text, 'Declassify is disabled during Traffic Masking.')

    def test_declassify_requires_authentication_then_confirmation(self) -> None:
        """Export the captured file only after password verification and explicit consent."""
        self.window.request_declassify()
        authentication = self.window._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.backend.declassify_file.assert_not_called()
        self.backend.authenticate_master_password.return_value = True
        path = self.root / 'private.txt'
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   return_value=(str(path), '')) as picker:
            authentication.authenticate_button.click()
        picker.assert_called_once_with(self.window, 'Select file to declassify')
        self.backend.authenticate_master_password.assert_called_once_with('')
        confirmation = self.window._action_confirmation_popover
        assert isinstance(confirmation, ActionConfirmationPopover)
        self.assertEqual(confirmation.confirm_button.text(), 'Yes')
        description = confirmation.findChild(QLabel, 'mutedLabel')
        assert description is not None
        self.assertIn('private.txt', description.text())
        self.assertIn('NOT be encrypted', description.text())
        self.backend.declassify_file.assert_not_called()
        help_button = confirmation.findChild(QPushButton, 'declassifyHelpButton')
        assert help_button is not None
        help_button.click()
        help_popover = self.window._help_popover
        assert help_popover is not None
        self.assertEqual(help_popover.current_page, TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE)
        confirmation.confirm_button.click()
        self.backend.declassify_file.assert_called_once_with(path)
        self.assertEqual(self.window.status_text, 'Declassified file queued for export to Networked Computer')

    def test_declassify_disabled_authentication_still_requires_confirmation(self) -> None:
        """Choose a file directly when password protection is off and still require consent."""
        self.backend.settings.auth_declassify = False
        path = self.root / 'report.txt'
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   return_value=(str(path), '')):
            self.window.request_declassify()
        self.assertIsNone(self.window._action_authentication_popover)
        confirmation = self.window._action_confirmation_popover
        assert confirmation is not None
        self.backend.declassify_file.assert_not_called()
        confirmation.confirm_button.click()
        self.backend.declassify_file.assert_called_once_with(path)

    def test_declassify_without_backend_reports_unavailable(self) -> None:
        """Report the missing backend without opening the file picker."""
        self.window._backend = None
        self.window.request_declassify()
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_passthrough_request_during_traffic_masking_opens_no_prompts(self) -> None:
        """Reject a direct activation regardless of the password setting."""
        self.backend.settings.traffic_masking = True
        for password_required in (False, True):
            with self.subTest(password_required=password_required):
                self.backend.settings.auth_passthrough = password_required
                with patch.object(QFileDialog, 'getOpenFileName') as picker:
                    self.window.request_passthrough()

                picker.assert_not_called()
                self.assertIsNone(self.window._action_authentication_popover)
                self.assertIsNone(self.window._action_confirmation_popover)
                self.backend.passthrough_file.assert_not_called()
                self.assertEqual(self.window.status_text, 'Passthrough is disabled during Traffic Masking.')

    def test_passthrough_requires_authentication_and_confirmation(self) -> None:
        """Choose a file after authentication and send it only after confirmation."""
        path = self.root / 'report.txt'
        self.backend.authenticate_master_password.return_value = True
        self.window.open_main_menu()
        menu = self.window._main_menu
        assert isinstance(menu, HamburgerMenu)
        menu.passthrough_item.click()
        authentication = self.window._action_authentication_popover
        assert authentication is not None
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   return_value=(str(path), '')) as picker:
            authentication.authenticate_button.click()
        picker.assert_called_once_with(self.window, 'Select file for Passthrough')
        self.backend.authenticate_master_password.assert_called_once_with('')
        confirmation = self.window._action_confirmation_popover
        assert confirmation is not None
        description = confirmation.findChild(QLabel, 'mutedLabel')
        assert description is not None
        self.assertEqual(description.text(), 'Send a copy of file report.txt to Destination Computer?')
        self.backend.passthrough_file.assert_not_called()
        confirmation.confirm_button.click()
        self.backend.passthrough_file.assert_called_once_with(path)
        self.assertEqual(self.window.status_text, 'Passthrough file queued for Destination Computer')

    def test_passthrough_disabled_authentication_allows_cancellation_at_either_step(self) -> None:
        """Bypass the password when configured and respect picker and confirmation cancellation."""
        self.backend.settings.auth_passthrough = False
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   side_effect=[('', ''), (str(self.root / 'report.txt'), '')]):
            self.window.request_passthrough()
            self.assertIsNone(self.window._action_confirmation_popover)
            self.window.request_passthrough()
        self.assertIsNone(self.window._action_authentication_popover)
        confirmation = self.window._action_confirmation_popover
        assert confirmation is not None
        confirmation.cancel_button.click()
        self.backend.passthrough_file.assert_not_called()

    def test_passthrough_reports_picker_and_backend_failures(self) -> None:
        """Show expected errors where the user selected and confirmed the file."""
        self.backend.settings.auth_passthrough = False
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   side_effect=OSError('Picker unavailable')):
            self.window.request_passthrough()
        self.assertEqual(self.window.status_text, 'Picker unavailable')
        self.backend.passthrough_file.assert_not_called()

        path = self.root / 'report.txt'
        self.backend.passthrough_file.side_effect = SoftError('File too large')
        self.window._send_passthrough_file(path)
        self.backend.passthrough_file.assert_called_once_with(path)
        self.assertEqual(self.window.status_text, 'File too large')

        self.window._backend = None
        self.window._send_passthrough_file(path)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window.set_status('')
        self.window.request_passthrough()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_declassify_cancellation_never_exports(self) -> None:
        """Cancel authentication, file selection, or confirmation without exporting plaintext."""
        self.window.request_declassify()
        authentication = self.window._action_authentication_popover
        assert authentication is not None
        authentication.cancel_button.click()
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   return_value=('', '')):
            self.window._select_declassified_file()
        self.assertIsNone(self.window._action_confirmation_popover)
        with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                   return_value=(str(self.root / 'private.txt'), '')):
            self.window._select_declassified_file()
        confirmation = self.window._action_confirmation_popover
        assert confirmation is not None
        confirmation.cancel_button.click()
        self.backend.declassify_file.assert_not_called()

    def test_declassify_reports_picker_and_backend_failures(self) -> None:
        """Contain recoverable selection and export failures at their Qt boundaries."""
        path = self.root / 'private.txt'
        for error in (OSError('Unavailable'), RuntimeError('Stopped'), SoftError('Busy'),
                      ValidationError('Rejected')):
            with self.subTest(error=type(error).__name__):
                with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.QFileDialog.getOpenFileName',
                           side_effect=error):
                    self.window._select_declassified_file()
                self.assertEqual(self.window.status_text, str(error))
                self.backend.declassify_file.assert_not_called()
                self.backend.declassify_file.side_effect = error
                self.window._export_declassified_file(path)
                self.backend.declassify_file.assert_called_once_with(path)
                self.assertEqual(self.window.status_text, str(error))
                self.backend.declassify_file.reset_mock()
        self.window._backend = None
        self.window._export_declassified_file(path)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.backend.declassify_file.assert_not_called()

    def set_keyboard_preferences(self) -> None:
        """Supply saved preferences for the floating keyboard."""
        self.backend.settings.osk_randomize = False
        self.backend.settings.osk_animate   = True
        self.backend.settings.get_setting_value.side_effect = {
            TFCSettingKey.OSK_SHADE_OSK       : 30,
            TFCSettingKey.OSK_SHADE_KEYS      : 60,
            TFCSettingKey.OSK_SHADE_CURSOR    : 255,
            TFCSettingKey.OSK_CONTRAST_KEYS   : 100,
            TFCSettingKey.OSK_CONTRAST_CURSOR : 100,
            TFCSettingKey.OSK_FONT_SIZE       : 14,
            TFCSettingKey.OSK_RANDOMIZE       : False,
            TFCSettingKey.OSK_ANIMATE         : True,
        }.__getitem__

    def test_keyboard_is_reused_and_reopens_after_closing(self) -> None:
        """Retain one floating keyboard across repeated menu requests."""
        self.set_keyboard_preferences()
        self.window.open_on_screen_keyboard()
        keyboard = self.window._on_screen_keyboard
        assert isinstance(keyboard, OnScreenKeyboard)
        self.assertTrue(keyboard.isVisible())
        keyboard.close()
        self.window.open_on_screen_keyboard()
        self.assertIs(self.window._on_screen_keyboard, keyboard)
        self.assertTrue(keyboard.isVisible())

    def test_keyboard_reports_when_the_backend_is_unavailable(self) -> None:
        """Keep the keyboard closed until the Transmitter backend is ready."""
        self.window._backend = None
        self.window.open_on_screen_keyboard()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertIsNone(self.window._on_screen_keyboard)

    def test_keyboard_stays_open_when_printing_its_preferences_fails(self) -> None:
        """Show the keyboard and report the output error if its preferences cannot be printed."""
        self.set_keyboard_preferences()
        with patch('builtins.print', side_effect=OSError('Output unavailable')) as output:
            self.window.open_on_screen_keyboard()

        keyboard = self.window._on_screen_keyboard
        assert isinstance(keyboard, OnScreenKeyboard)
        self.assertTrue(keyboard.isVisible())
        output.assert_called_once()
        self.assertEqual(self.window.status_text, 'Could not print on-screen keyboard settings')

    def test_backend_absence_does_not_open_sensitive_setup_or_settings(self) -> None:
        """A locked or uninitialized host reports backend absence without requesting a key or replay."""
        self.window._backend = None
        self.window.open_settings()
        self.window.open_onion_service()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._toggle_onion_service()
        self.window.request_new_local_key()
        self.assertIsNone(self.window._settings_dialog)
        self.assertIsNone(self.window.onion_service_restart.dialog)
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertIsNone(self.window._action_confirmation_popover)

    def test_menu_connections_and_masking_restrictions_follow_backend_policy(self) -> None:
        """Disable key replacement, password changes, and local file actions during masking."""
        for masking in (False, True):
            with self.subTest(masking=masking):
                self.backend.settings.traffic_masking = masking
                self.window.open_main_menu()
                menu = self.window._main_menu
                assert isinstance(menu, HamburgerMenu)
                self.assertEqual(menu.new_local_key_item.isEnabled(), not masking)
                self.assertEqual(menu.change_master_password_item.isEnabled(), not masking)
                self.assertEqual(menu.classify_item.isEnabled(), not masking)
                self.assertEqual(menu.declassify_item.isEnabled(), not masking)
                self.assertEqual(menu.passthrough_item.isEnabled(), not masking)
                self.assertTrue(menu.settings_item.isEnabled())
                self.assertTrue(menu.wipe_item.isEnabled())
                if masking:
                    self.assertEqual(menu.new_local_key_item.toolTip(), 'Disabled during Traffic Masking')

                    disabled   = QPalette.ColorGroup.Disabled
                    text       = QPalette.ColorRole.ButtonText
                    muted_text = menu.classify_item.palette().color(disabled, text)
                    for item in (menu.classify_item, menu.declassify_item, menu.passthrough_item):
                        self.assertEqual(item.toolTip(), 'Disabled during Traffic Masking')
                        self.assertEqual(item.palette().color(disabled, text), muted_text)
                        QTest.mouseClick(item, Qt.MouseButton.LeftButton)
                    self.backend.classify_file.assert_not_called()
                    self.assertIsNone(self.window._action_authentication_popover)
                menu.close()
                self.assertIsNone(self.window._main_menu)

    def test_local_key_replacement_requires_the_exact_policy_anchor_and_positive_verdict(self) -> None:
        """Menu and composer requests capture their anchors and emit once only after confirmation or authentication."""
        requested = QSignalSpy(self.window.local_key_setup_requested)
        for protected in (False, True):
            for from_composer in (False, True):
                with self.subTest(protected=protected, from_composer=from_composer):
                    self.backend.settings.auth_new_local_key = protected
                    before = requested.count()
                    self.window.request_new_local_key(from_composer=from_composer)
                    popover = self.window._action_authentication_popover if protected else self.window._action_confirmation_popover
                    self.assertIsInstance(popover, ActionAuthenticationPopover if protected else ActionConfirmationPopover)
                    self.assertEqual(requested.count(), before)
                    anchor = self.window.conversation_title if from_composer else self.window.main_menu_button
                    self.assertEqual(popover.arrow_alignment, 'left' if from_composer else 'right')
                    self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0)),
                                     anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height())))
                    if protected:
                        self.assertIsInstance(popover, ActionAuthenticationPopover)
                        self.backend.authenticate_master_password.return_value = True
                        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
                        self.backend.authenticate_master_password.assert_called_with('')
                    else:
                        self.assertIsInstance(popover, ActionConfirmationPopover)
                        QTest.mouseClick(popover.confirm_button, Qt.MouseButton.LeftButton)
                    self.assertEqual(requested.count(), before + 1)
        self.backend.settings.traffic_masking = True
        self.window.request_new_local_key()
        self.assertEqual(self.window.status_text, 'Local key exchange is disabled during Traffic Masking.')
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertIsNone(self.window._action_confirmation_popover)

    def test_local_key_cancellation_never_emits_a_replacement_request(self) -> None:
        """Both authentication policies leave the current key intact when the user cancels."""
        requested = QSignalSpy(self.window.local_key_setup_requested)
        for protected, expected in ((True, 'New local key authentication canceled.'), (False, 'New local key canceled.')):
            with self.subTest(protected=protected):
                self.backend.settings.auth_new_local_key = protected
                self.window.request_new_local_key()
                popover = self.window._action_authentication_popover if protected else self.window._action_confirmation_popover
                self.assertIsInstance(popover, (ActionAuthenticationPopover, ActionConfirmationPopover))
                popover.cancel_button.click()
                self.assertEqual(self.window.status_text, expected)
        self.assertEqual(requested.count(), 0)

    def test_only_accepted_settings_apply_the_exact_display_values_in_effect_order(self) -> None:
        """Rejected settings do not update presentation and an old finished signal cannot clear a new dialog."""
        self.window.open_settings()
        first = self.window._settings_dialog
        self.assertIsInstance(first, SettingsDialog)
        effects = Mock()
        with ExitStack() as boundaries:
            for method in ('apply_display_settings', 'apply_message_text_contrast', 'render_current_message_view',
                           'ensure_traffic_masking_lock', 'update_conversation_state'):
                effects.attach_mock(boundaries.enter_context(patch.object(self.window, method)), method)
            self.window._settings_accepted(first)
            self.assertEqual(effects.mock_calls, [])
            expected = first.display_settings
            first.accept()
            self.assertEqual([call[0] for call in effects.mock_calls], [
                'apply_display_settings', 'apply_message_text_contrast', 'render_current_message_view',
                'ensure_traffic_masking_lock', 'update_conversation_state'])
            effects.apply_display_settings.assert_called_once_with(expected)
            effects.render_current_message_view.assert_called_once_with(preserve_scroll=True)
            self.assertEqual(self.window.status_text, 'Settings updated')
        self.window.open_settings()
        second = self.window._settings_dialog
        first.finished.emit(int(QDialog.DialogCode.Accepted))
        self.assertIs(self.window._settings_dialog, second)

    def test_settings_feedback_distinguishes_unbound_masking_and_locked_target(self) -> None:
        """Masking feedback uses its own bound recipient and trusted backend target name."""
        self.backend.settings.traffic_masking = True
        self.window._report_settings_applied()
        self.assertEqual(self.window.status_text, 'Traffic masking enabled; select a contact or group to bind masking.')
        self.window._traffic_masking_recipient = 'b' * 56
        self.backend.traffic_masking_target_name = 'Bob'
        self.window._report_settings_applied()
        self.assertEqual(self.window.status_text, 'Traffic masking enabled for Bob')

    def test_classify_waits_for_password_and_reports_cancellation(self) -> None:
        """Authorize an import only after authentication and leave cancellation visible."""
        self.backend.settings.auth_classify = True
        self.window.request_classify()
        authentication = self.window._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.backend.classify_file.assert_not_called()
        authentication.reject()
        self.assertEqual(self.window.status_text, 'File classification canceled.')
        self.window.request_classify()
        authentication = self.window._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.backend.authenticate_master_password.return_value = True
        authentication.authenticate_button.click()
        self.backend.classify_file.assert_called_once_with()
        self.assertEqual(self.window.status_text, 'Select the file to classify on Relay Program')

    def test_classify_authorization_without_backend_reports_unavailable(self) -> None:
        """Recheck backend availability when the authorized import starts."""
        self.window._backend = None
        self.window._authorize_classified_file()
        self.backend.classify_file.assert_not_called()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')


if __name__ == '__main__':
    unittest.main()
