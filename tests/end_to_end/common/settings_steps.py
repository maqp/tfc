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

import hashlib
import json
import time

from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, cast, Optional as O, Sequence
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QContextMenuEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QLabel, QLineEdit, QListWidgetItem, QMenu, QPushButton, QSpinBox

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.backend.transmitter.queue_packet.outbound_delivery import OutboundDeliveryBackend
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.entities.window_uid import WindowUID
from src.common.packet_tracking import PacketStatus, PacketTrafficDirection, PacketType
from src.common.statics import FileReceptionMode, DatabaseLiterals, MAX_PASSWORD_INPUT_LENGTH
from src.common.types_custom import BytesMessageID
from src.common.utils.encoding import b58decode
from src.database.db_logs import MessageLog
from src.gui.common.message_bubbles import MESSAGE_EXPIRY_LINK_PREFIX, message_revisions_link
from src.gui.common.message_revisions_dialog import MessageRevisionsDialog
from src.gui.common.packet_tracking.models import PacketTrackingRow
from src.gui.common.packet_tracking.page import PacketTrackingPage
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import BG_2_RAISED, grayscale_contrast_color
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.common import RECEIVED_FILE_LINK_PREFIX, SYSTEM_LOG_UID
from src.gui.receiver.main_window.conversation_pane.message_search_popover import ReceiverMessageSearchPopover
from src.gui.transmitter.main_window.conversation_pane.message_search_popover import MessageSearchPopover
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.settings.settings_dialog import SettingsDialog
from src.gui.transmitter.statics import MESSAGE_TEXT_BACKGROUND_GRAY, TM_CANCEL_LINK_PREFIX
from tests.end_to_end.common.e2e_settings import GUI_UPDATE_TIMEOUT_SECONDS
from tests.end_to_end.common.file_steps import FILE_BYTES, is_stored_file_name, select_file
from tests.end_to_end.commands.session_steps import SessionSteps
from tests.end_to_end.common.gui_input import check_action_password, commit_input_method_text, paste_text, reject_action_password
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import MsgDir, User


LIMIT_FILE_BYTES = b'Settings decompression limit\n' * 75_000


# noinspection PyProtectedMember
class SettingsSteps(SessionSteps):
    """Open and close Settings through the Transmitter's visible menu."""

    required_record: Callable[[str, str], dict[str, str]]
    nick_visible: Callable[[], bool]

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.expected_value: Any = ''
        self.expected_nick = ''
        self.pending_id = ''
        self.settings_packet_ids: set[O[int]] = set()
        self.settings_exit_processes = []
        self.settings_exit_id = ''

        self.expected_revisions: list[str] = []

        self.late_message_seen       : bool     = False
        self.late_message_packet_ids : set[int] = set()

    def open_settings_dialog(self) -> None:
        """Open Settings through the visible menu and verify its backend controls."""
        tx = self.window.transmitter._conversation_page
        if tx._settings_dialog is not None:
            raise AssertionError('Settings dialog was already open')
        QTest.mouseClick(tx._main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open')
        QTest.mouseClick(menu.settings_item, Qt.MouseButton.LeftButton)
        dialog = cast(O[SettingsDialog], tx._settings_dialog)
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog did not open from the menu')
        if not dialog._controls:
            raise AssertionError('Settings dialog has no backend controls')
        self.finish_command()

    def close_settings_dialog(self) -> None:
        """Close Settings through Cancel and verify the dialog is dismissed."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open')
        QTest.mouseClick(dialog._cancel_button, Qt.MouseButton.LeftButton)
        popover = dialog._settings_cancel_popover
        if popover is not None:
            if not popover.isVisible():
                raise AssertionError('Settings discard confirmation was not visible')
            QTest.mouseClick(popover.yes_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError('Settings dialog did not close through Cancel')
        self.finish_command()

    def escape_settings_dialog(self) -> None:
        """Discard edited controls with the dialog's Escape shortcut."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open')
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
        popover = dialog._settings_cancel_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Escape did not request confirmation to discard edited settings')
        QTest.mouseClick(popover.yes_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError('Settings dialog did not close through Escape')
        self.finish_command()

    def edit_bool_setting(self) -> None:
        """Use a visible toggle for one Boolean setting."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for editing')
        setting, control = dialog._controls[self.expected_setting]
        if setting.kind != 'bool' or not isinstance(control, QCheckBox):
            raise AssertionError(f'{self.expected_setting} is not a boolean toggle')
        dialog._scroll.ensureWidgetVisible(control)
        if control.isChecked() != self.expected_enabled:
            QTest.mouseClick(control, Qt.MouseButton.LeftButton)
        if control.isChecked() != self.expected_enabled:
            raise AssertionError(f'{self.expected_setting} did not change in the editor')
        self.finish_command()

    def check_bool_setting(self) -> None:
        """Read the displayed value after a save or a persisted login."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for inspection')
        setting, control = dialog._controls[self.expected_setting]
        if setting.kind != 'bool' or not isinstance(control, QCheckBox):
            raise AssertionError(f'{self.expected_setting} is not a boolean toggle')
        if control.isChecked() != self.expected_enabled:
            raise AssertionError(f'{self.expected_setting} displayed the wrong saved value')
        if self.expected_method == 'check_password_policy':
            row    = control.parentWidget()
            column = row.parentWidget() if row is not None else None

            section    = str(self.expected_value)
            section_id = section.replace(' ', '')
            if column is None or column.objectName() not in (f'accessControl{section_id}Column1',
                                                             f'accessControl{section_id}Column2'):
                raise AssertionError(f'{self.expected_setting} was outside the {self.expected_value} section')
            grid = column.parentWidget()
            if grid is None or not any(label.text() == section and label.isVisible()
                                       for label in grid.findChildren(QLabel, 'accessControlSectionTitle')):
                raise AssertionError(f'Access controls did not show the {section!r} heading')
            if not any(label.buddy() is control and label.isVisible()
                       and label.text().removesuffix(' *') == self.expected_text
                       for label in column.findChildren(QLabel)):
                raise AssertionError(f'Settings did not show {self.expected_text!r} beside its switch')
        self.finish_command()

    def read_access_control_help(self) -> None:
        """Read the selected switch's risk help and dismiss it inside Settings."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings was missing for Access controls help')
        buttons = [button for button in dialog.findChildren(QPushButton, f'{self.expected_setting}HelpButton')
                   if button.accessibleName() == f'Help with {self.expected_text}' and button.isVisible()]
        if len(buttons) != 1:
            raise AssertionError(f'Access controls did not offer help for {self.expected_text!r}')
        button = buttons[0]
        dialog._scroll.ensureWidgetVisible(button)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        help_popup = dialog._access_control_info.popover
        if help_popup is None or not help_popup.isVisible():
            raise AssertionError(f'Help did not open for {self.expected_text!r}')
        visible_text = [label.text() for label in help_popup.findChildren(QLabel) if label.isVisible()]
        if visible_text != [self.expected_text, self.expected_value]:
            raise AssertionError(f'Access controls showed the wrong risk help: {visible_text!r}')
        QTest.mouseClick(help_popup, Qt.MouseButton.LeftButton)
        if dialog._access_control_info.is_open() or not dialog.isVisible():
            raise AssertionError('Dismissing the help did not return to Settings')
        self.finish_command()

    def save_settings_dialog(self) -> None:
        """Save an unprivileged change through the real Settings button."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for saving')
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError(f'Settings did not save: {dialog._status.text()}')
        self.finish_command()

    def begin_protected_settings_save(self) -> None:
        """Require the one protected change preview before authentication."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for protected saving')
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        popover = dialog._settings_authentication_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Protected Save did not open authentication')
        previews = [(change.name, change.previous, change.new) for change in popover.changes]
        expected = ('Log messages by default *', 'Off', 'On')
        if self.expected_method == 'relay_contact_requests':
            before, after = ('Off', 'On') if self.expected_enabled else ('On', 'Off')
            expected = ('Allow contact requests', before, after)
        if previews != [expected]:
            raise AssertionError(f'Unexpected protected change preview: {previews}')
        if dialog._scroll.isEnabled() or dialog._save_button.isEnabled():
            raise AssertionError('Settings remained editable during authentication')
        self.finish_command()

    def reject_settings_password(self) -> None:
        """A bad password must leave the prompt and edited Settings open."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None:
            raise AssertionError('Settings dialog closed before authentication')
        popover = dialog._settings_authentication_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Authentication prompt was missing')
        QTest.keyClicks(popover.password_input, 'incorrect-settings-password')
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        if (not popover.isVisible() or not dialog.isVisible()
                or 'Invalid master password' not in popover.status_label.text()):
            raise AssertionError('Wrong password did not leave the pending save rejected')
        self.finish_command()

    def cancel_settings_authentication(self) -> None:
        """Cancel the protected save while leaving the underlying dialog open."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None:
            raise AssertionError('Settings dialog was missing during authentication')
        popover = dialog._settings_authentication_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Authentication prompt was missing')
        QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
        if (dialog._settings_authentication_popover is not None or not dialog.isVisible()
                or not dialog._scroll.isEnabled() or not dialog._save_button.isEnabled()):
            raise AssertionError('Cancel did not restore the Settings editors')
        self.finish_command()

    def authenticate_settings_save(self) -> None:
        """Complete the captured protected save with the current master password."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None:
            raise AssertionError('Settings dialog was missing during authentication')
        popover = dialog._settings_authentication_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Authentication prompt was missing')
        if self.expected_method == 'oversized-pastes':
            changes   = popover.changes
            oversized = self.password_old.ljust(MAX_PASSWORD_INPUT_LENGTH + 1, 'x')
            paste_text(popover.password_input, oversized)
            QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
            if (not popover.isVisible() or popover.password_input.text() != oversized
                    or 'at most' not in popover.status_label.text() or popover.changes != changes
                    or tx._settings_dialog is not dialog):
                raise AssertionError('An oversized password changed the pending Settings save or authenticated it')
            popover.password_input.selectAll()
        QTest.keyClicks(popover.password_input, self.password_old)
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError(f'Authenticated Settings did not save: {dialog._status.text()}')
        self.finish_command()

    def edit_interface_choice(self) -> None:
        """Choose one of the Settings dialog's display or composer options."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for interface editing')
        controls = {
            'profile_address': dialog._show_truncated_profile_address_in,
            'contact_address': dialog._show_truncated_address_in,
            'group_id': dialog._show_group_id_in,
            'double_space': dialog._double_space_action,
        }
        control = controls[self.expected_setting]
        if not isinstance(control, QComboBox):
            raise AssertionError(f'{self.expected_setting} has no choice control')
        index = control.findData(self.expected_value)
        if index < 0:
            raise AssertionError(f'Unknown {self.expected_setting} choice: {self.expected_value}')
        dialog._scroll.ensureWidgetVisible(control)
        control.setCurrentIndex(index)
        if control.currentData() != self.expected_value:
            raise AssertionError(f'{self.expected_setting} choice did not change')
        self.finish_command()

    def edit_message_contrast(self) -> None:
        """Move the visible contrast slider with its normal keyboard controls."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for contrast editing')
        _setting, control = dialog._controls['message_text_contrast']
        dialog._scroll.ensureWidgetVisible(control)
        QTest.keyClick(control._slider, Qt.Key.Key_End)
        if not control._slider.minimum() <= self.expected_value <= control._slider.maximum():
            raise AssertionError('Requested contrast was outside the slider range')
        for _ in range(control._slider.maximum() - int(self.expected_value)):
            QTest.keyClick(control._slider, Qt.Key.Key_Left)
        if control.value() != self.expected_value:
            raise AssertionError(f'Contrast slider stopped at {control.value()}')
        self.finish_command()

    def edit_interface_accent(self) -> None:
        """Enter a color through the real accent picker hex field."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for accent editing')
        selector = dialog._accent_color_selector
        if selector is None:
            raise AssertionError('Accent selector was missing')
        dialog._scroll.ensureWidgetVisible(selector._button)
        QTest.mouseClick(selector._button, Qt.MouseButton.LeftButton)
        picker = selector._popover
        if picker is None or not picker.isVisible():
            raise AssertionError('Accent picker did not open')
        picker._hex.selectAll()
        QTest.keyClicks(picker._hex, self.expected_value.lstrip('#'))
        QTest.keyClick(picker._hex, Qt.Key.Key_Return)
        if selector.color() != self.expected_value:
            raise AssertionError(f'Accent picker selected {selector.color()}')
        self.finish_command()

    def save_interface_settings(self) -> None:
        """Authenticate the combined interface and contrast change once."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was not open for interface saving')
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        popover = dialog._settings_authentication_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Protected interface changes did not request authentication')
        names = {change.name for change in popover.changes}
        if names != {'Message contrast *', 'Double space... *'}:
            raise AssertionError(f'Unexpected protected interface changes: {names}')
        QTest.keyClicks(popover.password_input, self.password_old)
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError(f'Interface settings did not save: {dialog._status.text()}')
        self.finish_command()

    def _click_settings_recipient(self, selector: str) -> None:
        """Select a contact or group through its visible recipient row."""
        tx = self.window.transmitter._conversation_page
        rows = [row for row in range(tx.contacts_widget.count())
                if tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole) == selector]
        if len(rows) != 1:
            raise AssertionError(f'Expected one recipient row for {selector[:12]}')
        item = tx.contacts_widget.item(rows[0])
        QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                         pos=tx.contacts_widget.visualItemRect(item).center())

    def check_interface_visibility(self) -> None:
        """Compare actual profile, contact, group, and header metadata."""
        tx = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Alice, 'group')['id']
        group_selector = tx.group_selector(group_id)
        main_profile = next(profile for profile in tx.backend.list_profiles()
                            if profile.onion_address == self.initial_own_address)
        profile_rows = [tx._profiles.item(row) for row in range(tx._profiles.count())]
        contact_rows = [tx.contacts_widget.item(row) for row in range(tx.contacts_widget.count())]
        profile: O[QListWidgetItem] = next((item for item in profile_rows
                        if item.data(Qt.ItemDataRole.UserRole) == main_profile.profile_pub_key), None)
        contact: O[QListWidgetItem] = next((item for item in contact_rows
                        if item.data(Qt.ItemDataRole.UserRole) == self.peer_address), None)
        group: O[QListWidgetItem] = next((item for item in contact_rows
                      if item.data(Qt.ItemDataRole.UserRole) == group_selector), None)
        if profile is None or contact is None or group is None:
            raise AssertionError('An interface visibility sample row was missing')

        configured = self.expected_value == 'configured'
        if self.expected_value not in ('default', 'configured'):
            raise AssertionError(f'Unknown visibility phase: {self.expected_value}')
        expected_profile = '' if configured else main_profile.truncated_address
        expected_contact = tx.truncated_address(tx.contacts_by_address[self.peer_address])
        if profile.data(RecipientListDelegate.META_ROLE) != expected_profile:
            raise AssertionError('Profile address metadata has the wrong visibility')
        if contact.data(RecipientListDelegate.META_ROLE) != ('' if configured else expected_contact):
            raise AssertionError('Contact list address metadata has the wrong visibility')
        if group.data(RecipientListDelegate.META_ROLE) != group_id:
            raise AssertionError('Group list identifier has the wrong visibility')

        self._click_settings_recipient(self.peer_address)
        if tx.conversation_pane.conversation_meta.text() != expected_contact:
            raise AssertionError('Contact header address has the wrong visibility')
        self._click_settings_recipient(group_selector)
        if tx.conversation_pane.conversation_meta.text() != ('' if configured else group_id):
            raise AssertionError('Group header identifier has the wrong visibility')
        self.finish_command()

    def check_message_contrast(self) -> None:
        """Inspect the rendered composer and transcript text styles on both endpoints."""
        color = grayscale_contrast_color(int(self.expected_value), MESSAGE_TEXT_BACKGROUND_GRAY)
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        def styles_match() -> bool:
            """Check that both endpoint views use the requested text color."""
            styles = (tx.message_input.styleSheet(), tx._messages.styleSheet(),
                      rx._messages.styleSheet())
            return all(f'color: {color};' in style for style in styles)

        self.wait('message contrast applied to both endpoint views',
                  styles_match, self.finish_command)

    def check_accent_samples(self) -> None:
        """Check one accent-colored surface in each of the three programs."""
        color = self.expected_value
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        relay = self.window.relay

        def samples_match() -> bool:
            """Check representative accent colors in all three programs."""
            return (f'selection-background-color: {color};' in tx.message_input.styleSheet()
                    and f'selection-background-color: {color};' in rx._messages.styleSheet()
                    and relay._groups_page._graph._accent_color == color
                    and color in relay.styleSheet())

        self.wait('accent color applied in Transmitter, Receiver, and Relay',
                  samples_match, self.finish_command)

    def check_double_space_noop(self) -> None:
        """The safe double-space choice leaves the selected contact in place."""
        tx = self.window.transmitter._conversation_page
        self._click_settings_recipient(self.peer_address)
        tx.message_input.clear()
        QTest.keyClicks(tx.message_input, '  ')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if tx.selected_address != self.peer_address or tx.message_input.toPlainText() != '  ':
            raise AssertionError('Double-space no-op changed the conversation or composer')
        tx.message_input.clear()
        self.finish_command()

    def prepare_settings_contact(self) -> None:
        """Locate Main without requiring the extra-profile functionality journey."""
        tx = self.window.transmitter._conversation_page
        self.main_profile_id = next(profile.profile_pub_key for profile in tx.backend.list_profiles()
                                    if profile.onion_address == self.initial_own_address)
        self.own_address = self.initial_own_address
        self.peer_address = self.initial_peer_address
        self.click_profile(self.main_profile_id)
        self._click_settings_recipient(self.peer_address)
        self.wait('Main contact selected for default-setting checks',
                  self.selected_peer, self.finish_command)

    def save_settings_changes(self) -> None:
        """Save a settings batch, authenticating if its changed controls require it."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was missing for batch save')
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        popover = dialog._settings_authentication_popover
        if popover is not None and popover.isVisible():
            QTest.keyClicks(popover.password_input, self.password_old)
            QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError(f'Settings batch did not save: {dialog._status.text()}')
        self.finish_command()

    def check_new_contact_defaults(self) -> None:
        """Inspect the actual contact's switches, independently of global defaults."""
        popover = self.open_history_settings()
        mode   = FileReceptionMode.ACCEPT_AUTOMATICALLY if self.expected_enabled else FileReceptionMode.REJECT_AUTOMATICALLY
        values = (popover._log_messages.isChecked(), popover.file_reception, popover._notifications.isChecked())
        if values != (self.expected_enabled, mode, self.expected_enabled):
            raise AssertionError(f'New contact did not inherit logging/file/unread defaults: {values}')
        cancel = next(button for button in popover.findChildren(QPushButton)
                      if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        self.finish_command()

    def check_address_copy_authentication(self) -> None:
        """Keep the clipboard unchanged after denied or canceled account-copy authentication."""
        tx       = self.window.transmitter._conversation_page
        popover  = self.open_history_settings()
        sentinel = 'Clipboard content before copying a contact address'
        QApplication.clipboard().setText(sentinel)
        QTest.mouseClick(popover.copy_address_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if self.expected_enabled:
            if auth is None or not auth.isVisible() or QApplication.clipboard().text() != sentinel:
                raise AssertionError('Protected address copy omitted authentication or changed the clipboard early')
            QTest.keyClicks(auth.password_input, 'incorrect-copy-address-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
            if (tx._action_authentication_popover is not auth or not auth.status_label.text()
                    or QApplication.clipboard().text() != sentinel):
                raise AssertionError('A denied address copy changed the clipboard or omitted its error')
            QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
            if QApplication.clipboard().text() != sentinel or not popover.isVisible():
                raise AssertionError('Cancel copied an address or closed the contact settings unexpectedly')
            QTest.mouseClick(popover.copy_address_button, Qt.MouseButton.LeftButton)
            self.authenticate_history_action()
        elif auth is not None:
            raise AssertionError('Address copy requested a password while its policy was disabled')
        if QApplication.clipboard().text() != self.peer_address:
            raise AssertionError('The authorized Copy action did not copy the complete selected address')
        cancel = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        if tx.active_contact_settings_card is not None:
            raise AssertionError('Copying an address unexpectedly left unsaved contact changes')
        self.finish_command()

    def check_self_destruct_indicator(self) -> None:
        """Check the received timed message's muted hourglass, or its removal at expiry."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        def matches() -> bool:
            """Inspect the actual transcript document and its original-deadline link."""
            deadline = int(self.expected_value)
            document = rx._messages.document()
            icon     = document.find('\u231b')
            if self.expected_method == 'expired':
                if time.time() < deadline:
                    return False
                if not icon.isNull():
                    return False
                for text in self.missing_texts():
                    if text in rx._messages.toPlainText() or text in tx.message_view.toPlainText():
                        return False
                return (self.expected_keep in rx._messages.toPlainText()
                        and self.expected_keep in tx.message_view.toPlainText())
            if time.time() >= deadline:
                raise AssertionError('The timed message expired before its hourglass was inspected')
            if icon.isNull() or self.expected_text not in rx._messages.toPlainText():
                return False
            if icon.charFormat().anchorHref() != f'{MESSAGE_EXPIRY_LINK_PREFIX}{deadline}':
                raise AssertionError('The hourglass did not link to this received message’s original deadline')
            if not document.find('\u231b', icon).isNull() or '\u231b' in tx.message_view.toPlainText():
                raise AssertionError('An outgoing or untimed message also displayed an hourglass')
            body = document.find(self.expected_text)
            if icon.currentTable() is None or icon.currentTable() != body.currentTable():
                raise AssertionError('The hourglass belonged to a different message bubble')
            muted_color = QColor(rx.message_bubble_timestamp_color(BG_2_RAISED))
            if (icon.charFormat().foreground().color() != muted_color
                    or icon.charFormat().foreground().color() == body.charFormat().foreground().color()):
                raise AssertionError('The hourglass did not use the muted timestamp color')
            return True

        self.wait('received message hourglass matches its saved deadline and expiry', matches, self.finish_command)

    def check_self_destruct_policy_label(self) -> None:
        """Inspect the renamed authentication control in application settings."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Application Settings was not open')
        labels = [label.text().removesuffix(' *') for label in dialog.findChildren(QLabel)]
        if 'Change self-destructing messages' not in labels:
            raise AssertionError('The renamed self-destruct authentication control was missing')
        self.finish_command()

    def change_self_destruct_timer_with_password_policy(self) -> None:
        """Reject a bad password and Cancel, then apply the timer under its saved policy."""
        tx      = self.window.transmitter._conversation_page
        popover = self.open_history_settings()
        labels  = [label.text() for label in popover.findChildren(QLabel)]
        if 'Self-destructing messages' not in labels:
            raise AssertionError('Contact Settings omitted the renamed timer label')
        control  = popover._self_destruct_msg_timer
        previous = int(control.currentData())
        seconds  = int(self.expected_value)
        index    = control.findData(seconds)
        if index < 0 or previous == seconds:
            raise AssertionError('Timer-policy check requires a different offered timer')
        control.setFocus()
        QTest.keyClick(control, Qt.Key.Key_Home)
        for _ in range(index):
            QTest.keyClick(control, Qt.Key.Key_Down)
        if int(control.currentData()) != seconds or not self.self_destruct_timer_matches(previous):
            raise AssertionError('Editing the timer changed saved state before Save')
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if self.expected_enabled:
            if auth is None or not auth.isVisible():
                raise AssertionError('The protected timer change did not request a password')
            if [label.text() for label in auth.change_names] != ['Self-destructing messages']:
                raise AssertionError('The authentication preview used the wrong timer name')
            QTest.keyClicks(auth.password_input, 'incorrect-timer-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
            if (tx._action_authentication_popover is not auth or not auth.status_label.text()
                    or not self.self_destruct_timer_matches(previous)):
                raise AssertionError('A wrong password changed the saved timer or omitted its error')
            QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
            if (not popover.isVisible() or int(control.currentData()) != seconds
                    or not self.self_destruct_timer_matches(previous)):
                raise AssertionError('Cancel changed the timer or lost the unsaved choice')
            QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
            self.authenticate_history_action()
        elif auth is not None:
            raise AssertionError('The disabled timer authentication policy still requested a password')
        self.wait('self-destruct timer saved under its current password policy',
                  lambda: self.self_destruct_timer_matches(seconds)
                  and tx.active_contact_settings_card is None, self.finish_command)

    def save_self_destruct_timer(self) -> None:
        """Choose and authenticate a contact timer through its visible controls."""
        tx      = self.window.transmitter._conversation_page
        popover = self.open_history_settings()
        control = popover._self_destruct_msg_timer

        seconds          = int(self.expected_value)
        previous_seconds = int(control.currentData())
        previous_label   = control.currentText()
        index            = control.findData(seconds)
        if index < 0:
            raise AssertionError(f'Timer choice was not offered: {seconds} seconds')
        control.setFocus()
        QTest.keyClick(control, Qt.Key.Key_Home)
        for _ in range(index):
            QTest.keyClick(control, Qt.Key.Key_Down)
        if control.currentData() != seconds:
            raise AssertionError('Contact timer did not change in the editor')

        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Changing the contact timer did not require authentication')
        names           = [label.text() for label in auth.change_names]
        previous_values = [label.text() for label in auth.previous_values]
        new_values      = [label.text() for label in auth.new_values]
        if (names != ['Self-destructing messages'] or previous_values != [previous_label]
                or new_values != [control.currentText()]):
            raise AssertionError(f'Unexpected contact timer preview: {names}, {previous_values}, {new_values}')
        if not self.self_destruct_timer_matches(previous_seconds):
            raise AssertionError('Contact timer changed before authentication')
        self.authenticate_history_action()
        if popover.isVisible() or tx.active_contact_settings_card is not None:
            raise AssertionError('Authenticated contact timer save did not close its editor')

        self.wait('contact timer saved on Transmitter and Receiver',
                  lambda: self.self_destruct_timer_matches(seconds), self.finish_command)

    def self_destruct_timer_matches(self, seconds: int) -> bool:
        """Compare the display with both stored contact records without changing state."""
        tx  = self.window.transmitter._conversation_page
        uid = WindowUID(bytes.fromhex(self.contact_uid()))

        display    = tx.contacts_by_address[self.peer_address]
        tx_contact = tx.backend.contact_list.get_contact_by_window_uid(uid)
        rx_contact = self.window.receiver._backend.contact_list.get_contact_by_window_uid(uid)
        return bool(display.self_destruct_msg_timer == seconds
                    and tx_contact.self_destruct_msg_timer == seconds
                    and rx_contact.self_destruct_msg_timer == seconds)

    def check_self_destruct_timer(self) -> None:
        """Check the saved contact timer and the reopened settings choice."""
        seconds = int(self.expected_value)
        if not self.self_destruct_timer_matches(seconds):
            raise AssertionError(f'Contact timer did not retain {seconds} seconds on both endpoints')
        popover = self.open_history_settings()
        if popover._self_destruct_msg_timer.currentData() != seconds:
            raise AssertionError('Contact Settings displayed a different timer from saved state')
        cancel = next(button for button in popover.findChildren(QPushButton)
                      if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        self.finish_command()

    def select_self_destruct_contact(self) -> None:
        """Select a named peer on both endpoint views within the current profile."""
        self.peer_address = self.required_record(self.expected_target, 'address')['address']
        self._click_settings_recipient(self.peer_address)
        self.wait('timer-test contact selected on both endpoints', self.selected_peer, self.finish_command)

    def check_message_deadline(self) -> None:
        """Check or record one message's expiry independently of the current timer."""
        self.wait('message deadline agrees in displays and stored history',
                  self.message_deadline_matches, self.finish_command)

    def click_message_action(self, action_text: str) -> None:
        """Open a real bubble context menu and click the named message action."""
        tx   = self.window.transmitter._conversation_page
        view = tx.message_view
        # QTextDocument searches one paragraph at a time; the menu still captures the complete message.
        cursor = view.document().find(self.expected_text.split('\n', 1)[0])
        if cursor.isNull():
            raise AssertionError('Source text was missing from the Transmitter transcript')
        cursor.setPosition(cursor.selectionStart() + 2)
        view.setTextCursor(cursor)
        view.ensureCursorVisible()
        position = view.cursorRect(cursor).center()
        QApplication.sendEvent(view.viewport(),
                               QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                                 view.viewport().mapToGlobal(position)))
        menu = view._message_context_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Message context menu did not open')
        actions = [action for action in menu.actions() if action.text() == action_text and action.isEnabled()]
        if len(actions) != 1:
            raise AssertionError(f'Message did not offer {action_text}')
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(actions[0]).center())
        if (action_text == 'Delete Message' and self.expected_method != 'check_password_policy'
                and tx.backend.settings.auth_delete_message):
            self.authenticate_history_action()

    def edit_message(self) -> None:
        """Replace one sent message through its context menu and composer."""
        tx = self.window.transmitter._conversation_page
        self.click_message_action('Edit')
        if not tx.is_editing_message or tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Edit did not load the original message')
        tx.message_input.selectAll()
        QApplication.clipboard().setText(self.expected_keep)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Composer did not retain the exact pasted edit text')
        if self.expected_method == 'check_password_policy':
            address = tx.selected_address
            profile = tx.backend.onion_service.profiles.active_profile_pub_key

            def edit_is_pending() -> bool:
                """Keep the original message and the edit draft until approval."""
                return (tx.is_editing_message and tx.message_input.toPlainText() == self.expected_keep
                        and tx.selected_address == address
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile
                        and self.expected_text in tx.message_view.toPlainText()
                        and self.expected_keep not in tx.message_view.toPlainText())

            check_action_password(tx, lambda: QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton),
                                  edit_is_pending, self.authenticate_history_action, self.expected_enabled,
                                  'Send the edited message.')
        else:
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            if tx.backend.settings.auth_edit_message:
                self.authenticate_history_action()
        if tx.is_editing_message or tx._status.text() != 'Message edit queued':
            raise AssertionError('Message edit was not queued through the composer')
        self.finish_command()

    def delete_message(self) -> None:
        """Delete through the bubble menu, retaining the original if queueing fails."""
        tx      = self.window.transmitter._conversation_page
        address = tx.selected_address
        uid     = tx.message_history_uid(address)

        rows      = tx._message_history_by_uid.get(uid, []) + tx._stored_message_history_by_uid.get(uid, [])
        originals = {row.message_id: row for row in rows if row.content == self.expected_text}
        if len(originals) != 1:
            raise AssertionError('Expected one sent message to delete')
        original = next(iter(originals.values()))
        if self.expected_method == 'unrelated_request':
            target  = self.required_record(self.expected_target, 'deleted_message')['message_id']
            request = replace(original, message_id=BytesMessageID(bytes.fromhex(target)))
            tx.backend.delete_message(tx.backend_recipient(address), request)
            self.finish_command()
            return
        publish(self.file(self.side, 'deleted_message'), {'message_id': original.message_id.hex()})
        if self.expected_method == 'capture':
            self.finish_command()
            return
        if self.expected_method == 'queue_failure':
            with patch.object(OutboundDeliveryBackend, 'delete_message', side_effect=RuntimeError('Deletion queue unavailable')):
                self.click_message_action('Delete Message')
            if (tx.sent_message(address, original.message_id) is None
                    or self.expected_text not in tx.message_view.toPlainText()
                    or tx._status.text() != 'Deletion queue unavailable'):
                raise AssertionError('Failed queueing removed the original or hid the failure')
            self.finish_command()
            return
        if self.expected_method == 'check_password_policy':
            profile = tx.backend.onion_service.profiles.active_profile_pub_key

            def original_is_present() -> bool:
                """Keep the selected original and conversation until approval."""
                return (tx.selected_address == address
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile
                        and tx.sent_message(address, original.message_id) is not None
                        and self.expected_text in tx.message_view.toPlainText())

            check_action_password(tx, lambda: self.click_message_action('Delete Message'),
                                  original_is_present, self.authenticate_history_action, self.expected_enabled,
                                  'Delete the selected sent message.')
        else:
            self.click_message_action('Delete Message')
        if (tx.sent_message(address, original.message_id) is not None
                or tx._status.text() != 'Message deletion queued'):
            raise AssertionError('Successful deletion did not remove the sent message')
        if self.expected_keep and (tx.is_editing_message or tx.message_input.toPlainText() != self.expected_keep):
            raise AssertionError('Deleting the message being edited did not restore the draft')
        if self.expected_method != 'check_password_policy':
            # Re-deliver the same authenticated request through the real encrypted path.
            tx.backend.delete_message(tx.backend_recipient(address), original)
        self.finish_command()

    def check_recipient_policies(self,
                                 *,
                                 whisper  : bool,
                                 expiry   : bool,
                                 deletion : bool,
                                 ) -> None:
        """Check the selected contact's three policies in both stores and its settings card."""
        expected = (whisper, expiry, deletion)
        tx       = self.window.transmitter._conversation_page

        def saved() -> bool:
            """Wait for the exact profile-owned contact on both endpoints."""
            uid = WindowUID(bytes.fromhex(self.contact_uid()))
            for backend in (tx.backend, self.window.receiver._backend):
                contact = backend.contact_list.get_contact_by_window_uid(uid)
                actual  = (contact.respect_whisper_msg, contact.respect_self_destruct_msg, contact.respect_msg_del_req)
                if actual != expected:
                    return False
            return True

        def inspect_card() -> None:
            """Inspect the user-visible values without saving another edit."""
            popover = self.open_history_settings()
            actual  = (popover.respect_whisper_msg, popover.respect_self_destruct_msg, popover.respect_msg_del_req)
            if actual != expected:
                raise AssertionError(f'Contact Settings showed recipient policies {actual}, expected {expected}')
            cancel = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Cancel')
            QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
            self.finish_command()

        self.wait('recipient policies agree in both endpoint stores', saved, inspect_card)

    def edit_recipient_policies(self,
                                *,
                                whisper         : bool,
                                expiry          : bool,
                                deletion        : bool,
                                expect_password : O[bool] = None,
                                ) -> None:
        """Cancel or save recipient choices and check the password prompt when expected."""
        tx       = self.window.transmitter._conversation_page
        popover  = self.open_history_settings()
        original = (popover.respect_whisper_msg, popover.respect_self_destruct_msg, popover.respect_msg_del_req)
        for toggle, desired in ((popover._respect_whisper_msg, whisper),
                                (popover._respect_self_destruct_msg, expiry),
                                (popover._respect_msg_del_req, deletion)):
            if toggle.isChecked() != desired:
                QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
            if toggle.isChecked() != desired:
                raise AssertionError('Recipient policy toggle did not change')
        if self.expected_method == 'cancel':
            cancel = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Cancel')
            QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
            confirmation = popover._cancel_popover
            if confirmation is None or not confirmation.isVisible():
                raise AssertionError('Cancel did not ask whether to discard the changed recipient policies')
            QTest.mouseClick(confirmation.no_button, Qt.MouseButton.LeftButton)
            if (not popover.isVisible()
                    or (popover.respect_whisper_msg, popover.respect_self_destruct_msg, popover.respect_msg_del_req)
                    != (whisper, expiry, deletion)):
                raise AssertionError('Returning to Contact Settings lost the unsaved policy choices')
            QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
            confirmation = popover._cancel_popover
            if confirmation is None:
                raise AssertionError('Cancel did not offer the discard confirmation again')
            QTest.mouseClick(confirmation.yes_button, Qt.MouseButton.LeftButton)
            self.check_recipient_policies(whisper=original[0], expiry=original[1], deletion=original[2])
        elif self.expected_method == 'save':
            QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
            password_prompt = tx._action_authentication_popover is not None
            if expect_password is not None and password_prompt != expect_password:
                raise AssertionError('Contact Settings did not prompt for a password' if expect_password
                                     else 'Contact Settings unexpectedly prompted for a password')
            if password_prompt:
                self.authenticate_history_action()
            self.check_recipient_policies(whisper=whisper, expiry=expiry, deletion=deletion)
        else:
            raise AssertionError('Recipient policy edit requires Save or Cancel')

    def save_message_privacy_policy(self) -> None:
        """Save whether the selected author's whispers or expiry requests are honored."""
        tx      = self.window.transmitter._conversation_page
        popover = self.open_history_settings()
        if self.expected_setting == 'whisper':
            toggle = popover._respect_whisper_msg
        elif self.expected_setting == 'expiry':
            toggle = popover._respect_self_destruct_msg
        else:
            raise AssertionError('Unknown message privacy policy')
        if toggle.isChecked() != self.expected_enabled:
            QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
        if toggle.isChecked() != self.expected_enabled:
            raise AssertionError('Message privacy policy did not change')
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            self.authenticate_history_action()

        def saved() -> bool:
            """Check that both contact stores have the selected policy."""
            uid = WindowUID(bytes.fromhex(self.contact_uid()))
            for backend in (tx.backend, self.window.receiver._backend):
                contact = backend.contact_list.get_contact_by_window_uid(uid)
                actual  = (contact.respect_whisper_msg if self.expected_setting == 'whisper'
                           else contact.respect_self_destruct_msg)
                if actual != self.expected_enabled:
                    return False
            return True

        self.wait('message privacy policy saved on both endpoints', saved, self.finish_command)

    def send_privacy_whisper(self) -> None:
        """Send a direct or group whisper with the composer's Alt+Enter shortcut."""
        tx = self.window.transmitter._conversation_page
        QTest.keyClicks(tx.message_input, self.expected_text)
        QTest.keyClick(tx.message_input, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        if tx.backend.settings.auth_send_message:
            self.authenticate_history_action()
        if tx.message_input.toPlainText() or tx._status.text() != 'Whisper queued':
            raise AssertionError('Whisper was not queued through the composer')
        self.finish_command()

    def capture_privacy_message(self) -> None:
        """Pin the sender's original identity and deadline before editing or restarting."""
        tx        = self.window.transmitter._conversation_page
        rows      = tx._message_history_by_uid.get(tx.message_history_uid(tx.selected_address), [])
        originals = [row for row in rows if row.content == self.expected_text]
        if len(originals) != 1:
            raise AssertionError('Expected one sent privacy-test original')
        publish(self.file(self.side, 'privacy_message'),
                {'message_id': originals[0].message_id.hex(), 'delete_at': str(originals[0].delete_at)})
        self.finish_command()

    def check_privacy_message(self) -> None:
        """Check a direct message's live, saved, or expired state under recipient policy."""
        self.wait('direct message follows the recipient privacy choice',
                  lambda: self.privacy_message_matches(self.direct_edit_rows()), self.finish_command)

    def privacy_message_matches(self, sources: dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]]) -> bool:
        """Check original identity, revisions, deadlines, and physical log privacy."""
        record   = self.required_record(self.expected_target, 'privacy_message')
        deadline = int(record['delete_at'])
        outgoing = self.expected_direction == MsgDir.Outgoing
        whisper  = self.expected_setting == 'whisper'
        loaded   = self.expected_method in ('loaded', 'expired_loaded')
        expired  = self.expected_method in ('expired', 'expired_loaded')
        if expired and time.time() < deadline:
            return False
        if not whisper and not expired and time.time() >= deadline:
            raise AssertionError('The timed original expired before its pre-expiry check')
        saved   = not whisper or (not outgoing and not self.expected_enabled)
        visible = True
        if expired and (outgoing or self.expected_enabled):
            saved   = False
            visible = False
        if whisper and loaded:
            visible = saved
        for name, rows in sources.items():
            if loaded and name in ('tx_live', 'rx_live'):
                continue
            if not loaded and name == 'tx_loaded':
                continue
            present = saved if name.endswith('saved') else visible
            if name.startswith('tx_') and not outgoing:
                present = False

            matches = [row for row in rows if row.message_id.hex() == record['message_id']]
            if len(matches) != int(present):
                return False
            if present:
                row = matches[0]
                expected_deadline = deadline if outgoing or self.expected_enabled else 0
                if (row.content != self.expected_text or row.is_from_user != outgoing
                        or row.delete_at != expected_deadline):
                    return False
                revisions = [revision.content for revision in row.revisions] or [row.content]
                if self.expected_revisions and revisions != self.expected_revisions:
                    return False
            if name.endswith('saved') and not any(row.content == self.expected_keep for row in rows):
                return False
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if (self.expected_text in rx._messages.toPlainText()) != visible:
            return False
        for backend, retain in ((tx.backend, saved and outgoing), (rx._backend, saved)):
            if not retain:
                log = MessageLog(backend.master_key, backend.settings)
                if any(text.encode() in entry for entry in log for text in self.expected_revisions):
                    return False
        return True

    def save_deletion_policy(self) -> None:
        """Save the selected author's deletion policy through Contact Settings."""
        tx      = self.window.transmitter._conversation_page
        popover = self.open_history_settings()
        toggle  = popover._respect_msg_del_req
        if toggle.isChecked() != self.expected_enabled:
            QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
        if toggle.isChecked() != self.expected_enabled:
            raise AssertionError('Respect message-deletion requests did not change')
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            self.authenticate_history_action()

        def saved() -> bool:
            """Require the policy in both endpoint stores and the contact presentation."""
            uid = WindowUID(bytes.fromhex(self.contact_uid()))
            for backend in (tx.backend, self.window.receiver._backend):
                if backend.contact_list.get_contact_by_window_uid(uid).respect_msg_del_req != self.expected_enabled:
                    return False
            if tx.contacts_by_address[self.peer_address].respect_msg_del_req != self.expected_enabled:
                return False
            return True

        self.wait('deletion policy saved on both endpoints', saved, self.finish_command)

    def check_retained_message(self) -> None:
        """Require the ignored deletion's original in the Receiver chat and saved history."""
        self.wait('ignored deletion retains the received direct message',
                  lambda: self.retained_message_matches(self.direct_edit_rows()), self.finish_command)

    def retained_message_matches(self, sources: dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]]) -> bool:
        """Keep the authenticated author's original identity after an ignored request."""
        target = self.required_record(self.expected_target, 'deleted_message')['message_id']
        names  = ['rx_rendered', 'rx_saved']
        if self.expected_method != 'loaded':
            names.append('rx_live')
        for name in names:
            matches = [row for row in sources[name] if row.message_id.hex() == target]
            if len(matches) != 1 or matches[0].content != self.expected_text or matches[0].is_from_user:
                return False
        return self.expected_text in self.window.receiver._conversation_page._messages.toPlainText()

    def check_deleted_message(self) -> None:
        """Require deletion from direct-chat displays and authenticated saved history."""
        self.wait('deleted direct message absent from all history sources',
                  lambda: self.message_deletion_matches(self.direct_edit_rows()), self.finish_command)

    def message_deletion_matches(self, sources: dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]]) -> bool:
        """Check the deleted identity and revisions while retaining unrelated messages."""
        target = self.required_record(self.expected_target, 'deleted_message')['message_id']
        for name, rows in sources.items():
            if any(row.message_id.hex() == target for row in rows):
                return False
            for row in rows:
                contents = [row.content] + [revision.content for revision in row.revisions]
                if any(text in contents for text in self.missing_texts()):
                    return False
            if name in ('tx_saved', 'rx_saved', 'rx_rendered'):
                expected = [text for text in self.expected_order
                            if not name.startswith('tx_') or text.startswith(self.side)]
                if [row.content for row in rows if row.content in self.expected_order] != expected:
                    return False
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        for backend in (tx.backend, rx._backend):
            log = MessageLog(backend.master_key, backend.settings)
            if any(text.encode() in entry for entry in log for text in self.missing_texts()):
                return False
        return all(text not in view.toPlainText() for text in self.missing_texts()
                   for view in (tx.message_view, rx._messages))

    def direct_edit_rows(self) -> dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]]:
        """Collect the selected direct conversation's three history sources per endpoint."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        saved  = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)
        return {
            'tx_live': tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
            'tx_loaded': tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
            'tx_saved': saved,
            'rx_live': rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
            'rx_rendered': rx._conversation_state.rendered_messages,
            'rx_saved': self.persisted_messages(),
        }

    def open_edit_with_draft(self) -> None:
        """Start a real edit with a saved draft and leave its replacement unsent."""
        tx       = self.window.transmitter._conversation_page
        previous = self.expected_keep if self.expected_method == 'forward' else ''
        if tx.message_input.toPlainText() != previous or tx.is_editing_message:
            raise AssertionError('Composer did not contain the expected draft before starting the edit')
        if self.expected_method != 'forward':
            QApplication.clipboard().setText(self.expected_keep)
            QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.click_message_action('Edit')
        if not tx.is_editing_message or tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Edit did not load the original message')
        if not tx.conversation_pane.composer.cancel_edit_button.isVisible() or tx.file_button.isEnabled():
            raise AssertionError('Editing did not expose Cancel and disable attachments')
        tx.message_input.selectAll()
        QApplication.clipboard().setText(self.expected_value)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_value:
            raise AssertionError('Unsent replacement text changed in the composer')
        self.finish_command()

    def check_restored_edit_draft(self) -> None:
        """Require the original draft and normal composer controls after leaving an edit."""
        tx = self.window.transmitter._conversation_page
        if tx.is_editing_message or tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Leaving an edit did not restore the exact previous draft')
        if tx.conversation_pane.composer.cancel_edit_button.isVisible() or not tx.file_button.isEnabled():
            raise AssertionError('Leaving an edit did not restore normal composer controls')
        self.finish_command()

    def cancel_and_reject_empty_edits(self) -> None:
        """Cancel the unsent replacement, then reject empty edits via Submit Edit and Enter."""
        tx = self.window.transmitter._conversation_page
        if not tx.is_editing_message:
            raise AssertionError('Expected an open edit before clicking Cancel')
        cancel = tx.conversation_pane.composer.cancel_edit_button
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        if tx.is_editing_message or tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Cancel did not restore the exact previous draft')
        if self.expected_method == 'cancel':
            self.check_restored_edit_draft()
            return
        for text in ('', '   '):
            self.click_message_action('Edit')
            tx.message_input.selectAll()
            QTest.keyClick(tx.message_input, Qt.Key.Key_Backspace)
            QTest.keyClicks(tx.message_input, text)
            for use_enter in (False, True):
                if use_enter:
                    # Submit the empty edit instead of accepting a command completion.
                    popup = tx.message_completer.popup()
                    if popup is not None and popup.isVisible():
                        QTest.keyClick(popup, Qt.Key.Key_Escape)
                    QTest.keyClick(tx.message_input, Qt.Key.Key_Return)
                else:
                    submit = tx.conversation_pane.composer.submit_edit_button
                    if not submit.isVisible() or not submit.isEnabled():
                        raise AssertionError('Editing did not expose a usable Submit Edit button')
                    QTest.mouseClick(submit, Qt.MouseButton.LeftButton)
                if not tx.is_editing_message or tx.message_input.toPlainText() != text:
                    raise AssertionError(f'Empty edit changed: {text=!r}, {use_enter=}, '
                                         f'editing={tx.is_editing_message}, actual={tx.message_input.toPlainText()!r}')
                if tx._status.text() == 'Message edit queued':
                    raise AssertionError('An empty edit was queued')
            QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
            if tx.is_editing_message or tx.message_input.toPlainText() != self.expected_keep:
                raise AssertionError('Cancel after an empty edit lost the original draft')
        self.check_restored_edit_draft()

    def check_unsubmitted_edit(self) -> None:
        """Compare all history sources and saved packet counts after an abandoned edit."""
        baseline = self.required_record(self.side, 'direct_edit')
        target   = self.required_record(self.expected_target, 'direct_edit')
        outgoing = self.expected_direction == MsgDir.Outgoing
        for name, rows in self.direct_edit_rows().items():
            metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                   for row in rows if row.message_id])
            if metadata != baseline[name]:
                raise AssertionError(f'An unsubmitted edit changed message metadata in {name}')
            expected = [text for text in self.expected_order
                        if not name.startswith('tx_') or text.startswith(self.side)]
            if [row.content for row in rows if row.content in self.expected_order] != expected:
                raise AssertionError(f'An unsubmitted edit changed message text or order in {name}')
            text_and_revisions = []
            for row in rows:
                if row.message_id:
                    revisions = [(revision.timestamp.isoformat(), revision.content) for revision in row.revisions]
                    text_and_revisions.append((row.message_id.hex(), row.content, revisions))
            if json.dumps(text_and_revisions) != baseline[f'{name}_text']:
                raise AssertionError(f'An unsubmitted edit changed text or revisions in {name}')
            matches = [row for row in rows if row.message_id.hex() == target['message_id']]
            if name.startswith('tx_') and not outgoing:
                if matches:
                    raise AssertionError('An unsubmitted incoming edit appeared in outgoing history')
                continue
            if len(matches) != 1 or matches[0].content != target['content']:
                raise AssertionError(f'An unsubmitted edit changed the original or its revisions in {name}')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        packet_count = sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings))
        if packet_count != int(baseline['packet_count']) + self.expected_count:
            raise AssertionError('An unsubmitted edit added outgoing encrypted log packets')
        if not isinstance(self.expected_missing, str) or not self.expected_missing:
            raise AssertionError('Expected the nonempty discarded replacement text')
        for view in (tx.message_view, rx._messages):
            if self.expected_missing in view.toPlainText() or 'Edited' in view.toPlainText():
                raise AssertionError('An unsubmitted edit appeared in a transcript')
        self.finish_command()

    def check_uneditable_row(self) -> None:
        """Wait for an ineligible row's live state and rendered text before checking its menu."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        view = tx.message_view if self.expected_method == 'transmitter' else rx._messages

        def row_visible() -> bool:
            """Require the real row instead of treating a pending GUI update as a missing action."""
            text = self.expected_text
            if self.expected_setting == 'system':
                if self.expected_method == 'receiver':
                    rows = rx._conversation_state.system_log_messages
                    if not rows:
                        return False
                    text = rows[-1].content
            else:
                rows = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
                        if self.expected_method == 'transmitter'
                        else rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []))
                matches = [row for row in rows if text in row.content or (row.file_name and text in row.file_name)]
                if len(matches) > 1:
                    raise AssertionError('Ineligible menu source appeared more than once')
                if not matches:
                    return False
            return not view.document().find(text).isNull()

        self.wait('ineligible row present and rendered before opening its context menu',
                  row_visible, self.inspect_uneditable_row_menu)

    def inspect_uneditable_row_menu(self) -> None:
        """Open a row's real context menu and reject usable Edit or Delete actions."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        view = tx.message_view if self.expected_method == 'transmitter' else rx._messages
        text = self.expected_text
        if self.expected_setting == 'system':
            if self.expected_method == 'transmitter':
                if not tx.is_system_log_address(tx.selected_address):
                    raise AssertionError('Transmitter System Log was not selected')
            else:
                if rx._conversation_state.active_uid != SYSTEM_LOG_UID:
                    raise AssertionError('Receiver System Log was not selected')
                rows = rx._conversation_state.system_log_messages
                if not rows or not rows[-1].system:
                    raise AssertionError('Receiver had no rendered system message to inspect')
                text = rows[-1].content
        else:
            rows = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
                    if self.expected_method == 'transmitter'
                    else rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []))
            matches = [row for row in rows if text in row.content or (row.file_name and text in row.file_name)]
            if len(matches) != 1:
                raise AssertionError('Expected exactly one ineligible row before checking its menu')
            row = matches[0]
            if self.expected_setting == 'received' and row.is_from_user:
                raise AssertionError('Expected a received message')
            if self.expected_setting == 'file' and not row.file_name:
                raise AssertionError('Expected a completed file row')
            if self.expected_setting == 'canceled' and (not isinstance(row, MessageHistoryDisplay) or not row.canceled):
                raise AssertionError('Expected a canceled send row')
        cursor = view.document().find(text)
        if cursor.isNull():
            raise AssertionError('Ineligible row was missing from the visible transcript')
        cursor.setPosition(cursor.selectionStart() + 2)
        view.setTextCursor(cursor)
        view.ensureCursorVisible()
        position = view.cursorRect(cursor).center()

        def inspect_menu() -> None:
            """Close both popup and blocking standard menus from their Qt event loop."""
            menu = QApplication.activePopupWidget()
            if not isinstance(menu, QMenu) or not menu.isVisible():
                raise AssertionError('Ineligible row context menu did not open')
            editable = any(action.text() in ('Edit', 'Delete Message') and action.isEnabled()
                           for action in menu.actions())
            menu.close()
            if editable or tx.is_editing_message:
                raise AssertionError('An ineligible row offered a usable Edit or Delete Message action')
            self.finish_command()

        QTimer.singleShot(0, lambda: self.guarded(inspect_menu))
        QApplication.sendEvent(view.viewport(),
                               QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                                 view.viewport().mapToGlobal(position)))

    def send_and_cancel_masked_message(self) -> None:
        """Cancel a queued message while a real multipart send occupies the sender."""
        tx = self.window.transmitter._conversation_page
        if not tx.traffic_masking_enabled() or tx.message_input.toPlainText():
            raise AssertionError('Expected masking and an empty composer for cancellation')
        before = sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings))
        QTest.keyClicks(tx.message_input, self.expected_keep)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)

        def cancel_pending() -> None:
            """Queue the second message and let its packet publication and rendering settle."""
            QTest.keyClicks(tx.message_input, self.expected_text)
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            self.later(cancel_queued)

        def cancel_queued() -> None:
            """Use the second row's visible cancellation link before it starts sending."""
            rows = [row for row in tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
                    if row.content == self.expected_text]
            if len(rows) != 1 or not rows[0].cancel_batch_id:
                raise AssertionError('Queued message had no cancellation control')
            cursor = tx.message_view.document().find(self.expected_text)
            cursor.setPosition(cursor.selectionEnd())
            cancel_cursor = tx.message_view.document().find('X', cursor)
            if cancel_cursor.isNull():
                raise AssertionError('Queued message cancellation link was not rendered')
            cancel_end = cancel_cursor.selectionEnd()
            cancel_cursor.setPosition(cancel_cursor.selectionStart())
            tx.message_view.setTextCursor(cancel_cursor)
            tx.message_view.ensureCursorVisible()
            position = tx.message_view.cursorRect(cancel_cursor).center()
            cancel_cursor.setPosition(cancel_end)
            position.setX((position.x() + tx.message_view.cursorRect(cancel_cursor).center().x()) // 2)
            anchor = f'{TM_CANCEL_LINK_PREFIX}{rows[0].cancel_kind}:{rows[0].cancel_batch_id}'
            if tx.message_view.anchorAt(position) != anchor:
                raise AssertionError('Queued message click did not target its exact cancellation link')
            QTest.mouseClick(tx.message_view.viewport(), Qt.MouseButton.LeftButton,
                             pos=position)
            canceled = [row for row in tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
                        if row.content == self.expected_text]
            if len(canceled) != 1 or not canceled[0].canceled or canceled[0].cancel_batch_id:
                raise AssertionError(f'The visible cancellation control did not cancel the pending message: '
                                     f'status={tx._status.text()!r}, rows={canceled!r}')
            # Stop the remaining multipart packets so the later delivery probe need not wait for them.
            QTest.keyClicks(tx.message_input, '/cm')
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            if 'Cancelled' not in tx._status.text():
                raise AssertionError('Failed to cancel the multipart send after inspecting its pending row')
            self.finish_command()

        self.wait('first multipart packet logged before canceling the queued second message',
                  lambda: sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings)) > before,
                  cancel_pending)

    def check_canceled_message_absent(self) -> None:
        """Require a fresh delivered probe before checking the canceled plaintext is absent."""
        rx = self.window.receiver._conversation_page

        def absent_after_delivery() -> bool:
            """Reject canceled text throughout delivery while waiting for the rendered probe."""
            histories = (rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
                         rx._conversation_state.rendered_messages, self.persisted_messages())
            if any(any(row.content == self.expected_text for row in rows) for rows in histories):
                raise AssertionError('Canceled message reached Receiver history')
            if self.expected_text in rx._messages.toPlainText():
                raise AssertionError('Canceled message reached the Receiver transcript')
            return (all(any(row.content == self.expected_keep for row in rows) for rows in histories)
                    and self.expected_keep in rx._messages.toPlainText())

        self.wait('fresh probe rendered and logged without canceled message text',
                  absent_after_delivery, self.finish_command)

    def capture_direct_edit(self) -> None:
        """Pin message identities, timestamps, and positions before any edits are submitted."""
        def capture() -> bool:
            """Wait for the marked baseline to be present in all six history sources."""
            sources = self.direct_edit_rows()
            matches = [row for row in sources['tx_live'] if row.content == self.expected_text]
            if len(matches) != 1:
                return False
            record = {'message_id': matches[0].message_id.hex(), 'content': self.expected_text}
            for name, rows in sources.items():
                expected = [text for text in self.expected_order
                            if not name.startswith('tx_') or text.startswith(self.side)]
                contents = [row.content for row in rows if row.content in self.expected_order]
                if contents != expected:
                    return False
                record[name] = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                           for row in rows if row.message_id])
                text_and_revisions = []
                for row in rows:
                    if row.message_id:
                        revisions = [(revision.timestamp.isoformat(), revision.content) for revision in row.revisions]
                        text_and_revisions.append((row.message_id.hex(), row.content, revisions))
                record[f'{name}_text'] = json.dumps(text_and_revisions)
            tx = self.window.transmitter._conversation_page
            record['packet_count'] = str(sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings)))
            publish(self.file(self.side, 'direct_edit'), record)
            return True

        self.wait('direct edit baseline present in live, loaded, and saved histories', capture, self.finish_command)

    def check_direct_edit(self) -> None:
        """Wait for an edit while requiring unchanged identities, positions, and timestamps."""
        self.wait('edited direct message replaces its original row on all endpoints',
                  self.direct_edit_matches, self.finish_command)

    def check_edit_logging(self) -> None:
        """Wait for the selected contact's logging policy on both local endpoints."""
        tx  = self.window.transmitter._conversation_page
        uid = WindowUID(bytes.fromhex(self.contact_uid()))

        def matches() -> bool:
            """Check the policy saved on Receiver before sending a privacy-sensitive message."""
            display    = tx.contacts_by_address[self.peer_address]
            tx_contact = tx.backend.contact_list.get_contact_by_window_uid(uid)
            rx_contact = self.window.receiver._backend.contact_list.get_contact_by_window_uid(uid)
            return bool(display.log_messages == self.expected_enabled
                        and tx_contact.log_messages == self.expected_enabled
                        and rx_contact.log_messages == self.expected_enabled)

        self.wait('edit-test logging policy synchronized on both endpoints', matches, self.finish_command)

    def capture_private_log_baseline(self) -> None:
        """Pin every authenticated log record before sending private message text."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        def capture() -> bool:
            """Wait for both log writers to save their public controls before pinning records."""
            sources = self.direct_edit_rows()
            for name in ('tx_saved', 'rx_saved'):
                expected = [text for text in self.expected_order if name == 'rx_saved' or text.startswith(self.side)]
                if [row.content for row in sources[name] if row.content in self.expected_order] != expected:
                    return False
            record = {}
            for name, backend in (('tx_packets', tx.backend), ('rx_packets', rx._backend)):
                log = MessageLog(backend.master_key, backend.settings)
                record[name] = json.dumps([hashlib.sha256(entry).hexdigest() for entry in log])
            publish(self.file(self.side, 'private_log_baseline'), record)
            return True

        self.wait('public controls recorded before private message traffic', capture, self.finish_command)

    def capture_private_edit(self) -> None:
        """Pin a private original's identity and complete live transcript positions."""
        def capture() -> bool:
            """Wait for the original on each Receiver and its sender's Transmitter."""
            sources  = self.direct_edit_rows()
            outgoing = self.expected_direction == MsgDir.Outgoing
            original = [row for row in sources['rx_live']
                        if row.content == self.expected_text and row.is_from_user == outgoing]
            if len(original) != 1:
                return False
            message = original[0]
            if message.whisper != (self.expected_setting == 'whisper') or message.delete_at:
                raise AssertionError('Private original had the wrong whisper flag or deadline')
            record = {'message_id': message.message_id.hex(), 'content': message.content,
                      'whisper': str(int(message.whisper))}
            packet_ids = self.received_peer_packet_ids()
            if len(packet_ids) < self.expected_count:
                return False
            record['rx_packet_ids'] = json.dumps(sorted(packet_ids))
            for name in ('tx_live', 'rx_live', 'rx_rendered'):
                rows = sources[name]
                if name != 'tx_live' or outgoing:
                    if sum(row.message_id == message.message_id for row in rows) != 1:
                        return False
                record[name] = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                           for row in rows if row.message_id])
            publish(self.file(self.side, 'private_edit'), record)
            return True

        self.wait('private original delivered without adding a saved message', capture, self.finish_command)

    def check_private_edit(self) -> None:
        """Require exact private revisions on the existing live rows of all endpoints."""
        def matches() -> bool:
            """Keep the original ID, creation time, position, whisper flag, and zero deadline."""
            baseline = self.required_record(self.side, 'private_edit')
            target   = self.required_record(self.expected_target, 'private_edit')
            outgoing = self.expected_direction == MsgDir.Outgoing
            sources  = self.direct_edit_rows()
            for name in ('tx_live', 'rx_live', 'rx_rendered'):
                rows     = sources[name]
                metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                       for row in rows if row.message_id])
                if metadata != baseline[name]:
                    raise AssertionError(f'Private edit changed row identities, creation times, or order in {name}')
                edited = [row for row in rows if row.message_id.hex() == target['message_id']]
                if name == 'tx_live' and not outgoing:
                    if edited:
                        raise AssertionError('Incoming private edit appeared in outgoing history')
                    continue
                if len(edited) != 1 or edited[0].content != self.expected_text:
                    return False
                message = edited[0]
                if (message.is_from_user != outgoing or message.delete_at
                        or message.whisper != bool(int(target['whisper']))):
                    raise AssertionError('Private edit changed the original direction, whisper flag, or deadline')
                if [revision.content for revision in message.revisions] != self.expected_revisions:
                    return False
                timestamps = [revision.timestamp for revision in message.revisions]
                if timestamps != sorted(timestamps) or timestamps[0] != message.timestamp:
                    raise AssertionError('Private edit changed the original or ordered revision timestamps')
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page
            for view, contains_edit in ((tx.message_view, outgoing), (rx._messages, True)):
                displayed = view.toPlainText()
                if target['content'] in displayed or displayed.count(self.expected_text) != int(contains_edit):
                    return False
            if not outgoing and self.expected_count:
                previous: list[int] = json.loads(baseline['rx_packet_ids'])
                if len(self.received_peer_packet_ids() - set(previous)) < self.expected_count:
                    return False
            return True

        self.wait('private edit delivered once with its original privacy flags and revisions', matches, self.finish_command)

    def check_private_edit_logs(self) -> None:
        """Keep private originals and revisions out of authenticated records and saved views."""
        def matches() -> bool:
            """Allow only the explicit logged probe after the pinned pre-private records."""
            baseline = self.required_record(self.side, 'private_log_baseline')
            target   = self.required_record(self.expected_target, 'private_edit')
            outgoing = self.expected_direction == MsgDir.Outgoing
            sources  = self.direct_edit_rows()
            missing  = self.missing_texts()
            for name in ('tx_saved', 'rx_saved', 'tx_loaded'):
                rows = sources[name]
                for row in rows:
                    if (row.message_id.hex() == target['message_id'] or row.content in missing
                            or any(revision.content in missing for revision in row.revisions)):
                        raise AssertionError('Private original or revision leaked into saved message history')
                expected = [text for text in self.expected_order
                            if not name.startswith('tx_') or text.startswith(self.side)]
                if name != 'tx_loaded' and [row.content for row in rows if row.content in self.expected_order] != expected:
                    return False
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page
            for name, backend in (('tx_packets', tx.backend), ('rx_packets', rx._backend)):
                log = MessageLog(backend.master_key, backend.settings)
                hashes = [hashlib.sha256(entry).hexdigest() for entry in log]
                previous: list[str] = json.loads(baseline[name])
                if hashes[:len(previous)] != previous:
                    raise AssertionError('Private edit modified authenticated log records that already existed')
                added = self.expected_count if name == 'rx_packets' or outgoing else 0
                if len(hashes) > len(previous) + added:
                    raise AssertionError('Private message text added unexpected encrypted log records')
                if len(hashes) < len(previous) + added:
                    return False
            if self.expected_method == 'restored':
                for name in ('tx_live', 'rx_live', 'rx_rendered'):
                    if any(row.message_id.hex() == target['message_id'] or row.content in missing for row in sources[name]):
                        raise AssertionError('Restart restored a private original or revision')
                if any(text in tx.message_view.toPlainText() or text in rx._messages.toPlainText() for text in missing):
                    raise AssertionError('Restart or history loading displayed private message text')
            return True

        self.wait('private edit excluded from stored history and physical log records', matches, self.finish_command)

    def check_edit_original_only_stored(self) -> None:
        """Prove a restarted original is intact in logs and absent from all GUI caches."""
        baseline = self.required_record(self.side, 'direct_edit')
        target   = self.required_record(self.expected_target, 'direct_edit')
        sources  = self.direct_edit_rows()
        for name, rows in sources.items():
            if name in ('tx_saved', 'rx_saved'):
                metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                       for row in rows if row.message_id])
                if metadata != baseline[name]:
                    raise AssertionError(f'Restart changed stored message identities or order in {name}')
                expected = [text for text in self.expected_order
                            if name == 'rx_saved' or text.startswith(self.side)]
                if [row.content for row in rows if row.content in self.expected_order] != expected:
                    raise AssertionError('Restart did not retain the original stored message text')
                text_and_revisions = []
                for row in rows:
                    if row.message_id:
                        revisions = [(revision.timestamp.isoformat(), revision.content) for revision in row.revisions]
                        text_and_revisions.append((row.message_id.hex(), row.content, revisions))
                if json.dumps(text_and_revisions) != baseline[f'{name}_text']:
                    raise AssertionError('Restart changed the stored original text or revision state')
            elif any(row.message_id for row in rows):
                raise AssertionError(f'Restarted messages were already present in {name}')
        original = [row for row in sources['rx_saved'] if row.message_id.hex() == target['message_id']]
        if len(original) != 1 or original[0].content != target['content']:
            raise AssertionError('Stored-only edit source did not retain its original text and revision')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if target['content'] in tx.message_view.toPlainText() or target['content'] in rx._messages.toPlainText():
            raise AssertionError('Stored original was rendered before loading history')
        self.finish_command()

    def check_stored_edit(self) -> None:
        """Check an edit rebuilt from logs, with optional loaded views and live delivery."""
        def matches() -> bool:
            """Pin stored revision timestamps while retaining every message's original position."""
            baseline = self.required_record(self.side, 'direct_edit')
            target   = self.required_record(self.expected_target, 'direct_edit')
            outgoing = self.expected_direction == MsgDir.Outgoing
            sources  = self.direct_edit_rows()

            names = ['tx_saved', 'rx_saved']
            if self.expected_method == 'loaded':
                names.extend(('tx_loaded', 'rx_rendered'))
            revision_times: dict[str, list[int]] = {}
            for name in names:
                rows     = sources[name]
                metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                       for row in rows if row.message_id])
                baseline_key = 'tx_saved' if name.startswith('tx_') else 'rx_saved'
                if metadata != baseline[baseline_key]:
                    raise AssertionError(f'Stored edit changed message identities, creation times, or order in {name}')
                expected = [text for text in self.expected_order
                            if not name.startswith('tx_') or text.startswith(self.side)]
                if [row.content for row in rows if row.content in self.expected_order] != expected:
                    return False
                edited = [row for row in rows if row.message_id.hex() == target['message_id']]
                if name.startswith('tx_') and not outgoing:
                    if edited:
                        raise AssertionError('Incoming stored edit appeared in outgoing history')
                    continue
                if len(edited) != 1 or edited[0].content != self.expected_text:
                    return False
                message = edited[0]
                if message.delete_at or message.is_from_user != outgoing:
                    raise AssertionError('Stored edit changed the original direction or deadline')
                if [revision.content for revision in message.revisions] != self.expected_revisions:
                    return False
                timestamps = [revision.timestamp for revision in message.revisions]
                if timestamps != sorted(timestamps) or timestamps[0] != message.timestamp:
                    raise AssertionError('Stored edit changed the original or chronological revision timestamps')
                # Logs encode whole seconds; live delivery and its merged display retain fractions.
                times = [int(timestamp.timestamp()) for timestamp in timestamps]
                if baseline_key in revision_times and times != revision_times[baseline_key]:
                    raise AssertionError('Stored and loaded sources disagreed on revision timestamps')
                revision_times[baseline_key] = times

            if any(row.message_id for row in sources['tx_live']):
                raise AssertionError('Editing a loaded message created a new live Transmitter row')
            live = [row for row in sources['rx_live'] if row.message_id]
            if self.expected_enabled:
                if (len(live) != 1 or live[0].message_id.hex() != target['message_id']
                        or live[0].content != self.expected_text):
                    return False
                if ([revision.content for revision in live[0].revisions] != self.expected_revisions
                        or [int(revision.timestamp.timestamp()) for revision in live[0].revisions] != revision_times['rx_saved']):
                    raise AssertionError('Live delivery lost or changed the stored original and its revisions')
            elif live:
                raise AssertionError('Second restart restored message plaintext into the live Receiver cache')

            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page
            if self.expected_method == 'loaded':
                for view, expected in ((tx.message_view, [text for text in self.expected_order if text.startswith(self.side)]),
                                       (rx._messages, self.expected_order)):
                    displayed = view.toPlainText()
                    if target['content'] in displayed or any(displayed.count(text) != 1 for text in expected):
                        return False
                    if [displayed.index(text) for text in expected] != sorted(displayed.index(text) for text in expected):
                        raise AssertionError('Loading a stored edit moved or duplicated a transcript row')
            elif self.expected_enabled:
                if (rx._messages.toPlainText().count(self.expected_text) != 1
                        or (outgoing and tx.message_view.toPlainText().count(self.expected_text) != 1)):
                    return False
            else:
                for name in ('tx_loaded', 'rx_rendered'):
                    if any(row.message_id for row in sources[name]):
                        raise AssertionError('Second restart loaded message history before explicit access')
                if self.expected_text in tx.message_view.toPlainText() or self.expected_text in rx._messages.toPlainText():
                    raise AssertionError('Second restart displayed stored edit plaintext before loading history')

            times_path = self.file(self.side, 'stored_edit_revision_times')
            record     = {name: json.dumps(times) for name, times in revision_times.items()}
            if times_path.exists():
                if record != self.required_record(self.side, 'stored_edit_revision_times'):
                    raise AssertionError('Restart, history loading, or export changed stored revision timestamps')
            else:
                publish(times_path, record)
            return True

        self.wait('stored edit retains identity, ordered revisions, and history across restart', matches, self.finish_command)

    def check_stored_edit_exports(self) -> None:
        """Inspect both endpoint exports for current text, creation time, and original order."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        target = self.required_record(self.expected_target, 'direct_edit')
        rows   = [row for row in self.persisted_messages() if row.message_id.hex() == target['message_id']]
        if len(rows) != 1:
            raise AssertionError('Export source lost the stored edited message')
        timestamp = rows[0].timestamp.strftime('%H:%M:%S.%f')[:-4]
        for backend, outgoing_only in ((tx.backend, True), (rx._backend, False)):
            paths = list((Path.cwd() / 'exported_logs').glob(f'{backend.settings.program_name} - Plaintext log*'))
            if len(paths) != 1:
                raise AssertionError('Expected exactly one history export from each endpoint')
            content  = paths[0].read_text(encoding='utf-8')
            expected = [text for text in self.expected_order if not outgoing_only or text.startswith(self.side)]
            if target['content'] in content or any(content.count(text) != 1 for text in expected):
                raise AssertionError('History export omitted, duplicated, or restored obsolete message text')
            positions = [content.index(text) for text in expected]
            if positions != sorted(positions):
                raise AssertionError('History export changed the original message order')
            if not outgoing_only or self.expected_direction == MsgDir.Outgoing:
                line = next(line for line in content.splitlines() if self.expected_text in line)
                if not line.startswith(timestamp):
                    raise AssertionError('History export changed the edited message creation time')
        self.finish_command()

    def direct_edit_matches(self) -> bool:
        """Compare complete row metadata and marked content with the pre-edit snapshots."""
        baseline  = self.required_record(self.side, 'direct_edit')
        target    = self.required_record(self.expected_target, 'direct_edit')
        outgoing  = self.expected_direction == MsgDir.Outgoing
        revisions = self.expected_revisions or [target['content'], self.expected_text]
        for name, rows in self.direct_edit_rows().items():
            metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                   for row in rows if row.message_id])
            if metadata != baseline[name]:
                raise AssertionError(f'Editing changed row identities, timestamps, or order in {name}')
            expected = [text for text in self.expected_order
                        if not name.startswith('tx_') or text.startswith(self.side)]
            contents = [row.content for row in rows if row.content in self.expected_order]
            if contents != expected:
                return False
            matches = [row for row in rows if row.message_id.hex() == target['message_id']]
            if name.startswith('tx_') and not outgoing:
                if matches:
                    raise AssertionError('An incoming edit appeared in Transmitter outgoing history')
                continue
            if len(matches) != 1 or matches[0].content != self.expected_text:
                return False
            message = matches[0]
            if message.delete_at or message.is_from_user != outgoing:
                raise AssertionError('Editing changed an untimed direct message deadline or direction')
            if [revision.content for revision in message.revisions] != revisions:
                return False
            timestamps = [revision.timestamp for revision in message.revisions]
            if timestamps != sorted(timestamps) or timestamps[0] != message.timestamp:
                raise AssertionError('Editing changed the original or chronological revision timestamps')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if target['content'] in tx.message_view.toPlainText() or target['content'] in rx._messages.toPlainText():
            return False
        outgoing_texts = [text for text in self.expected_order if text.startswith(self.side)]
        for view, expected in ((tx.message_view, outgoing_texts), (rx._messages, self.expected_order)):
            displayed = view.toPlainText()
            if any(displayed.count(text) != 1 for text in expected):
                return False
            positions = [displayed.index(text) for text in expected]
            if positions != sorted(positions):
                raise AssertionError('Editing moved a message in the rendered transcript')
        if outgoing and self.expected_count:
            packet_count = sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings))
            if packet_count < self.expected_count:
                return False
            publish(self.file(self.side, 'edit_packets'), {'count': str(packet_count)})
        return True

    def check_revision_view(self) -> None:
        """Click Edited, inspect every preview and timestamp, then close through its button."""
        record = 'private_edit' if self.expected_setting == 'private' else 'direct_edit'
        target = self.required_record(self.expected_target, record)
        source = 'tx_live' if self.expected_method == 'transmitter' else 'rx_live'
        if self.expected_setting == 'history':
            source = 'tx_loaded' if self.expected_method == 'transmitter' else 'rx_rendered'

        rows = [row for row in self.direct_edit_rows()[source] if row.message_id.hex() == target['message_id']]
        if len(rows) != 1:
            raise AssertionError('Revision viewer source did not contain exactly one target message')
        self.check_message_revision_view(rows[0])

    def check_message_revision_view(self, message: MessageHistoryDisplay | MessageDisplay) -> None:
        """Inspect one message's revision dialog and clear its plaintext on close."""
        if [revision.content for revision in message.revisions] != self.expected_order:
            raise AssertionError('Revision viewer source did not contain the expected complete revision history')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        revisions = message.revisions

        view: RoundedBubbleTextEdit = tx.message_view if self.expected_method == 'transmitter' else rx._messages

        link     = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)
        document = view.document()
        cursor   = document.find('Edited')
        while not cursor.isNull():
            cursor.setPosition(cursor.selectionStart() + 2)
            if cursor.charFormat().anchorHref() == link:
                break
            cursor = document.find('Edited', cursor)
        if cursor.isNull():
            raise AssertionError('The target message had no matching revision link')
        view.setTextCursor(cursor)
        view.ensureCursorVisible()
        position = view.cursorRect(cursor).center()
        if view.anchorAt(position) != link:
            raise AssertionError('The revision click did not target the exact message link')
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=position)
        host    = tx if self.expected_method == 'transmitter' else rx
        dialogs = [dialog for dialog in host.findChildren(MessageRevisionsDialog) if dialog.isVisible()]
        if len(dialogs) != 1:
            raise AssertionError('Edited link did not open exactly one revision viewer')
        dialog = dialogs[0]
        if dialog.revision_list.count() != len(revisions) or dialog.revision_list.currentRow() != len(revisions) - 1:
            raise AssertionError('Revision viewer omitted a revision or did not initially select the latest one')
        if revisions[-1].content not in dialog.preview.toPlainText():
            raise AssertionError('Revision viewer did not initially preview the latest revision')
        for index, revision in enumerate(revisions):
            item  = dialog.revision_list.item(index)
            label = 'Original' if index == 0 else f'Edit {index}'
            if (item.text() != f'{revision.timestamp:%Y-%m-%d %H:%M:%S}\n{label}'
                    or item.toolTip() != revision.timestamp.isoformat(sep=' ', timespec='microseconds')):
                raise AssertionError('Revision viewer timestamps or original/edit labels were incorrect')
            QTest.mouseClick(dialog.revision_list.viewport(), Qt.MouseButton.LeftButton,
                             pos=dialog.revision_list.visualItemRect(item).center())
            if dialog.revision_list.currentRow() != index or revision.content not in dialog.preview.toPlainText():
                raise AssertionError('Revision viewer changed or selected the wrong revision text')
        close = [button for button in dialog.findChildren(QPushButton) if button.text() == 'Close']
        if len(close) != 1:
            raise AssertionError('Revision viewer Close button was missing')
        QTest.mouseClick(close[0], Qt.MouseButton.LeftButton)
        if dialog.isVisible() or dialog.preview.toPlainText() or dialog._revision_html:
            raise AssertionError('Closing the revision viewer retained its plaintext previews')
        self.finish_command()

    def check_timed_revisions(self) -> None:
        """Check live and loaded revisions against the pinned ID and original deadline."""
        self.wait('timed revisions delivered and persisted without changing identity or deadline',
                  self.timed_revisions_match, self.finish_command)

    def timed_revisions_match(self) -> bool:
        """Require one row per endpoint/cache with ordered revisions and shared expiry."""
        record     = self.required_record(self.side, 'message_deadline')
        message_id = bytes.fromhex(record['message_id'])
        deadline   = int(self.expected_value)
        if int(time.time()) >= deadline:
            raise AssertionError('Timed message expired before its edits were verified')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        saved  = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)

        tx_histories = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                        tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []), saved)
        rx_histories = (rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
                        rx._conversation_state.rendered_messages, self.persisted_messages())
        histories = (*tx_histories, *rx_histories) if self.expected_direction == MsgDir.Outgoing else rx_histories
        for messages in histories:
            matches = [row for row in messages if row.message_id == message_id]
            if len(matches) != 1 or matches[0].content != self.expected_text:
                return False
            message = matches[0]
            if message.delete_at != deadline:
                raise AssertionError('Editing extended or changed the original message deadline')
            if [revision.content for revision in message.revisions] != self.expected_order:
                return False
            timestamps = [revision.timestamp for revision in message.revisions]
            if timestamps != sorted(timestamps) or timestamps[0] != message.timestamp:
                raise AssertionError('Editing changed the original timestamp or revision ordering')
            if any(row.content in self.expected_order[:-1] for row in messages):
                raise AssertionError('Editing retained an original/revision as a separate message row')
        logs = (tx_log, rx_log) if self.expected_direction == MsgDir.Outgoing else (rx_log,)
        for log in logs:
            deadlines = [MessageLog.get_delete_at(entry) for entry in log if MessageLog.get_delete_at(entry)]
            if deadlines != [deadline] * len(self.expected_order):
                return False
        return True

    def open_expiring_edit(self) -> None:
        """Leave an edit open with an unsent replacement and a previous draft."""
        tx = self.window.transmitter._conversation_page
        QTest.keyClicks(tx.message_input, self.expected_keep)
        self.click_message_action('Edit')
        if not tx.is_editing_message or tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Timed edit was not open before expiry')
        QTest.keyClicks(tx.message_input, ' unsent replacement')
        self.finish_command()

    def open_expiring_revisions(self) -> None:
        """Click the Edited link and inspect every revision before leaving it open."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        view: RoundedBubbleTextEdit = tx.message_view if self.expected_method == 'transmitter' else rx._messages
        cursor = view.document().find('Edited')
        if cursor.isNull():
            raise AssertionError('Edited link was missing from the timed message')
        cursor.setPosition(cursor.selectionStart() + 2)
        view.setTextCursor(cursor)
        view.ensureCursorVisible()
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.cursorRect(cursor).center())
        host = tx if self.expected_method == 'transmitter' else rx
        dialogs = [dialog for dialog in host.findChildren(MessageRevisionsDialog) if dialog.isVisible()]
        if len(dialogs) != 1:
            raise AssertionError('Edited link did not open the revision viewer')
        dialog = dialogs[0]
        if dialog.revision_list.count() != len(self.expected_order):
            raise AssertionError('Revision viewer did not contain every timed revision')
        for index, text in enumerate(self.expected_order):
            item = dialog.revision_list.item(index)
            QTest.mouseClick(dialog.revision_list.viewport(), Qt.MouseButton.LeftButton,
                             pos=dialog.revision_list.visualItemRect(item).center())
            if text not in dialog.preview.toPlainText():
                raise AssertionError('Revision viewer showed the wrong timed revision')
        self.finish_command()

    def open_expiring_forward(self) -> None:
        """Leave the real forwarding chooser open with its timed source text."""
        tx = self.window.transmitter._conversation_page
        self.click_message_action('Forward')
        panel = tx._forward_message_panel
        if (panel is None or not panel.isVisible() or panel.message_text != self.expected_text
                or panel.delete_at != int(self.expected_value)):
            raise AssertionError('Forwarding did not retain the source text and original deadline')
        self.finish_command()

    def open_expiring_search(self) -> None:
        """Search through the header and require timed matches on both endpoints."""
        tx = self.window.transmitter._conversation_page
        tx.conversation_pane.header.conversation_menu_button.click()
        QTest.mouseClick(tx.conversation_pane.header.search_button, Qt.MouseButton.LeftButton)
        popover = tx._message_search_handle.popover
        if not isinstance(popover, MessageSearchPopover):
            raise AssertionError('Message search did not open from the conversation header')
        QTest.keyClicks(popover.search_input, self.expected_text)
        QTest.mouseClick(popover.search_button, Qt.MouseButton.LeftButton)
        self.wait('timed search results displayed on Transmitter and Receiver',
                  self.timed_search_matches, self.finish_command)

    def timed_search_matches(self) -> bool:
        """Require actual result rows rather than an empty search form."""
        tx = self.window.transmitter._conversation_page._message_search_handle.popover
        rx = self.window.receiver._conversation_page._message_search_handle.popover
        if not isinstance(tx, MessageSearchPopover) or not isinstance(rx, ReceiverMessageSearchPopover):
            return False
        for popover, expected in ((tx, [self.expected_order[-1]]), (rx, self.expected_order)):
            rows = [popover.results.item(index).data(Qt.ItemDataRole.UserRole)
                    for index in range(popover.results.count())]
            if [row.content for row in rows] != expected:
                return False
            if not popover.isVisible() or any(not row.delete_at for row in rows):
                raise AssertionError('Timed search results were hidden or lost their source deadlines')
        return True

    def wait_timed_edit_cleanup(self) -> None:
        """Wait for normal expiry to discard revision plaintext and all open views."""
        self.wait('timed revisions, edit, forwarding, search, and encrypted records removed',
                  self.timed_edit_cleanup_complete, self.finish_command)

    def timed_edit_cleanup_complete(self) -> bool:
        """Inspect caches, retained GUI state, and raw logs after the pinned deadline."""
        if int(time.time()) < int(self.expected_value):
            return False
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if (tx.is_editing_message or tx._forward_message_panel is not None
                or tx._message_search_handle.popover is not None or rx._message_search_handle.popover is not None):
            return False
        for host in (tx, rx):
            for dialog in host.findChildren(MessageRevisionsDialog):
                if dialog.isVisible() or dialog._revision_html or dialog.preview.toPlainText():
                    return False
        if self.expected_method == 'edit' and tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Expired edit did not discard its replacement and restore the previous draft')
        histories = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                     tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                     rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
                     rx._conversation_state.rendered_messages)
        missing = self.missing_texts()
        for messages in histories:
            for row in messages:
                if row.content in missing or any(revision.content in missing for revision in row.revisions):
                    return False
            if not any(row.content == self.expected_keep and not row.delete_at for row in messages):
                raise AssertionError('Timed edit cleanup removed the untimed control')
        if any(text in tx.message_view.toPlainText() or text in rx._messages.toPlainText() for text in missing):
            return False
        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        for log in (tx_log, rx_log):
            if any(MessageLog.get_delete_at(entry) for entry in log):
                return False
        return True

    def check_restarted_expiry(self) -> None:
        """Check persisted and loaded history before or after the original expiry."""
        self.wait('original message expiry preserved in stored and loaded history',
                  self.restarted_expiry_matches, self.finish_command)

    def restarted_expiry_matches(self) -> bool:
        """Inspect loaded rows and authenticated records without requiring live startup rows."""
        deadline = int(self.expected_value)
        now      = int(time.time())
        if self.expected_enabled and now >= deadline:
            raise AssertionError('The restored message expired before its original deadline was checked')
        if not self.expected_enabled and now < deadline:
            return False
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        saved  = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)

        tx_histories = (tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []), saved)
        rx_histories = (rx._conversation_state.rendered_messages, self.persisted_messages())

        record   = self.required_record(self.side, 'message_deadline')
        outgoing = self.expected_direction == MsgDir.Outgoing
        for histories, includes_timed in ((tx_histories, outgoing), (rx_histories, True)):
            for messages in histories:
                controls = [row for row in messages if row.content == self.expected_keep]
                if len(controls) != 1 or controls[0].delete_at:
                    raise AssertionError('Restart or expiry removed the untimed history control')
                matches = [row for row in messages if row.content == self.expected_text]
                if self.expected_enabled and includes_timed:
                    if (len(matches) != 1 or matches[0].delete_at != deadline
                            or matches[0].message_id.hex() != record['message_id']):
                        raise AssertionError('Restart changed the original message identity or expiry')
                elif matches:
                    return False
        tx_text = tx.message_view.toPlainText()
        rx_text = rx._messages.toPlainText()
        if ((self.expected_text in tx_text) != (self.expected_enabled and outgoing)
                or (self.expected_text in rx_text) != self.expected_enabled):
            return False
        tx_deadlines = [MessageLog.get_delete_at(entry) for entry in tx_log if MessageLog.get_delete_at(entry)]
        rx_deadlines = [MessageLog.get_delete_at(entry) for entry in rx_log if MessageLog.get_delete_at(entry)]
        return (tx_deadlines == ([deadline] if self.expected_enabled and outgoing else [])
                and rx_deadlines == ([deadline] if self.expected_enabled else []))

    def received_peer_packet_ids(self) -> set[int]:
        """Read unique message packet IDs received from the selected peer."""
        short_address = OnionPublicKeyContact.from_onion_address(self.peer_address).short_address

        packet_ids: set[int] = set()
        for table in self.window.receiver._packet_tracking_page._tables:
            for index in range(table._model.rowCount()):
                row = table._model.row_at(index)

                packet_id = row.packet_id
                if (packet_id is not None and row.packet_type == PacketType.MESSAGE
                        and row.direction == PacketTrafficDirection.FROM and row.status == PacketStatus.RECEIVED
                        and row.src_dst == short_address):
                    packet_ids.add(packet_id)
        return packet_ids

    def watch_late_expired_message(self) -> None:
        """Record packet history and watch every rendered change for expired plaintext."""
        text = self.expected_text

        rx = self.window.receiver._conversation_page

        def start_watch() -> None:
            """Capture delivered controls before any offline message can arrive."""
            self.late_message_packet_ids = self.received_peer_packet_ids()
            self.late_message_seen = text in rx._messages.toPlainText()

            def inspect_rendered_text() -> None:
                """Remember even a transient appearance during a Receiver redraw."""
                self.late_message_seen = self.late_message_seen or text in rx._messages.toPlainText()

            rx._messages.textChanged.connect(lambda: self.guarded(inspect_rendered_text))
            self.finish_command()

        self.wait('incoming control packets recorded before offline delivery',
                  lambda: len(self.received_peer_packet_ids()) >= self.expected_count, start_watch)

    def check_late_expired_message(self) -> None:
        """Require actual expired-packet delivery and a successfully decrypted fresh probe."""
        self.wait('late expired packet and fresh probe delivered without retaining expired text',
                  self.late_expired_message_rejected, self.finish_command)

    def late_expired_message_rejected(self) -> bool:
        """Check packet arrival, rendered history, and physical log cleanup after recovery."""
        if self.late_message_seen:
            raise AssertionError('Receiver briefly displayed a message delivered after expiry')
        if int(time.time()) < int(self.expected_value):
            raise AssertionError('Offline delivery resumed before the message expired')
        packet_ids = self.received_peer_packet_ids() - self.late_message_packet_ids
        if len(packet_ids) < 2:
            return False
        rx = self.window.receiver._conversation_page

        live     = rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), [])
        rendered = rx._conversation_state.rendered_messages
        stored   = self.persisted_messages()
        for messages in (live, rendered, stored):
            if any(row.content == self.expected_text for row in messages):
                raise AssertionError('Receiver retained a message delivered after expiry')
            probes = [row for row in messages if row.content == self.expected_keep and not row.is_from_user]
            if len(probes) != 1:
                return False
            if probes[0].delete_at:
                raise AssertionError('Fresh recovery probe unexpectedly inherited an expiry')
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        return not any(MessageLog.get_delete_at(entry) for entry in rx_log)

    def message_deadline_matches(self) -> bool:
        """Compare a message's saved deadline with a pinned value or its original TTL."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        outgoing = self.expected_direction == MsgDir.Outgoing
        messages = [message for message in rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), [])
                    if message.content == self.expected_text and message.is_from_user == outgoing]
        stored   = [message for message in self.persisted_messages() if message.content == self.expected_text]
        if len(messages) != 1 or len(stored) != 1 or self.expected_text not in rx._messages.toPlainText():
            return False
        message = messages[0]
        if outgoing:
            sent = tx.sent_message(self.peer_address, message.message_id)
            if sent is None or self.expected_text not in tx.message_view.toPlainText():
                return False
            expected = 0
            if self.expected_value != '':
                expected = int(self.expected_value)
            elif self.expected_count:
                expected = int(sent.timestamp.timestamp()) + self.expected_count

            tx_log  = MessageLog(tx.backend.master_key, tx.backend.settings)
            saved   = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)
            matches = [row for row in saved if row.content == self.expected_text]
            if len(matches) != 1:
                return False
            if (sent.delete_at != expected or matches[0].delete_at != expected
                    or matches[0].message_id != message.message_id):
                raise AssertionError('Transmitter changed an existing message deadline or identity')
        else:
            expected = int(self.expected_value)
        if (message.delete_at != expected or stored[0].delete_at != expected
                or stored[0].message_id != message.message_id):
            raise AssertionError('Receiver changed an existing message deadline or identity')
        publish(self.file(self.side, 'message_deadline'),
                {'delete_at': str(message.delete_at), 'message_id': message.message_id.hex()})
        return True

    def wait_changed_timer_expiry(self) -> None:
        """Wait for the original expiry while keeping later and untimed messages."""
        self.wait('original timer expires without removing later messages',
                  self.changed_timer_expiry_matches, self.finish_command)

    def changed_timer_expiry_matches(self) -> bool:
        """Check cache and log cleanup after the earlier of two pinned deadlines."""
        if int(time.time()) < int(self.expected_value):
            return False
        if int(time.time()) >= self.expected_count:
            raise AssertionError('Later message expired before the original-deadline check completed')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        saved  = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)

        tx_histories = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                        tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []), saved)
        rx_histories = (rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
                        rx._conversation_state.rendered_messages, self.persisted_messages())
        for messages in (*tx_histories, *rx_histories):
            if any(message.content == self.expected_text for message in messages):
                return False
            if not any(message.content == self.expected_keep and not message.delete_at for message in messages):
                raise AssertionError('Timer changes or expiry removed an untimed control message')

        outgoing  = self.expected_direction == MsgDir.Outgoing
        histories = (*tx_histories, *rx_histories) if outgoing else rx_histories

        changed, untimed = self.expected_order
        for messages in histories:
            for text, expected in ((changed, self.expected_count), (untimed, 0)):
                matches = [message for message in messages if message.content == text]
                if len(matches) != 1 or matches[0].delete_at != expected:
                    raise AssertionError('Expiry changed a later timed message or an untimed message')
        if (self.expected_text in tx.message_view.toPlainText()
                or self.expected_text in rx._messages.toPlainText()):
            return False
        tx_deadlines = [MessageLog.get_delete_at(entry) for entry in tx_log if MessageLog.get_delete_at(entry)]
        rx_deadlines = [MessageLog.get_delete_at(entry) for entry in rx_log if MessageLog.get_delete_at(entry)]
        return tx_deadlines == ([self.expected_count] if outgoing else []) and rx_deadlines == [self.expected_count]

    def check_self_destructing_message(self) -> None:
        """Wait for the timed message's actual displays, log rows, and packet metadata."""
        self.wait('timed message displayed and logged with its original deadline',
                  self.self_destructing_message_saved, self.finish_command)

    def self_destructing_message_saved(self) -> bool:
        """Inspect delivered plaintext and authenticated logs without pruning them."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        outgoing = self.expected_direction == MsgDir.Outgoing
        messages = [message for message in rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), [])
                    if message.content == self.expected_text and message.is_from_user == outgoing]
        stored   = [message for message in self.persisted_messages() if message.content == self.expected_text]
        if len(messages) != 1 or len(stored) != 1:
            return False
        if self.expected_text not in rx._messages.toPlainText():
            return False
        message = messages[0]
        if message.delete_at <= int(time.time()) or stored[0].delete_at != message.delete_at:
            raise AssertionError('Timed message was saved without a consistent future deadline')

        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)

        tx_packets = [entry for entry in tx_log if MessageLog.get_delete_at(entry)]
        rx_packets = [entry for entry in rx_log if MessageLog.get_delete_at(entry)]
        if outgoing:
            sent = tx.sent_message(self.peer_address, message.message_id)
            if sent is None or self.expected_text not in tx.message_view.toPlainText():
                return False
            if (sent.content != self.expected_text or sent.delete_at != message.delete_at
                    or int(sent.timestamp.timestamp()) + int(self.expected_value) != message.delete_at):
                raise AssertionError('Sender and Receiver disagreed on the timed message or its TTL')
            saved = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)
            if not any(row.content == self.expected_text and row.delete_at == message.delete_at for row in saved):
                return False
            if len(tx_packets) < self.expected_count:
                return False
            if self.expected_count == 1 and len(tx_packets) != 1:
                raise AssertionError('Short message did not use exactly one logged packet')
            if any(MessageLog.get_delete_at(entry) != message.delete_at for entry in tx_packets):
                raise AssertionError('Multipart log packets did not share the original message deadline')
            publish(self.file(self.side, 'timed_message'),
                    {'message_id': message.message_id.hex(), 'delete_at': str(message.delete_at),
                     'packets': str(len(tx_packets))})
        else:
            ours   = self.required_record(self.side, 'timed_message')
            theirs = self.required_record(self.other, 'timed_message')
            if (message.message_id.hex() != theirs['message_id']
                    or message.delete_at != int(theirs['delete_at'])):
                raise AssertionError("Peer did not receive the sender's original message ID and expiry")
            packet_count = int(ours['packets']) + int(theirs['packets'])
            if len(rx_packets) < packet_count:
                return False
            deadlines = {int(ours['delete_at']), int(theirs['delete_at'])}
            if len(rx_packets) != packet_count or any(MessageLog.get_delete_at(entry) not in deadlines
                                                     for entry in rx_packets):
                raise AssertionError('Receiver timed log records did not match the delivered packets')
        return True

    def wait_self_destructing_messages_removed(self) -> None:
        """Wait for normal expiry to clear cached plaintext and physically prune logs."""
        self.wait('timed messages removed from transcripts, loaded history, and encrypted records',
                  self.self_destructing_messages_removed, self.finish_command)

    def self_destructing_messages_removed(self) -> bool:
        """Observe automatic cleanup while retaining the untimed control message."""
        ours   = self.required_record(self.side, 'timed_message')
        theirs = self.required_record(self.other, 'timed_message')
        if int(time.time()) < max(int(ours['delete_at']), int(theirs['delete_at'])):
            return False

        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        histories = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                     tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                     rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
                     rx._conversation_state.rendered_messages)
        missing = self.missing_texts()
        for messages in histories:
            if any(message.content in missing for message in messages):
                return False
            if not any(message.content == self.expected_keep for message in messages):
                raise AssertionError('Expiry removed the untimed control message')
        tx_text = tx.message_view.toPlainText()
        rx_text = rx._messages.toPlainText()
        if any(text in tx_text or text in rx_text for text in missing):
            return False

        # Read every authenticated record, not a history loader that filters expired content.
        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        if any(MessageLog.get_delete_at(entry) for entry in tx_log):
            return False
        if any(MessageLog.get_delete_at(entry) for entry in rx_log):
            return False
        saved = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)
        for messages in (saved, self.persisted_messages()):
            if (any(message.content in missing for message in messages)
                    or not any(message.content == self.expected_keep for message in messages)):
                raise AssertionError('Expired logs or missing control text remained in saved history')
        return True

    def check_new_group_defaults(self) -> None:
        """The later group inherits restored logging/unread defaults, not contact overrides."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx._group_details_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('New group details did not open')
        if not popover._log_messages.isChecked() or popover._notifications.isChecked():
            raise AssertionError('New group did not inherit the restored logging/unread defaults')
        cancel = next(button for button in popover.findChildren(QPushButton)
                      if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        self.finish_command()

    def resend_relay_setup_with_password_policy(self) -> None:
        """Use Relay Setup and enter the confirmation code shown by the receiving Relay."""
        tx = self.window.transmitter._conversation_page
        relay = self.window.relay
        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open')
        QTest.mouseClick(menu.onion_service_item, Qt.MouseButton.LeftButton)
        dialog = tx.onion_service_restart.dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Relay Setup did not open')
        profile = tx.backend.onion_service.profiles.active_profile_pub_key
        previous = dialog._status.text()

        def resend_is_pending() -> bool:
            """Keep Relay Setup open without exposing confirmation before approval."""
            return (dialog.isVisible() and not dialog._confirmation_code.isVisible()
                    and dialog._status.text() == previous
                    and tx.backend.onion_service.profiles.active_profile_pub_key == profile)

        def confirm_replay() -> None:
            """Enter Relay's displayed code and wait for the confirmed dialog to close."""
            status = relay._onion_status_dialog
            if status is None or not dialog._confirmation_code.isVisible():
                raise AssertionError('Relay Setup did not request a confirmation code')
            QTest.keyClicks(dialog._confirmation_code, status._confirmation_code.text())
            if dialog._status.text() != 'Confirmation Code OK':
                raise AssertionError('Transmitter did not confirm the replayed setup')
            self.wait('confirmed Relay Setup closes', lambda: tx.onion_service_restart.dialog is None,
                      self.finish_command)

        check_action_password(tx, lambda: QTest.mouseClick(dialog.resend_button, Qt.MouseButton.LeftButton),
                              resend_is_pending, self.authenticate_history_action, self.expected_enabled is True,
                              'Resend Relay setup data.')
        self.wait('Relay displays a confirmation for the replayed setup',
                  lambda: relay._onion_status_dialog is not None
                  and relay._onion_status_dialog._confirmation_code.isVisible(), confirm_replay)

    def check_contact_request_setting(self) -> None:
        """Wait for the GUI-visible Relay setting after a Transmitter save."""
        state = 'Enabled' if self.expected_enabled else 'Disabled'
        self.wait('contact request policy reaches Relay',
                  lambda: dict[str, str](self.window.relay._backend.relay_setting_lines())
                  .get('Contact requests') == state, self.finish_command)

    def check_contact_request_card(self) -> None:
        """Observe a real server request's card, including a bounded disabled check."""
        relay    = self.window.relay
        address  = relay._backend.active_profile_address if self.expected_profile else self.own_address
        identity = (address, self.expected_value)

        arrival_deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS

        def card_visible() -> bool:
            """Observe the request card on the selected Relay profile."""
            card = relay._contact_request_cards_by_address.get(identity)
            if card is not None and (not self.expected_profile or card.isVisible()):
                return True
            if self.expected_profile and time.monotonic() >= arrival_deadline:
                raise AssertionError(f'Contact request did not appear on Relay for {self.expected_profile}')
            return False

        if self.expected_enabled:
            self.wait('allowed contact request appears in Relay',
                      card_visible, self.finish_command)
            return
        deadline = time.monotonic() + 1.5

        def check_absent() -> None:
            """Keep checking that disabled contact requests stay hidden until the deadline."""
            if identity in relay._contact_request_cards_by_address:
                raise AssertionError('Relay displayed a contact request while disabled')
            if time.monotonic() >= deadline:
                self.finish_command()
            else:
                self.later(check_absent)

        check_absent()

    def open_relay_contact_requests(self) -> None:
        """Select the destination profile and open its Contact Requests tab."""
        relay   = self.window.relay
        address = self.expected_value
        tabs    = relay._profile_tabs

        def select_profile() -> None:
            """Open Contact Requests once the profile's Relay tab is available."""
            index = tabs.profile_index(address)
            QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
            if relay._backend.active_profile_address != address:
                raise AssertionError('Relay did not switch to the requested profile')
            tab_bar = relay._tabs.tabBar()
            index   = next(i for i in range(tab_bar.count()) if tab_bar.tabText(i).startswith('Contact Requests'))
            QTest.mouseClick(tab_bar, Qt.MouseButton.LeftButton, pos=tab_bar.tabRect(index).center())
            if not relay._contact_request_container.isVisible():
                raise AssertionError('Relay did not open Contact Requests')
            self.finish_command()

        self.wait('profile tab appears on Relay', lambda: tabs.profile_index(address) >= 0, select_profile)

    def delete_relay_contact_request(self) -> None:
        """Confirm Delete on the visible card and verify the request is removed."""
        relay    = self.window.relay
        identity = (relay._backend.active_profile_address, self.expected_value)
        card     = relay._contact_request_cards_by_address.get(identity)
        if card is None or not card.isVisible():
            raise AssertionError('Relay did not show the contact request to delete')
        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
        popover = relay._contact_request_delete_handle.popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Delete Contact Request did not open')
        delete    = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Delete')
        destroyed = QSignalSpy(card.destroyed)
        QTest.mouseClick(delete, Qt.MouseButton.LeftButton)

        def check_removed() -> None:
            """Check that the confirmed deletion removed the card after Qt processed it."""
            if identity in relay._contact_request_cards_by_address or destroyed.count() != 1:
                raise AssertionError('Relay still showed the deleted contact request')
            self.finish_command()

        self.later(check_removed)

    def check_automatic_history(self) -> None:
        """Observe manual history UI or the automatic password prompt and loaded text."""
        tx = self.window.transmitter._conversation_page
        if not self.expected_enabled:
            if (self.expected_text in tx.message_view.toPlainText()
                    or not tx.conversation_pane.header.load_history_button.isEnabled()
                    or tx._action_authentication_popover is not None):
                raise AssertionError('History loaded automatically while the setting was disabled')
            self.finish_command()
            return

        def authenticate() -> None:
            """Authenticate automatic history access and wait for both transcripts."""
            self.authenticate_history_action()
            self.wait('saved history loaded automatically on both endpoints',
                      lambda: self.expected_text in tx.message_view.toPlainText()
                      and self.expected_text in self.window.receiver._conversation_page
                      ._messages.toPlainText(), self.finish_command)

        self.wait('automatic history access requests the master password',
                  lambda: tx._action_authentication_popover is not None
                  and tx._action_authentication_popover.isVisible(), authenticate)

    def save_access_policy_batch(self) -> None:
        """All four relaxed policies must be reviewed in one protected Save."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was missing for access-policy save')
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        auth = dialog._settings_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Relaxing access policies did not require authentication')
        previews = {(change.name, change.previous, change.new) for change in auth.changes}
        expected_names = {'Clear packet history *', 'Change nickname *',
                          'Change group name *', 'Load/export/search chat history *'}
        if previews != {(name, 'On', 'Off') for name in expected_names}:
            raise AssertionError(f'Unexpected access-policy batch preview: {previews}')
        QTest.keyClicks(auth.password_input, self.password_old)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError(f'Access policies did not save: {dialog._status.text()}')
        self.finish_command()

    def _authorize_settings_operation(self, owner, unchanged) -> None:
        """Require the selected policy and prove Cancel leaves an operation unapplied."""
        auth = owner._action_authentication_popover
        if not self.expected_enabled:
            if auth is not None:
                raise AssertionError('Disabled operation policy still asked for a password')
            return
        if auth is None or not auth.isVisible():
            raise AssertionError('Enabled operation policy did not ask for a password')
        if not unchanged():
            raise AssertionError('Protected operation applied before authentication')
        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        if not unchanged():
            raise AssertionError('Cancel applied the protected operation')

    def check_contact_name_policy(self) -> None:
        """Change a real contact nickname and wait for both endpoint headers."""
        tx = self.window.transmitter._conversation_page
        self._click_settings_recipient(self.peer_address)
        previous = tx.contacts_by_address[self.peer_address].nick

        popover = self.open_history_settings()
        popover._nick.selectAll()
        QTest.keyClicks(popover._nick, self.expected_nick)
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        self._authorize_settings_operation(tx, lambda: tx.contacts_by_address[self.peer_address].nick == previous)
        if self.expected_enabled:
            if tx.active_contact_settings_card is not popover or not popover.isVisible():
                raise AssertionError('Canceling authentication closed the contact settings draft')
            QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
            self.authenticate_history_action()
        self.wait('contact nickname policy applied on both endpoints', self.nick_visible, self.finish_command)

    def check_group_name_policy(self) -> None:
        """Change the group name and wait for Receiver to show it."""
        tx = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Alice, 'group')['id']
        self._click_settings_recipient(tx.group_selector(group_id))
        previous = tx.groups_by_id[group_id].name
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx._group_details_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Group details did not open for name-policy check')
        popover._name.selectAll()
        QTest.keyClicks(popover._name, self.expected_nick)
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        self._authorize_settings_operation(tx, lambda: tx.groups_by_id[group_id].name == previous)
        if self.expected_enabled:
            QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
            self.authenticate_history_action()

        def names_match() -> bool:
            """Check that Source and Receiver both show the new group name."""
            entries = self.window.receiver._conversation_page._conversation_state.conversations_by_uid.values()
            return (tx.groups_by_id[group_id].name == self.expected_nick
                    and tx.conversation_title.text() == self.expected_nick
                    and any(entry.kind == 'group' and entry.identifier == group_id
                            and entry.name == self.expected_nick for entry in entries))

        self.wait('group name policy applied on both endpoints', names_match, self.finish_command)

    def check_packet_history_policy(self) -> None:
        """Cancel Clear Histories and optionally retry to clear real packet records."""
        shell = self.window.transmitter
        tx    = shell._conversation_page
        QTest.mouseClick(tx._info_button, Qt.MouseButton.LeftButton)
        page         = shell._packet_tracking_page
        clear_button = page.clear_histories_button
        if shell._stack.currentWidget() is not page:
            raise AssertionError('Packet page did not open through the header')
        if clear_button is None or not clear_button.isVisible():
            raise AssertionError('The packet page did not show Clear Histories')

        pages = (page, self.window.receiver._packet_tracking_page, self.window.relay._packet_tracking_page)

        def message_packet_ids() -> list[set[int]]:
            """Read numbered message rows from each program's live packet history."""
            histories = []
            for history in pages:
                packets: set[int] = set()
                for row in self._settings_packet_rows(history):
                    packet_id = row.packet_id
                    if row.packet_type == 'Message' and packet_id is not None:
                        packets.add(packet_id)
                histories.append(packets)
            return histories

        clear  = self.expected_method == 'clear'
        before = message_packet_ids() if clear else []
        if clear and (not all(history.has_live_events() for history in pages) or not all(before)):
            raise AssertionError('Clear Histories requires live message records on all three programs')

        def history_is_preserved() -> bool:
            """Keep all prior message packet rows through a rejected or canceled clear."""
            return all(saved <= current for saved, current in zip(before, message_packet_ids(), strict=True))

        QTest.mouseClick(clear_button, Qt.MouseButton.LeftButton)
        auth         = shell._action_authentication_popover
        confirmation = page._clear_histories_popover.popover
        if self.expected_enabled:
            if auth is None or not auth.isVisible() or confirmation is not None:
                raise AssertionError('Protected packet deletion did not request only authentication')
            if clear:
                reject_action_password(shell, history_is_preserved,
                                       'Clear packet history and cached transfers on Receiver, Relay, and Transmitter.')
            else:
                QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        else:
            if auth is not None or confirmation is None or not confirmation.isVisible():
                raise AssertionError('Unprotected packet deletion did not show normal confirmation')
            cancel = next(button for button in confirmation.findChildren(QPushButton) if button.text() == 'Cancel')
            QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)

        def close_history() -> None:
            """Return from packet history to the conversation."""
            close = next(button for button in page.findChildren(QPushButton) if button.text() == 'Close')
            QTest.mouseClick(close, Qt.MouseButton.LeftButton)
            if shell._stack.currentWidget() is not tx:
                raise AssertionError('Packet page did not return to the conversation')
            self.finish_command()

        if not clear:
            close_history()
            return
        # Let asynchronous clear events reach all three packet pages before retrying.
        QTest.qWait(500)
        if not history_is_preserved():
            raise AssertionError('A rejected or canceled request removed packet history')
        QTest.mouseClick(clear_button, Qt.MouseButton.LeftButton)
        if self.expected_enabled:
            auth = shell._action_authentication_popover
            if auth is None or not auth.isVisible():
                raise AssertionError('Clear Histories did not ask for the password again')
            QTest.keyClicks(auth.password_input, self.password_old)
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        else:
            confirmation = page._clear_histories_popover.popover
            if confirmation is None or not confirmation.isVisible():
                raise AssertionError('Clear Histories did not ask for confirmation again')
            delete = next(button for button in confirmation.findChildren(QPushButton) if button.text() == 'Delete')
            QTest.mouseClick(delete, Qt.MouseButton.LeftButton)

        self.wait('prior message packet rows cleared from Transmitter, Receiver, and Relay',
                  lambda: all(saved.isdisjoint(current)
                              for saved, current in zip(before, message_packet_ids(), strict=True)),
                  close_history)

    def check_log_access_policy(self) -> None:
        """Manual history loading obeys the saved password policy on both endpoints."""
        tx = self.window.transmitter._conversation_page
        tx.conversation_pane.header.conversation_menu_button.click()
        button = tx.conversation_pane.header.load_history_button
        if not button.isVisible() or self.expected_text in tx.message_view.toPlainText():
            raise AssertionError('History was not reset before the access-policy check')
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.submit_history_calendar()
        self._authorize_settings_operation(tx, lambda: self.expected_text not in tx.message_view.toPlainText())
        if self.expected_enabled:
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            self.submit_history_calendar()
            self.authenticate_history_action()
        self.wait('manual history access policy loads both transcripts',
                  lambda: self.expected_text in tx.message_view.toPlainText()
                  and self.expected_text in self.window.receiver._conversation_page._messages.toPlainText(),
                  self.finish_command)

    def edit_numeric_setting(self) -> None:
        """Type into the real numeric editor or choose a supported serial rate."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was missing for numeric editing')
        setting, control = dialog._controls[self.expected_setting]
        dialog._scroll.ensureWidgetVisible(control)
        if isinstance(control, QComboBox) and setting.kind in ('int', 'file_reception'):
            index = control.findData(int(self.expected_value))
            if index < 0:
                raise AssertionError(f'Requested {self.expected_setting} value was not offered')
            control.setFocus()
            QTest.keyClick(control, Qt.Key.Key_Home)
            for _ in range(index):
                QTest.keyClick(control, Qt.Key.Key_Down)
            actual = control.currentData()
        elif isinstance(control, QLineEdit) and setting.kind == 'int':
            control.setFocus()
            control.selectAll()
            QTest.keyClicks(control, str(self.expected_value))
            QTest.keyClick(control, Qt.Key.Key_Tab)
            actual = int(control.text())
        elif isinstance(control, (QSpinBox, QDoubleSpinBox)):
            control.setFocus()
            control.selectAll()
            if isinstance(control, QDoubleSpinBox):
                text = control.textFromValue(float(self.expected_value))
                commit_input_method_text(control.lineEdit(), text)
            else:
                QTest.keyClicks(control, str(self.expected_value))
            QTest.keyClick(control, Qt.Key.Key_Tab)
            actual = control.value()
        else:
            raise AssertionError(f'{self.expected_setting} is not a numeric editor')
        if actual != self.expected_value:
            raise AssertionError(f'{self.expected_setting} editor displayed {actual}')
        self.finish_command()

    def check_numeric_setting(self) -> None:
        """Compare the displayed numeric setting with its expected saved value."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was missing for numeric inspection')
        _, control = dialog._controls[self.expected_setting]
        if isinstance(control, QComboBox):
            actual = control.currentData()
        elif isinstance(control, QLineEdit):
            actual = int(control.text())
        else:
            actual = control.value()
        if actual != self.expected_value:
            raise AssertionError(f'{self.expected_setting} displayed {actual}, expected {self.expected_value}')
        self.finish_command()

    def reject_invalid_padding(self) -> None:
        """Reject an in-range value that violates database padding without changing storage."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        previous = int(tx.backend.settings.max_number_of_contacts)
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        auth = dialog._settings_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Padding change bypassed authentication')
        QTest.keyClicks(auth.password_input, self.password_old)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if (tx._settings_dialog is not dialog or not dialog.isVisible()
                or f'positive multiples of {DatabaseLiterals.DB_PADDING_MULTIPLIER}.' not in dialog._status.text()
                or int(tx.backend.settings.max_number_of_contacts) != previous):
            raise AssertionError('Invalid padding was accepted or did not show its validation error')
        self.finish_command()

    def check_setting_owner(self) -> None:
        """Check the new setting on Receiver or in both saved Gateway files."""
        tx = self.window.transmitter._conversation_page.backend
        rx = self.window.receiver._conversation_page._backend
        if self.expected_target == 'receiver':
            self.wait(f'{self.expected_setting} reaches Receiver',
                      lambda: getattr(rx.settings, self.expected_setting) == self.expected_value,
                      self.finish_command)
        elif self.expected_target == 'gateway':
            def stored() -> bool:
                """Check the Transmitter value and both persisted Gateway settings."""
                # Receiver's output process owns this write; its GUI keeps the launch-time Gateway.
                return (getattr(tx.gateway.settings, self.expected_setting) == self.expected_value
                        and all(json.loads(Path(backend.gateway.settings.file_name).read_text())
                                [self.expected_setting] == self.expected_value for backend in (tx, rx)))

            self.wait(f'{self.expected_setting} stored by both Gateways', stored, self.finish_command)
        else:
            raise AssertionError(f'Unknown setting owner: {self.expected_target}')

    def check_relay_transfer_settings(self) -> None:
        """Check Relay's effective resend tracking and automatic replay settings."""
        backend = self.window.relay.backend
        if backend is None:
            raise AssertionError('The Relay backend was missing during transfer settings checks')
        if self.window.transmitter._conversation_page.traffic_masking_enabled():
            raise AssertionError('Normal-mode settings checks ran with traffic masking enabled')

        expected = {'Resend tracking': 'Enabled', 'Relay autoreplay count': '3'}
        self.wait('resend tracking and automatic replay policies reach Relay',
                  lambda: dict(backend.relay_setting_lines()).items() >= expected.items(), self.finish_command)

    @staticmethod
    def _settings_packet_rows(page: PacketTrackingPage) -> list[PacketTrackingRow]:
        """Read the displayed packet rows across the program's packet tables."""
        rows: list[PacketTrackingRow] = []
        for table in page._tables:
            for index in range(table._model.rowCount()):
                row = table._model.row_at(index)
                if row is not None:
                    rows.append(row)
        return rows

    def record_replay_packets(self) -> None:
        """Record existing packet IDs before testing a new message's replay count."""
        self.settings_packet_ids = {row.packet_id for row in self._settings_packet_rows(
            self.window.transmitter._packet_tracking_page)}
        self.finish_command()

    def check_replay_packets(self) -> None:
        """A newly sent real message must show the selected redundancy count."""
        page = self.window.transmitter._packet_tracking_page
        self.wait('new message packet sent with configured automatic replay count',
                  lambda: any(row.packet_id not in self.settings_packet_ids
                              and row.packet_type == 'Message' and row.status == 'Sent'
                              and row.progress == f'{self.expected_value}/{self.expected_value}'
                              for row in self._settings_packet_rows(page)), self.finish_command)

    def send_limit_file(self) -> None:
        """Send a compressible two-megabyte file through the normal attachment picker."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Wrong contact selected for size-limit file')
        path = Path.cwd() / self.expected_file_name
        path.write_bytes(LIMIT_FILE_BYTES)
        QTest.mouseClick(tx.file_button, Qt.MouseButton.LeftButton)
        # Reuse the existing picker and outgoing-row checks without changing their payload fixture.
        self.wait('size-limit file picker',
                  lambda: any(isinstance(widget, QFileDialog) and widget.isVisible()
                              for widget in QApplication.topLevelWidgets()),
                  lambda: self.choose_file(path))

    def check_limit_file(self) -> None:
        """Require a completed rejected transfer or exact saved bytes and a file link."""
        state = self.window.receiver._conversation_page._conversation_state
        absent_until = time.monotonic() + 1.5

        def observed() -> bool:
            """Check rejection or exact saved bytes under the decompression limit."""
            matches = [message for messages in state.live_messages_by_uid.values() for message in messages
                       if message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)]
            stored = list(Path.cwd().rglob(f'{self.expected_file_name}.*'))
            if not self.expected_enabled:
                if matches or stored:
                    raise AssertionError('Receiver saved a file larger than its decompression limit')
                return (self.saw_file_progress
                        and any(transfer.uid == self.contact_uid() and transfer.percent >= 1.0
                                for transfer in state.multicast_file_receptions.values())
                        and time.monotonic() >= absent_until)
            if not matches:
                return False
            if len(matches) != 1 or len(stored) != 1:
                raise AssertionError('Receiver duplicated the size-limit file')
            message = matches[0]
            return (message.file_path is not None and Path(message.file_path).read_bytes() == LIMIT_FILE_BYTES
                    and message in state.live_messages_by_uid.get(self.contact_uid(), [])
                    and RECEIVED_FILE_LINK_PREFIX in (state.rendered_transcript_html or ''))

        self.wait('Receiver enforces decompressed file size', observed,
                  self.finish_command if self.expected_enabled else self.finish_file_check)

    def capture_settings_snapshot(self) -> None:
        """Record owner values alongside the live UI and stored-file samples they control."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        relay = self.window.relay
        state = rx._conversation_state
        accepted = [message for message in state.live_messages_by_uid.get(self.contact_uid(), [])
                    if message.file_name and is_stored_file_name(message.file_name, 'settings-limit-accepted.bin')]
        if len(accepted) != 1 or accepted[0].file_path is None:
            raise AssertionError('Accepted decompression-limit file was missing from the snapshot')
        file_data = Path(accepted[0].file_path).read_bytes()
        if file_data != LIMIT_FILE_BYTES:
            raise AssertionError('Snapshot file bytes did not match the accepted payload')
        requester = OnionPublicKeyContact(Ed25519PrivateKey.from_private_bytes(b'\x42' * 32)
                                          .public_key()).onion_address
        contrast = int(tx.backend.settings.message_text_contrast)
        color = grayscale_contrast_color(contrast, MESSAGE_TEXT_BACKGROUND_GRAY)
        gateways = {'transmitter': tx.backend.gateway.settings, 'receiver': rx._backend.gateway.settings}
        snapshot = {
            'identity': {
                'own_address': self.own_address,
                'peer_address': self.peer_address,
                'profiles': [profile.profile_pub_key for profile in tx.backend.list_profiles()],
                'group_id': self.required_record(User.Alice, 'group')['id'],
                'local_key_sha256': self.initial_key_digest,
            },
            'settings': {setting.key: setting.value for setting in tx.backend.list_system_settings()}
                        | {'traffic_masking': bool(tx.backend.settings.traffic_masking)},
            'owners': {
                'shared': {
                    'values': {'transmitter_contrast': contrast,
                               'receiver_contrast': int(rx._backend.settings.message_text_contrast)},
                    'sample': {'composer_color_applied': f'color: {color};' in tx.message_input.styleSheet(),
                               'transmitter_text_color_applied': f'color: {color};' in tx._messages.styleSheet(),
                               'receiver_text_color_applied': f'color: {color};' in rx._messages.styleSheet()},
                },
                'receiver': {
                    'values': {'max_decompress_size_mb': int(rx._backend.settings.max_decompress_size_mb)},
                    'sample': {'file_name': accepted[0].file_name, 'file_path': accepted[0].file_path,
                               'file_size': len(file_data), 'file_sha256': hashlib.sha256(file_data).hexdigest(),
                               'file_link_visible': RECEIVED_FILE_LINK_PREFIX in (state.rendered_transcript_html or '')},
                },
                'relay': {
                    'values': dict(relay._backend.relay_setting_lines()),
                    'sample': {'requester': requester,
                               'request_card_present': (self.own_address, requester)
                               in relay._contact_request_cards_by_address},
                },
                'transmitter': {
                    'values': {'double_space_action': str(tx.backend.settings.double_space_action)},
                    'sample': {'selected_address': tx.selected_address, 'composer_text': tx.message_input.toPlainText()},
                },
                'gateway': {
                    'values': {owner: {key: json.loads(Path(gateway.file_name).read_text())[key]
                                       for key in ('serial_baudrate', 'serial_error_correction')}
                               for owner, gateway in gateways.items()},
                    'sample': {f'{owner}_file_present': Path(gateway.file_name).is_file()
                               for owner, gateway in gateways.items()},
                },
            },
        }
        # The controller reads this only after the command result has been published.
        self.file(self.side, 'settings_snapshot').write_text(json.dumps(snapshot, indent=2))
        self.finish_command()

    def check_settings_restart_identity(self) -> None:
        """Check loaded profile/contact/local-key state rather than only old IPC records."""
        snapshot = json.loads((self.shared / 'settings.pre_restart.json').read_text())
        tx = self.window.transmitter._conversation_page.backend
        rx = self.window.receiver._conversation_page._backend
        profiles = tx.list_profiles()
        if len(profiles) != 1 or profiles[0].onion_address != snapshot['addresses'][self.side]:
            raise AssertionError('Restart registered a new profile or lost the original identity')
        peer = snapshot['addresses'][self.other]
        if peer not in self.window.transmitter._conversation_page.contacts_by_address:
            raise AssertionError('Restart lost the original peer contact')
        original = self.required_record(self.side, 'local_key_digest')
        expected_key = LKPKHash.from_local_key_protection_key(LocalKeyProtectionKey(b58decode(original['key'])))
        if any(not backend.local_key_db.has_keyset or backend.local_key_db.lkpk_hash != expected_key
               for backend in (tx, rx)):
            raise AssertionError('Restart replaced or lost the loaded local key')
        if self.side == User.Alice:
            identity = snapshot['identity']
            if ([profile.profile_pub_key for profile in profiles] != identity['profiles']
                    or identity['group_id'] not in self.window.transmitter._conversation_page.groups_by_id):
                raise AssertionError('Restart replaced the saved profile or group identifier')
        self.finish_command()

    def check_settings_snapshot_dialog(self) -> None:
        """Compare every displayed backend control and saved GUI preference with the snapshot."""
        saved = json.loads((self.shared / 'settings.pre_restart.json').read_text())['settings']
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings dialog was missing after restart')
        actual = {setting.key: setting.value for setting in tx.backend.list_system_settings()}
        actual['traffic_masking'] = bool(tx.backend.settings.traffic_masking)
        if actual != saved:
            raise AssertionError(f'Restarted settings differ: {[(key, saved[key], actual.get(key)) for key in saved if actual.get(key) != saved[key]]}')
        for key, (setting, control) in dialog._controls.items():
            if setting.kind == 'bool':
                displayed = control.isChecked()
            elif isinstance(control, QComboBox):
                displayed = control.currentData()
            else:
                displayed = control.value()
            if displayed != saved[key]:
                raise AssertionError(f'Restarted Settings editor differs for {key}: {displayed}')
        self.finish_command()

    def check_settings_snapshot_owners(self) -> None:
        """Compare owner settings, request-card restoration, and saved bytes after login."""
        snapshot = json.loads((self.shared / 'settings.pre_restart.json').read_text())
        owners = snapshot['owners']
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        relay = self.window.relay
        file_sample = owners['receiver']['sample']
        file_path = Path(file_sample['file_path'])
        if (not file_path.is_file() or file_path.stat().st_size != file_sample['file_size']
                or hashlib.sha256(file_path.read_bytes()).hexdigest() != file_sample['file_sha256']):
            raise AssertionError('Restart lost or changed the accepted file')

        def owners_restored() -> bool:
            """Check restored owner settings and the Relay contact request card."""
            gateway_matches = all(
                all(getattr(backend.gateway.settings, key) == value
                    and json.loads(Path(backend.gateway.settings.file_name).read_text())[key] == value
                    for key, value in owners['gateway']['values'][owner].items())
                for owner, backend in (('transmitter', tx.backend), ('receiver', rx._backend)))
            return (int(rx._backend.settings.message_text_contrast) == owners['shared']['values']['receiver_contrast']
                    and int(rx._backend.settings.max_decompress_size_mb)
                    == owners['receiver']['values']['max_decompress_size_mb']
                    and bool(rx._backend.settings.log_file_masking) == snapshot['settings']['log_file_masking']
                    and dict(relay._backend.relay_setting_lines()) == owners['relay']['values']
                    and (snapshot['identity']['own_address'], owners['relay']['sample']['requester'])
                    in relay._contact_request_cards_by_address
                    and gateway_matches)

        self.wait('saved owner values and request card restored after restart', owners_restored, self.finish_command)

    def check_restored_transfer_policies(self) -> None:
        """Wait for default replay and logging settings before enabling masking."""
        tx = self.window.transmitter._conversation_page.backend
        rx = self.window.receiver._conversation_page._backend

        def restored() -> bool:
            """Check that all three programs show their expected transfer and access settings."""
            settings = tx.settings
            return (all(bool(getattr(settings, key)) for key in ('auth_clear_packet_history',
                    'auth_contact_nickname', 'auth_group_name', 'ask_password_for_log_access'))
                    and not settings.require_resends and not settings.log_file_masking
                    and int(settings.autoreplay_times) == 1
                    and not rx.settings.require_resends and not rx.settings.log_file_masking
                    and int(rx.settings.autoreplay_times) == 1
                    and dict(self.window.relay._backend.relay_setting_lines()).items() >= {
                        'Resend tracking': 'Disabled', 'Relay autoreplay count': '1',
                        'Relay idle autoreplay': 'Disabled'}.items())

        self.wait('ordinary replay and access policies restored', restored, self.finish_command)

    def check_settings_masking_state(self) -> None:
        """Wait for the requested traffic masking state on both local endpoints."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page._backend
        self.wait('traffic masking policy reaches both local endpoints',
                  lambda: tx.traffic_masking_enabled() == self.expected_enabled
                  and bool(rx.settings.traffic_masking) == self.expected_enabled, self.finish_command)

    def check_masked_settings_controls(self) -> None:
        """Try real input on representative blocked editors and inspect allowed controls."""
        tx = self.window.transmitter._conversation_page
        dialog = tx._settings_dialog
        if dialog is None or not tx.traffic_masking_enabled():
            raise AssertionError('Masked Settings was not open')
        for key in ('log_messages_by_default', 'require_resends', 'tm_static_delay', 'serial_baudrate'):
            _, control = dialog._controls[key]
            if control.isEnabled():
                raise AssertionError(f'{key} remained editable during masking')
            dialog._scroll.ensureWidgetVisible(control)
            if isinstance(control, QCheckBox):
                before = control.isChecked()
                QTest.mouseClick(control, Qt.MouseButton.LeftButton)
                after = control.isChecked()
            elif isinstance(control, QComboBox):
                before = control.currentData()
                QTest.keyClick(control, Qt.Key.Key_Down)
                after = control.currentData()
            else:
                before = control.value()
                QTest.keyClick(control, Qt.Key.Key_Up)
                after = control.value()
            if before != after:
                raise AssertionError(f'Disabled {key} accepted input')
        for key in ('message_text_contrast', 'auth_contact_nickname', 'ask_password_for_log_access',
                    'load_message_log_automatically', 'confirm_tm_files'):
            if not dialog._controls[key][1].isEnabled():
                raise AssertionError(f'Allowed {key} was blocked during masking')
        self.finish_command()

    def check_masked_file_bypass(self) -> None:
        """Verify that disabling masked-file confirmation bypasses its prompt."""
        tx = self.window.transmitter._conversation_page
        if (not tx.traffic_masking_enabled() or tx.backend.settings.confirm_tm_files
                or tx._traffic_masked_file_confirmation_popover is not None):
            raise AssertionError('Disabled masked-file confirmation did not bypass its prompt')
        self.finish_command()

    def open_settings_file_confirmation(self) -> None:
        """Choose an attachment while keeping the real confirmation pending."""
        tx = self.window.transmitter._conversation_page
        if not tx.traffic_masking_enabled() or not tx.backend.settings.confirm_tm_files:
            raise AssertionError('Masked-file confirmation policy was not enabled')
        path = Path.cwd() / self.expected_file_name
        path.write_bytes(FILE_BYTES)
        QTest.mouseClick(tx.file_button, Qt.MouseButton.LeftButton)

        def choose() -> None:
            """Select the attachment and wait for its masked-file confirmation."""
            dialogs = [widget for widget in QApplication.topLevelWidgets()
                       if isinstance(widget, QFileDialog) and widget.isVisible()]
            if len(dialogs) != 1:
                raise AssertionError('Expected one masked-file picker')
            picker = cast(QFileDialog, dialogs[0])
            select_file(picker, path)
            self.wait('masked-file confirmation appears',
                      lambda: tx._traffic_masked_file_confirmation_popover is not None
                      and tx._traffic_masked_file_confirmation_popover.isVisible(), self.finish_command)

        self.wait('masked-file picker appears',
                  lambda: any(isinstance(widget, QFileDialog) and widget.isVisible()
                              for widget in QApplication.topLevelWidgets()), choose)

    def act_settings_file_confirmation(self, expected_size: str) -> None:
        """Verify transfer estimates and queue or cancel the masked attachment."""
        tx = self.window.transmitter._conversation_page
        popover = tx._traffic_masked_file_confirmation_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Masked-file confirmation disappeared')
        packets = popover.packet_count_label.text().removeprefix('Packets: ').replace(',', '')
        estimate = popover.delivery_time_label.text().removeprefix('Estimated delivery time: ')
        if not packets.isdigit() or int(packets) < 1 or not estimate:
            raise AssertionError('Masked-file confirmation did not show packet/time estimates')
        if self.expected_enabled:
            QTest.mouseClick(popover.queue_button, Qt.MouseButton.LeftButton)
            self.wait_for_outgoing_file(expected_size)
        else:
            QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
            if (tx._traffic_masked_file_confirmation_popover is not None
                    or any(row.file_name == self.expected_file_name for row in
                           tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []))):
                raise AssertionError('Cancel queued the masked file or left its prompt open')
            self.finish_command()

    def check_masked_file_received(self) -> None:
        """Verify actual saved masked-file bytes and its link on the selected contact."""
        state = self.window.receiver._conversation_page._conversation_state

        def received() -> bool:
            """Check the masked attachment's saved bytes and visible Receiver link."""
            matches = [message for message in state.live_messages_by_uid.get(self.contact_uid(), [])
                       if message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)
                       and not message.is_from_user]
            if not matches:
                return False
            if len(matches) != 1:
                raise AssertionError('Receiver duplicated the masked file')
            message = matches[0]
            if message.file_path is None or not Path(message.file_path).is_file():
                return False
            if Path(message.file_path).read_bytes() != FILE_BYTES:
                raise AssertionError('Masked-file bytes differ from the attachment')
            return (state.active_uid == self.contact_uid()
                    and RECEIVED_FILE_LINK_PREFIX in (state.rendered_transcript_html or ''))

        self.wait('masked file stored and linked by Receiver', received, self.finish_command)

    def check_double_space_lock(self) -> None:
        """Trigger the configured composer action, reject bad passwords, and unlock both endpoints."""
        tx = self.window.transmitter
        rx = self.window.receiver
        page = tx._conversation_page
        if page.backend.settings.double_space_action != 'lock' or page.selected_address != self.peer_address:
            raise AssertionError('Double-space lock was not configured for the selected contact')
        selected = page.selected_address
        receiver_uid = rx._conversation_page._conversation_state.active_uid
        page.message_input.clear()
        QTest.keyClicks(page.message_input, '  ')
        QTest.mouseClick(page.send_button, Qt.MouseButton.LeftButton)
        self.wait('double-space locks both endpoint login pages',
                  lambda: tx._stack.currentWidget() is tx._login_page
                  and rx._stack.currentWidget() is rx._login_page,
                  lambda: self._check_wrong_unlock(selected, receiver_uid))

    def check_double_space_exit(self) -> None:
        """Trigger real exit; the worker reports closure only after the event loop ends."""
        page = self.window.transmitter._conversation_page
        if page.backend.settings.double_space_action != 'exit' or page.selected_address != self.peer_address:
            raise AssertionError('Double-space exit was not configured for the selected contact')
        self.settings_exit_processes = [process for program in
                                       (self.window.transmitter, self.window.receiver, self.window.relay)
                                       for process in program.backend.process_list]
        self.settings_exit_id = self.pending_id
        self.done = True
        page.message_input.clear()
        QTest.keyClicks(page.message_input, '  ')
        QTest.mouseClick(page.send_button, Qt.MouseButton.LeftButton)
        if page.status_text != 'Exit queued':
            raise AssertionError('Double-space did not queue the application exit')
