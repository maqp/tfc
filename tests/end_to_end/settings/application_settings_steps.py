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

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QLabel, QLineEdit, QSpinBox

from src.common.statics import TFCSettingKey
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from src.gui.transmitter.settings.settings_dialog import SettingsDialog
from tests.end_to_end.settings.settings_cancel_steps import check_change_summary


if TYPE_CHECKING:
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


PASSWORD_SETTINGS = ('auth_copy_contact_address', 'auth_block_contact', 'auth_self_destruct_msg_timer')

LABELS = {
    'auto_lock_timeout'                   : 'Auto-lock timeout (seconds, 0 = off) *',
    'del_msg_on_request'                   : 'Respect message deletion requests by default *',
    'respect_whisper_msg_by_default'       : 'Respect whisper-message no-log by default *',
    'respect_self_destruct_msg_by_default' : 'Respect self-destructing messages by default *',
    'auth_copy_contact_address'           : "Copy contact's address *",
    'auth_block_contact'                   : 'Block contact *',
    'auth_self_destruct_msg_timer'         : 'Change self-destructing messages *',
    'dead_interface_notification_delay_s' : 'Interface warning interval (seconds)',
    'dead_interface_packet_thld'           : 'Interface failed-packet threshold',
}

BOUNDS = {
    'auto_lock_timeout'                   : (0, 604_800),
    'dead_interface_notification_delay_s' : (1, 604_800),
    'dead_interface_packet_thld'           : (1, 1_000_000),
}

DEFAULT_SETTINGS: dict[str, bool | int] = dict.fromkeys(LABELS, True)
DEFAULT_SETTINGS.update(auto_lock_timeout=0, dead_interface_notification_delay_s=600, dead_interface_packet_thld=10)

CHANGED_SETTINGS: dict[str, bool | int] = dict.fromkeys(LABELS, False)
CHANGED_SETTINGS.update(auto_lock_timeout=600, dead_interface_notification_delay_s=3, dead_interface_packet_thld=2)

SAVED_SETTINGS = {
    'defaults'      : DEFAULT_SETTINGS,
    'changed'       : CHANGED_SETTINGS,
    'password-only' : DEFAULT_SETTINGS | dict.fromkeys(PASSWORD_SETTINGS, False),
}


def change_summary() -> dict[str, tuple[str, str]]:
    """Describe the original and edited values displayed when discarding the batch."""
    summary: dict[str, tuple[str, str]] = {}
    for key, label in LABELS.items():
        before = DEFAULT_SETTINGS[key]
        after  = CHANGED_SETTINGS[key]
        summary[label] = ('On', 'Off') if isinstance(before, bool) else (str(before), str(after))
    return summary


# noinspection PyProtectedMember
def check_editors(dialog : SettingsDialog,
                  values : dict[str, bool | int],
                  *,
                  masked : bool,
                  ) -> None:
    """Check each visible row's own label, editor, saved value, and masking availability."""
    for key, expected in values.items():
        _, control = dialog._controls[key]
        row        = control.parentWidget()
        if row is None or LABELS[key] not in [label.text() for label in row.findChildren(QLabel) if label.isVisible()]:
            raise AssertionError(f'Settings did not show {LABELS[key]!r} next to {key}')
        if control.isEnabled() != (not masked or key in PASSWORD_SETTINGS):
            raise AssertionError(f'{key} had the wrong availability for masking={masked}')
        actual: bool | int
        if isinstance(control, QCheckBox):
            actual = control.isChecked()
        elif isinstance(control, QSpinBox):
            if (control.minimum(), control.maximum()) != BOUNDS[key]:
                raise AssertionError(f'{key} offered the wrong numeric limits')
            actual = control.value()
        else:
            raise AssertionError(f'{key} had an unexpected settings editor')
        if actual != expected:
            raise AssertionError(f'{key} displayed {actual}, expected {expected}')


def saved_on_all_programs(window    : LocalTestMainWindow,
                          values    : dict[str, bool | int],
                          *,
                          restarted : bool,
                          ) -> bool:
    """Compare each stored setting and the warning policy in the live Gateways."""
    tx    = window.transmitter.backend
    rx    = window.receiver.backend
    relay = window.relay.backend
    if tx is None or rx is None or relay is None:
        raise AssertionError('Settings verification requires all three running programs')
    for key, expected in values.items():
        setting = TFCSettingKey(key)
        if tx.settings.get_setting_value(setting) != expected:
            raise AssertionError(f'Transmitter stored the wrong value for {key}')
        receiver_value = DEFAULT_SETTINGS[key] if key in PASSWORD_SETTINGS else expected
        if rx.settings.get_setting_value(setting) != receiver_value:
            return False
    for backend in (tx, rx, relay):
        # Relay's warning policy is session-only. The endpoints retain the saved values.
        warnings  = DEFAULT_SETTINGS if backend is relay and restarted else values
        interval  = backend.gateway.dead_interface_notification_delay_s.value
        threshold = backend.gateway.dead_interface_packet_thld.value
        if (interval != warnings['dead_interface_notification_delay_s']
                or threshold != warnings['dead_interface_packet_thld']):
            return False
    return True


# noinspection PyProtectedMember
def discard_settings(window : LocalTestMainWindow,
                     dialog : SettingsDialog,
                     method : str,
                     ) -> None:
    """Open the discard confirmation through the chosen GUI route and discard every edit."""
    tx = window.transmitter._conversation_page
    if method == 'escape':
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
    elif method == 'menu-close':
        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if not isinstance(menu, HamburgerMenu) or not menu.isVisible():
            raise AssertionError('The menu did not open to close Settings')
        QTest.mouseClick(menu.settings_item, Qt.MouseButton.LeftButton)
    else:
        QTest.mouseClick(dialog._cancel_button, Qt.MouseButton.LeftButton)
    popover = dialog._settings_cancel_popover
    if popover is None or not popover.isVisible():
        raise AssertionError(f'{method} did not ask whether to discard the edited settings')
    check_change_summary(popover, change_summary())
    QTest.mouseClick(popover.yes_button, Qt.MouseButton.LeftButton)
    if tx._settings_dialog is not None or dialog.isVisible():
        raise AssertionError(f'Discarding the changes after {method} did not close Settings')


# noinspection PyProtectedMember
def reject_invalid_numbers(dialog: SettingsDialog) -> None:
    """Keep the last valid value when leaving a field after trying invalid input."""
    for key, (minimum, maximum) in BOUNDS.items():
        _, control = dialog._controls[key]
        if not isinstance(control, QSpinBox):
            raise AssertionError(f'{key} did not have its numeric editor')
        dialog._scroll.ensureWidgetVisible(control)
        editor = control.lineEdit()
        before = control.value()
        for invalid in (str(minimum - 1), str(maximum + 1), '12oops'):
            QApplication.clipboard().setText(invalid)
            editor.setFocus()
            editor.selectAll()
            QTest.keyClick(editor, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
            # Spin boxes may hold intermediate text until the editor loses focus.
            QTest.keyClick(editor, Qt.Key.Key_Tab)
            if control.value() != before or editor.text() != str(before):
                raise AssertionError(f'{key} accepted part or all of invalid input {invalid!r}')


# noinspection PyProtectedMember
def begin_save(dialog: SettingsDialog) -> None:
    """Check that Save requests a password and previews just the protected edits."""
    QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
    popover = dialog._settings_authentication_popover
    if popover is None or not popover.isVisible() or dialog._save_button.isEnabled():
        raise AssertionError('Saving the protected settings did not request authentication')
    summary  = change_summary()
    expected = {label: summary[label] for label in LABELS.values() if label.endswith(' *')}
    actual   = {change.name: (change.previous, change.new) for change in popover.changes}
    if actual != expected or len(popover.changes) != len(expected):
        raise AssertionError(f'The password prompt showed the wrong setting changes: {actual!r}')


# noinspection PyProtectedMember
def reject_batch(dialog: SettingsDialog, password: str) -> None:
    """Reject a correctly authenticated batch containing an invalid serial correction."""
    _, serial = dialog._controls['serial_error_correction']
    if not isinstance(serial, QLineEdit):
        raise AssertionError('Serial error correction did not have its whole-input editor')
    dialog._scroll.ensureWidgetVisible(serial)
    serial.selectAll()
    QTest.keyClicks(serial, '0')
    begin_save(dialog)
    popover = dialog._settings_authentication_popover
    if popover is None:
        raise AssertionError('Settings lost its authentication prompt')
    QTest.keyClicks(popover.password_input, password)
    QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
    if (not dialog.isVisible() or not dialog._status.isVisible() or 'between 1 and 127' not in dialog._status.text()
            or serial.text() != '0' or not dialog._save_button.isEnabled()):
        raise AssertionError('Settings did not reject and retain the out-of-range serial draft')
    check_editors(dialog, CHANGED_SETTINGS, masked=False)


# noinspection PyProtectedMember
def exercise_application_settings(journey: 'PreparedUsersJourney') -> None:
    """Run an application-settings step against the live programs."""
    window = journey.window
    method = journey.expected_method
    if method in ('owners', 'owners-after-restart'):
        values    = SAVED_SETTINGS[journey.expected_value]
        restarted = method == 'owners-after-restart'
        journey.wait(f'{journey.expected_value} settings on all three programs',
                      lambda: saved_on_all_programs(window, values, restarted=restarted), journey.finish_command)
        return

    dialog = window.transmitter._conversation_page._settings_dialog
    if dialog is None or not dialog.isVisible():
        raise AssertionError('Application Settings was not open')
    if method == 'inspect':
        check_editors(dialog, SAVED_SETTINGS[journey.expected_value], masked=journey.expected_enabled)
    elif method in ('cancel', 'escape', 'menu-close'):
        discard_settings(window, dialog, method)
    elif method == 'save-prompt':
        begin_save(dialog)
    elif method == 'reject-numbers':
        reject_invalid_numbers(dialog)
    elif method == 'reject-batch':
        reject_batch(dialog, journey.password_old)
    else:
        raise AssertionError(f'Unknown application settings step: {method}')
    journey.finish_command()
