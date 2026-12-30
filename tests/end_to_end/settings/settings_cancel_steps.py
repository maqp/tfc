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

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QCheckBox, QLabel, QLineEdit, QSpinBox

from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.transmitter.settings.settings_cancel_popover import SettingsCancelPopover
from src.gui.transmitter.settings.settings_dialog import SettingsDialog


EXPECTED_CHANGES = {
    'Auto-lock timeout (seconds, 0 = off) *': ('0', '600'),
    'Log messages by default *': ('Off', 'On'),
    'Respect message deletion requests by default *': ('On', 'Off'),
    'Double space... *': ('Deselects contact window', 'Does nothing'),
}


def check_saved_settings(window: LocalTestMainWindow, *, changed: bool) -> None:
    """Check the saved settings on both endpoints."""
    expected = (600, True, False) if changed else (0, False, True)
    for backend in (window.transmitter.backend, window.receiver.backend):
        if backend is None:
            raise AssertionError('Settings verification requires both authenticated endpoint backends')
        settings = backend.settings
        actual   = (int(settings.auto_lock_timeout), bool(settings.log_messages_by_default),
                    bool(settings.del_msg_on_request))
        if actual != expected:
            raise AssertionError(f'{settings.program_id}: expected settings {expected!r}, got {actual!r}')


def check_change_summary(popover  : SettingsCancelPopover,
                         expected : dict[str, tuple[str, str]],
                         ) -> None:
    """Read the actual plain-text labels, including previous and proposed values."""
    labels = popover.findChildren(QLabel)
    names  = [label.text() for label in labels if label.property('role') == 'settingName']
    before = [label.text() for label in labels if label.property('role') == 'previousValue']
    after  = [label.text() for label in labels if label.property('role') == 'newValue']
    actual = dict(zip(names, zip(before, after, strict=True), strict=True))
    if len(names) != len(expected) or actual != expected:
        raise AssertionError(f'Unsaved settings summary showed {actual!r}, expected {expected!r}')
    for label in labels:
        if label.property('role') in ('settingName', 'previousValue', 'newValue'):
            if label.textFormat() != Qt.TextFormat.PlainText:
                raise AssertionError('Unsaved settings summary interpreted draft text as markup')


# noinspection PyProtectedMember
def check_retained_draft(dialog: SettingsDialog) -> None:
    """Require both backend-setting edits and the display-only choice to remain editable."""
    for key, expected in (('log_messages_by_default', True), ('del_msg_on_request', False)):
        _, control = dialog._controls[key]
        if not isinstance(control, QCheckBox) or control.isChecked() != expected:
            raise AssertionError(f'Keeping the settings draft lost {key}')
    _, timeout = dialog._controls['auto_lock_timeout']
    if not isinstance(timeout, QSpinBox) or timeout.value() != 600:
        raise AssertionError('Keeping the settings draft lost the auto-lock timeout')
    if dialog._double_space_action.currentData() != 'nothing':
        raise AssertionError('Keeping the settings draft lost its composer behavior')
    if (dialog._settings_cancel_popover is not None or not dialog.isVisible()
            or not dialog._scroll.isEnabled() or not dialog._save_button.isEnabled()
            or not dialog._cancel_button.isEnabled()):
        raise AssertionError('Dismissing the confirmation did not restore the settings editors')


# noinspection PyProtectedMember
def exercise_settings_cancel(window: LocalTestMainWindow, method: str) -> None:
    """Use the visible discard confirmation without saving through backend shortcuts."""
    tx     = window.transmitter._conversation_page
    dialog = tx._settings_dialog
    if dialog is None or not dialog.isVisible():
        raise AssertionError('Unsaved settings coverage requires the open Settings dialog')
    if method in ('check-original', 'check-saved'):
        changed = method == 'check-saved'
        check_saved_settings(window, changed=changed)
        expected = 'nothing' if changed else 'deselect_contact'
        backend = tx.backend
        if backend is None:
            raise AssertionError('Composer settings lost their Transmitter backend')
        if (dialog._double_space_action.currentData() != expected
                or backend.settings.double_space_action != expected):
            raise AssertionError('Reopened settings displayed an unsaved composer behavior')
        return
    check_saved_settings(window, changed=False)
    if method in ('cancel', 'escape', 'unchanged', 'invalid'):
        if method == 'invalid':
            _, control = dialog._controls['serial_error_correction']
            if not isinstance(control, QLineEdit):
                raise AssertionError('Serial error correction did not provide a whole-input editor')
            dialog._scroll.ensureWidgetVisible(control)
            control.selectAll()
            QTest.keyClicks(control, '<invalid parity>')
        if method == 'escape':
            QTest.keyClick(dialog, Qt.Key.Key_Escape)
        else:
            QTest.mouseClick(dialog._cancel_button, Qt.MouseButton.LeftButton)
        if method == 'unchanged':
            if tx._settings_dialog is not None or dialog.isVisible():
                raise AssertionError('Unchanged settings asked to discard a nonexistent draft')
            return
        popover = dialog._settings_cancel_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Edited settings closed without asking whether to discard the draft')
        if dialog._scroll.isEnabled() or dialog._save_button.isEnabled() or dialog._cancel_button.isEnabled():
            raise AssertionError('Settings remained editable behind the discard confirmation')
        if method == 'invalid':
            if tx.backend is None:
                raise AssertionError('Settings lost their authenticated backend')
            previous = str(int(tx.backend.gateway.settings.serial_error_correction))
            check_change_summary(popover, {'Serial error correction': (previous, '<invalid parity>')})
        else:
            check_change_summary(popover, EXPECTED_CHANGES)
        return

    popover = dialog._settings_cancel_popover
    if popover is None or not popover.isVisible():
        raise AssertionError('The discard confirmation was not open')
    if method == 'discard':
        QTest.mouseClick(popover.yes_button, Qt.MouseButton.LeftButton)
        if tx._settings_dialog is not None or dialog.isVisible():
            raise AssertionError('Confirming discard left the edited Settings dialog open')
        return
    if method in ('keep', 'keep-invalid'):
        QTest.mouseClick(popover.no_button, Qt.MouseButton.LeftButton)
    elif method == 'dismiss-escape':
        QTest.keyClick(popover, Qt.Key.Key_Escape)
    elif method == 'dismiss-close':
        popover.close()
    else:
        raise AssertionError('Unknown unsaved settings confirmation action')
    if method == 'keep-invalid':
        _, control = dialog._controls['serial_error_correction']
        if not isinstance(control, QLineEdit) or control.text() != '<invalid parity>':
            raise AssertionError('Keeping the draft lost the complete invalid numeric edit')
        if dialog._settings_cancel_popover is not None or not dialog._save_button.isEnabled():
            raise AssertionError('Keeping invalid input did not restore editing')
    else:
        check_retained_draft(dialog)
