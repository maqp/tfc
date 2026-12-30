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

from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import QPoint, QPointF, Qt, QTime
from PySide6.QtGui import QWheelEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDateTimeEdit, QDialogButtonBox, QPushButton, QTimeEdit

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.profile import ProfileScheduleRow, disabled_weekly_schedule
from src.gui.transmitter.profile_settings_dialog import ProfileSettingsDialog, TimezoneComboBox
from tests.end_to_end.common.e2e_settings import GUI_RENDER_TIMEOUT_SECONDS
from tests.end_to_end.common.gui_input import check_action_password, focus_widget
from tests.end_to_end.common.statics import User
from tests.end_to_end.key_exchanges.key_steps import KeySteps


HELSINKI = 'UTC+02:00 — Helsinki (EET/EEST)'
LONDON   = 'UTC+00:00 — London (GMT/BST)'

OVERNIGHT_SCHEDULE = (ProfileScheduleRow(True, 23 * 60, 60),   # Monday
                      ProfileScheduleRow(),
                      ProfileScheduleRow(True, 8 * 60, 8 * 60),  # Wednesday
                      *disabled_weekly_schedule()[3:])


# noinspection PyProtectedMember
class PresenceSteps(KeySteps):
    """Drive profile policy and reconnect controls through their visible widgets."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.expected_profile = ''
        self.expected_online = False

    def presence_profile(self) -> ProfileDisplay:
        """Resolve the requested local profile without changing selection."""
        if self.expected_profile == 'migrated':
            return self.profile('Migrated')
        profile_id = self.private_profile_id if self.expected_profile == 'private' else self.main_profile_id
        profiles: list[ProfileDisplay] = self.window.transmitter._conversation_page.backend.list_profiles()
        return next(profile for profile in profiles if profile.profile_pub_key == profile_id)

    def profile_state_visible(self) -> bool:
        """Require Transmitter and Relay to agree on the selected profile state."""
        profile = self.presence_profile()
        relay_rows = [row for row in self.window.relay._backend.profiles
                      if row.address == profile.onion_address]
        return (profile.desired_online == self.expected_online
                and len(relay_rows) == 1 and relay_rows[0].online == self.expected_online)

    def set_profile_online(self) -> None:
        """Use the online or offline button in the Transmitter profile menu."""
        tx      = self.window.transmitter._conversation_page
        profile = self.presence_profile()
        label   = 'Bring Profile Online' if self.expected_online else 'Take Profile Offline'

        def choose_profile_state() -> None:
            """Choose the requested state from the profile's context menu."""
            menu = self.open_profile_menu(profile.profile_pub_key)
            buttons = [button for button in menu.findChildren(QPushButton) if button.text() == label]
            if len(buttons) != 1 or not buttons[0].isEnabled():
                raise AssertionError(f'{label} was unavailable')
            QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)

        if self.expected_method == 'check_password_policy':
            relay  = self.window.relay._backend
            active = tx.backend.onion_service.profiles.active_profile_pub_key

            def profile_state_is_pending() -> bool:
                """Keep the selected profile and its previous state on Transmitter and Relay."""
                return (self.presence_profile() == profile
                        and tx.backend.onion_service.profiles.active_profile_pub_key == active
                        and any(row.address == profile.onion_address and row.online == profile.desired_online
                                for row in relay.profiles))

            state = 'online' if self.expected_online else 'offline'
            check_action_password(tx, choose_profile_state, profile_state_is_pending,
                                  self.authenticate_history_action, self.expected_enabled is True,
                                  f'Bring profile {profile.name} {state}.')
        else:
            choose_profile_state()
            if tx.backend.settings.auth_profile_online:
                self.authenticate_history_action()
        self.wait('profile state in Transmitter and Relay', self.profile_state_visible,
                  self.check_profile_menu_reversed)

    def check_profile_menu_reversed(self) -> None:
        """Require the context menu to offer only the action opposite the saved state."""
        menu = self.open_profile_menu(self.presence_profile().profile_pub_key)
        actions = [button.text() for button in menu.findChildren(QPushButton)
                   if button.text() in ('Bring Profile Online', 'Take Profile Offline')]
        expected = 'Take Profile Offline' if self.expected_online else 'Bring Profile Online'
        if actions != [expected]:
            raise AssertionError(f'Profile menu offered {actions!r} after state changed')
        menu.close()
        self.finish_command()

    def check_peer_presence(self) -> None:
        """Wait for the remote Receiver to reflect this contact's reachability."""
        self.wait('remote Receiver contact presence',
                  lambda: self.peer_online(self.peer_address) == self.expected_online,
                  self.finish_command)

    def reconnect_relay(self) -> None:
        """Press the real Relay Reconnect All control after route loss."""
        relay = self.window.relay
        if relay._onion_status_dialog is None:
            relay._open_onion_status_dialog()
        dialog = relay._onion_status_dialog
        if dialog is None or not dialog._reconnect_button.isEnabled():
            raise AssertionError('Relay Reconnect control was unavailable')
        if dialog._reconnect_button.text() != 'Reconnect All':
            raise AssertionError('Reconnect did not disclose its two-profile scope')
        QTest.mouseClick(dialog._reconnect_button, Qt.MouseButton.LeftButton)
        self.finish_command()

    def open_schedule_editor(self) -> ProfileSettingsDialog:
        """Open the modeless Profile Settings window from the profile menu."""
        tx      = self.window.transmitter._conversation_page
        menu    = self.open_profile_menu(self.presence_profile().profile_pub_key)
        action  = next(action for action in menu.actions() if action.text() == 'Profile Settings')
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())

        dialog: O[ProfileSettingsDialog] = tx._profile_settings_dialog
        if dialog is None or not dialog.isVisible() or dialog.isModal():
            raise AssertionError('Profile Settings did not open as a modeless window')
        if not QTest.qWaitForWindowExposed(dialog, GUI_RENDER_TIMEOUT_SECONDS * 1000):
            raise AssertionError('Profile Settings was not ready for input')
        QApplication.setActiveWindow(dialog)
        return dialog

    @staticmethod
    def choose_schedule_timezone(selector: TimezoneComboBox, label: str) -> None:
        """Click the requested Time-zone entry in the popup list."""
        row   = selector.findText(label)
        field = selector.lineEdit()
        if row < 0 or field is None:
            raise AssertionError(f'Time-zone did not offer {label!r}')
        focus_widget(field)
        QTest.mouseClick(field, Qt.MouseButton.LeftButton)
        view = selector.view()
        if not view.isVisible():
            raise AssertionError('Clicking Time-zone did not open the list')
        index = selector.model().index(row, 0)
        view.scrollTo(index)
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualRect(index).center())
        if selector.currentText() != label or view.isVisible():
            raise AssertionError(f'Time-zone did not select {label!r}')

    @staticmethod
    def enter_schedule_time(edit: QTimeEdit, minute: int) -> None:
        """Type the hour and minute into the time control."""
        time = QTime(minute // 60, minute % 60)
        QTest.mouseClick(edit.lineEdit(), Qt.MouseButton.LeftButton)
        edit.setSelectedSection(QDateTimeEdit.Section.HourSection)
        QTest.keyClicks(edit, f'{time.hour():02d}')
        edit.setSelectedSection(QDateTimeEdit.Section.MinuteSection)
        QTest.keyClicks(edit, f'{time.minute():02d}')
        QTest.keyClick(edit, Qt.Key.Key_Tab)
        if edit.time() != time:
            raise AssertionError(f'The time control did not accept {time.toString("HH:mm")}')

    @staticmethod
    def close_schedule_editor(dialog: ProfileSettingsDialog, action: QDialogButtonBox.StandardButton) -> None:
        """Click Save or Cancel and require the editor to close."""
        buttons = dialog.findChild(QDialogButtonBox)
        button  = buttons.button(action) if buttons is not None else None
        if button is None or not button.isVisible():
            raise AssertionError(f'Profile Settings did not show {action.name}')
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        if dialog.isVisible():
            raise AssertionError(f'{action.name} did not close Profile Settings')

    def set_overnight_schedule(self) -> None:
        """Save the Helsinki schedule or disable its hours through Profile Settings."""
        tx      = self.window.transmitter._conversation_page
        before  = self.presence_profile()
        rows    = OVERNIGHT_SCHEDULE if self.expected_enabled else disabled_weekly_schedule()

        def save_schedule() -> None:
            """Enter a fresh draft and request Save through the window."""
            dialog = self.open_schedule_editor()
            self.choose_schedule_timezone(dialog.timezone_name, HELSINKI)
            for (enabled, start, stop), row in zip(dialog._schedule_rows, rows, strict=True):
                if enabled.isChecked() != row.enabled:
                    QTest.mouseClick(enabled, Qt.MouseButton.LeftButton)
                for edit, minute in ((start, row.start_minute), (stop, row.stop_minute)):
                    if edit.time() != QTime(minute // 60, minute % 60):
                        self.enter_schedule_time(edit, minute)
            if dialog.schedule != rows:
                raise AssertionError('Profile Settings did not show the requested schedule')
            self.close_schedule_editor(dialog, QDialogButtonBox.StandardButton.Save)

        def schedule_is_pending() -> bool:
            """Keep the saved hours and time zone until the master password is accepted."""
            current = self.presence_profile()
            return (current.schedule, current.timezone_name) == (before.schedule, before.timezone_name)

        if self.expected_enabled:
            check_action_password(tx, save_schedule, schedule_is_pending, self.authenticate_history_action,
                                  True, f'Save changes to profile settings for {before.name}.')
        else:
            save_schedule()
            self.authenticate_history_action()

        profile = self.presence_profile()
        if (profile.schedule, profile.timezone_name) != (rows, 'Europe/Helsinki'):
            raise AssertionError('Save did not apply the Helsinki schedule')
        self.finish_command()

    def cancel_schedule_edits_after_restart(self) -> None:
        """Check the reopened schedule, scroll over its times, and discard a different draft."""
        dialog = self.open_schedule_editor()
        if dialog.schedule != OVERNIGHT_SCHEDULE or dialog.timezone_name.currentText() != HELSINKI:
            raise AssertionError('Profile Settings did not reopen with the saved Helsinki hours')

        monday, start, stop = dialog._schedule_rows[0]
        for edit in (start, stop):
            QTest.mouseClick(edit.lineEdit(), Qt.MouseButton.LeftButton)
            QApplication.processEvents()
            if not edit.hasFocus():
                raise AssertionError('Clicking a schedule time did not focus it')
            edit.setSelectedSection(QDateTimeEdit.Section.HourSection)

            time   = edit.time()
            center = edit.rect().center()
            wheel  = QWheelEvent(QPointF(center), QPointF(edit.mapToGlobal(center)), QPoint(), QPoint(0, -120),
                                 Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                                 Qt.ScrollPhase.NoScrollPhase, False)
            QApplication.sendEvent(edit, wheel)
            if edit.time() != time:
                raise AssertionError('Scrolling changed a focused schedule time')

        self.choose_schedule_timezone(dialog.timezone_name, LONDON)
        QTest.mouseClick(monday, Qt.MouseButton.LeftButton)
        self.enter_schedule_time(start, 12 * 60 + 30)
        if dialog.schedule[0].enabled or dialog.schedule[0].start_minute != 12 * 60 + 30:
            raise AssertionError('The draft did not differ from the saved Monday hours')
        self.close_schedule_editor(dialog, QDialogButtonBox.StandardButton.Cancel)

        dialog = self.open_schedule_editor()
        if dialog.schedule != OVERNIGHT_SCHEDULE or dialog.timezone_name.currentText() != HELSINKI:
            raise AssertionError('Cancel did not preserve the saved Helsinki hours')
        self.close_schedule_editor(dialog, QDialogButtonBox.StandardButton.Cancel)
        self.finish_command()
