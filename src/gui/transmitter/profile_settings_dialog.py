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

---

Weekly profile Onion Service policy editor for Relay execution.
"""

from typing import cast, Optional as O

from PySide6.QtCore import QEvent, QObject, Qt, QTime
from PySide6.QtGui import QIcon, QMouseEvent
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGridLayout,
    QLabel,
    QLineEdit,
    QTimeEdit,
    QVBoxLayout,
    QWidget,
)

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.profile import ProfileScheduleRow
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_INPUT_FIELD,
    BUTTON_CARD,
    CONTROL_BACKGROUND,
    LIGHT,
    POPOVER_BACKGROUND,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.qss import settings_time_input_qss
from src.gui.common.widgets.settings_inputs import NoWheelTimeEdit
from src.gui.transmitter.settings.settings_controls import SettingsToggleSwitch


WEEKDAYS = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Timezone Selector                             │
# └───────────────────────────────────────────────────────────────────────────┘

TIMEZONE_CHOICES: tuple[tuple[int, str, str], ...] = (
    (-11, 'Pago Pago (SST)',            'Pacific/Pago_Pago'),
    (-10, 'Honolulu (HST)',             'Pacific/Honolulu'),
    (-9,  'Juneau (AKST/AKDT)',         'America/Juneau'),
    (-8,  'Sacramento (PST/PDT)',       'America/Los_Angeles'),
    (-7,  'Denver (MST/MDT)',           'America/Denver'),
    (-6,  'Mexico City (CST)',          'America/Mexico_City'),
    (-5,  'Washington, D.C. (EST/EDT)', 'America/New_York'),
    (-4,  'Santo Domingo (AST)',        'America/Santo_Domingo'),
    (-3,  'Buenos Aires (ART)',         'America/Argentina/Buenos_Aires'),
    (-2,  'Grytviken',                  'Atlantic/South_Georgia'),
    (-1,  'Praia (CVT)',                'Atlantic/Cape_Verde'),
    (0,   'London (GMT/BST)',           'Europe/London'),
    (1,   'Paris (CET/CEST)',           'Europe/Paris'),
    (2,   'Helsinki (EET/EEST)',        'Europe/Helsinki'),
    (3,   'Moscow (MSK)',               'Europe/Moscow'),
    (4,   'Abu Dhabi (GST)',            'Asia/Dubai'),
    (5,   'Islamabad (PKT)',            'Asia/Karachi'),
    (6,   'Dhaka',                      'Asia/Dhaka'),
    (7,   'Bangkok (ICT)',              'Asia/Bangkok'),
    (8,   'Beijing (CST)',              'Asia/Shanghai'),
    (9,   'Tokyo (JST)',                'Asia/Tokyo'),
    (10,  'Canberra (AEST/AEDT)',       'Australia/Canberra'),
    (11,  'Honiara (SBT)',              'Pacific/Guadalcanal'),
    (12,  'Suva (FJT)',                 'Pacific/Fiji'),
)


class TimezoneComboBox(QComboBox):
    """Offer 24 standard-time offsets backed by DST-aware IANA zones."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 timezone_name : str,
                 parent        : O[QWidget] = None,
                 ) -> None:
        """Show the stored zone without silently substituting a menu choice."""
        super().__init__(parent)
        self._original_timezone = timezone_name
        self.setEditable(True)
        self.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        # Editable combo boxes always own a line edit; typing must not change policy.
        line_edit = cast(QLineEdit, self.lineEdit())
        line_edit.setReadOnly(True)
        line_edit.installEventFilter(self)
        self.setToolTip('Offsets are standard time. Cities observing daylight saving time adjust automatically.')

        for offset, city, zone in TIMEZONE_CHOICES:
            sign = '+' if offset >= 0 else '−'
            self.addItem(f'UTC{sign}{abs(offset):02d}:00 — {city}', zone)

        index = self.findData(timezone_name)
        if index >= 0:
            self.setCurrentIndex(index)
        else:
            # Show the stored custom zone without adding a 25th menu entry or
            # silently replacing its scheduling rules on an unrelated save.
            self.setCurrentIndex(-1)
            self.setEditText(f'Current: {timezone_name}')

        self.set_accent_color(ACCENT)

    def set_accent_color(self, accent_color: str) -> None:
        """Keep popup selection and hover colors in sync with Settings."""
        _, _, muted = accent_palette(accent_color)
        view = self.view()
        view.setStyleSheet(f'''
            QAbstractItemView {{
                selection-background-color: {muted};
                selection-color: {LIGHT};
            }}
            QAbstractItemView::item:selected,
            QAbstractItemView::item:hover {{
                background: {muted};
                color: {LIGHT};
            }}
        ''')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Open the list when the user clicks the read-only display area."""
        if watched is self.lineEdit() and isinstance(event, QMouseEvent):
            if event.button() == Qt.MouseButton.LeftButton:
                if event.type() == QEvent.Type.MouseButtonPress:
                    return True
                if event.type() == QEvent.Type.MouseButtonRelease:
                    self.showPopup()
                    return True
        return super().eventFilter(watched, event)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def timezone_name(self) -> str:
        """Return the chosen IANA zone, preserving a custom zone until changed."""
        zone = self.currentData()
        return str(zone) if zone is not None else self._original_timezone


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Profile Policy Dialog                             │
# └───────────────────────────────────────────────────────────────────────────┘

class ProfileSettingsDialog(QDialog):
    """Edit trusted profile metadata and Relay-executed schedule policy."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 profile      : ProfileDisplay,
                 parent       : O[QWidget] = None,
                 *,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Populate editable policy from one trusted profile snapshot."""
        super().__init__(parent, Qt.WindowType.Window)
        self.setWindowTitle(f'Profile Settings — {profile.name}')
        self.setModal(False)
        self.setObjectName('profileSettingsDialog')
        self.resize(660, 740)

        self.profile_name          : QLineEdit            = QLineEdit(profile.name, self)
        self.bring_online_on_login : SettingsToggleSwitch = SettingsToggleSwitch(accent_color)
        self.timezone_name         : TimezoneComboBox     = TimezoneComboBox(profile.timezone_name, self)

        self._schedule_rows : list[tuple[SettingsToggleSwitch, QTimeEdit, QTimeEdit]] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        profile_card = QWidget(self)
        profile_card.setProperty('role', 'settingsGroupCard')
        profile_layout = QVBoxLayout(profile_card)
        profile_layout.setContentsMargins(18, 18, 18, 18)
        profile_layout.addLayout(self._create_profile_form(profile))
        layout.addWidget(profile_card)
        layout.addWidget(self._create_schedule_grid(profile.schedule))
        layout.addWidget(self._create_actions())
        self.set_accent_color(accent_color)

    def set_accent_color(self, accent_color: str) -> None:
        """Match the profile cards, editors and toggles to Transmitter Settings."""
        accent, highlight, _ = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QDialog#profileSettingsDialog {{
                background: {POPOVER_BACKGROUND};
            }}
            QDialog#profileSettingsDialog QWidget[role="settingsGroupCard"] {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {CONTROL_BACKGROUND};
                border-radius: 8px;
            }}
            QDialog#profileSettingsDialog QLabel,
            QDialog#profileSettingsDialog QDialogButtonBox {{
                background: transparent;
            }}
            QDialog#profileSettingsDialog QLineEdit,
            QDialog#profileSettingsDialog QComboBox {{
                background: {BUTTON_CARD};
                border: 1px solid transparent;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 28px;
                padding: 4px 30px 4px 10px;
                selection-background-color: {accent};
                selection-color: {WHITE};
            }}
            QDialog#profileSettingsDialog QLineEdit:focus,
            QDialog#profileSettingsDialog QComboBox:focus {{
                border-color: {highlight};
            }}
            QDialog#profileSettingsDialog QComboBox QLineEdit {{
                background: transparent;
                border: 0;
                padding: 0;
                min-height: 0;
            }}
            QDialog#profileSettingsDialog QComboBox::drop-down {{
                background: {BUTTON_CARD};
                border: 0;
                border-top-right-radius: 6px;
                border-bottom-right-radius: 6px;
                width: 28px;
            }}
        ''' + settings_time_input_qss('QDialog#profileSettingsDialog', accent, highlight))
        self.timezone_name.set_accent_color(accent_color)
        self.bring_online_on_login.set_accent_color(accent_color)
        for enabled, _start, _stop in self._schedule_rows:
            enabled.set_accent_color(accent_color)

    def _create_profile_form(self, profile: ProfileDisplay) -> QFormLayout:
        """Create editable profile metadata and login policy controls."""
        form = QFormLayout()
        form.setVerticalSpacing(16)
        form.setHorizontalSpacing(20)

        self.profile_name.setPlaceholderText('Profile name')
        form.addRow('Profile name', self.profile_name)

        self.bring_online_on_login.setChecked(profile.bring_online_on_login)
        self.bring_online_on_login.setAccessibleName('Bring profile online upon login')
        form.addRow('Bring profile online upon login', self.bring_online_on_login)

        return form

    def _create_schedule_grid(self, schedule_rows: tuple[ProfileScheduleRow, ...]) -> QWidget:
        """Create the Monday-first weekly Onion Service schedule."""
        schedule_widget = QWidget(self)
        schedule_widget.setProperty('role', 'settingsGroupCard')
        card_layout = QVBoxLayout(schedule_widget)
        card_layout.setContentsMargins(18, 18, 18, 18)
        card_layout.setSpacing(14)

        heading = QLabel('Scheduling')
        heading.setObjectName('pageTitle')
        card_layout.addWidget(heading)
        card_layout.addWidget(self._create_schedule_note())

        timezone_form = QFormLayout()
        timezone_form.addRow('Time-zone', self.timezone_name)
        card_layout.addLayout(timezone_form)

        schedule_layout = QGridLayout()
        schedule_layout.setContentsMargins(0, 0, 0, 0)
        schedule_layout.setHorizontalSpacing(24)
        schedule_layout.setVerticalSpacing(12)
        schedule_layout.setColumnStretch(0, 1)
        card_layout.addLayout(schedule_layout)

        # Fixed headers keep each weekday's policy comparable across the row.
        for column, title in enumerate(('Day', 'Enabled', 'Start at', 'Stop at')):
            schedule_layout.addWidget(QLabel(title), 0, column)

        for row_index, (weekday, row) in enumerate(zip(WEEKDAYS, schedule_rows), start=1):
            enabled = SettingsToggleSwitch()
            enabled.setChecked(row.enabled)
            enabled.setAccessibleName(f'{weekday} schedule enabled')
            start = self._time_edit(row.start_minute)
            stop  = self._time_edit(row.stop_minute)

            schedule_layout.addWidget(QLabel(weekday), row_index, 0)
            schedule_layout.addWidget(enabled,         row_index, 1)
            schedule_layout.addWidget(start,           row_index, 2)
            schedule_layout.addWidget(stop,            row_index, 3)

            self._schedule_rows.append((enabled, start, stop))

        return schedule_widget

    @staticmethod
    def _create_schedule_note() -> QLabel:
        """Explain overnight and zero-length schedule behavior."""
        note = QLabel('Schedule allows you to set the hours when this profile is online. '
                      'Overnight ranges are supported. Equal start and stop times keep that day offline.')
        note.setWordWrap(True)
        note.setObjectName('mutedLabel')
        return note

    def _time_edit(self, minute: int) -> QTimeEdit:
        """Create a profile-owned editor for one minute-of-day value."""
        edit = NoWheelTimeEdit(self)
        edit.setDisplayFormat('HH:mm')
        edit.setTime(QTime(minute // 60, minute % 60))
        edit.setMinimumWidth(108)
        edit.lineEdit().setTextMargins(edit.fontMetrics().horizontalAdvance('0'), 0, 0, 0)
        return edit

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_actions(self) -> QDialogButtonBox:
        """Wire Save to the owner's accepted callback and Cancel to rejection."""
        buttons = QDialogButtonBox()
        for action in (QDialogButtonBox.StandardButton.Save, QDialogButtonBox.StandardButton.Cancel):
            button = buttons.addButton(action)
            button.setIcon(QIcon())
            button.setProperty('role', 'neutralAction')
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setMinimumWidth(86)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        return buttons

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _minute_of_day(edit: QTimeEdit) -> int:
        """Return a time editor's value as minutes after midnight."""
        time = edit.time()
        return int(time.hour()) * 60 + int(time.minute())

    @property
    def schedule(self) -> tuple[ProfileScheduleRow, ...]:
        """Return seven validated domain rows from Qt time controls."""
        return tuple(
            ProfileScheduleRow(enabled.isChecked(),
                               self._minute_of_day(start),
                               self._minute_of_day(stop))
            for enabled, start, stop in self._schedule_rows
        )
