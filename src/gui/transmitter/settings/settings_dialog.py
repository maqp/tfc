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

from functools import partial
from typing import cast, Optional as O, TypeAlias

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QCloseEvent, QKeyEvent, QResizeEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from src.backend.transmitter.commands.management.manage_settings_system import SystemSettingDisplay
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import DatabaseLiterals, FileReceptionMode, PSK_MEMORY_COSTS, TFCSettingKey
from src.gui.common.settings.secondary_identifier_visibility import (
    PROFILE_ACCOUNT_VISIBILITY_OPTIONS,
    ProfileAddressVisibility,
    SECONDARY_IDENTIFIER_VISIBILITY_OPTIONS,
    SecondaryIdentifierVisibility,
)
from src.gui.common.theme.colors import (
    ACCESS_CONTROL_STRIPE_BACKGROUND,
    accent_palette,
    BG_INPUT_FIELD,
    CARD_OUTLINE,
    CONTROL_BACKGROUND,
    POPOVER_BACKGROUND,
    TEXT_CAUTION,
)
from src.gui.common.theme.qss import scrollbar_qss, settings_input_qss
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.popover import PopoverBase
from src.gui.common.widgets.settings_inputs import (
    DownwardScrollableComboBox,
    NoWheelComboBox,
    NoWheelDoubleSpinBox,
    NoWheelSpinBox,
    parse_serial_error_correction,
    serial_baudrate_combo,
    serial_error_correction_input,
)
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.common import configure_round_help_button
from src.gui.transmitter.settings.accent_color_selector.accent_color_selector import AccentColorSelector
from src.gui.transmitter.settings.settings_authentication_popover import SettingsAuthenticationPopover
from src.gui.transmitter.settings.settings_cancel_popover import SettingsCancelPopover
from src.gui.transmitter.settings.settings_controls import file_reception_combo, AccessControlInfoPopover, MessageTextContrastSlider, SettingsToggleSwitch
from src.gui.transmitter.settings.settings_models import ACCESS_CONTROL_HELP, GuiDisplaySettings, SettingChangePreview
from src.gui.transmitter.statics import (
    ACCESS_CONTROL_SECTIONS,
    ACCESS_CONTROLS_GROUP,
    DATABASE_PADDING_GROUP,
    DATABASE_PADDING_WARNING,
    DOUBLE_SPACE_ACTION_DESELECT_CONTACT,
    DOUBLE_SPACE_ACTION_OPTIONS,
    GUI_SETTING_ACCENT_COLOR,
    GUI_SETTING_DOUBLE_SPACE_ACTION,
    GUI_SETTING_SHOW_GROUP_ID,
    GUI_SETTING_SHOW_TRUNCATED_ACCOUNTS,
    GUI_SETTING_SHOW_TRUNCATED_PROFILE_ACCOUNT,
    SETTING_LABELS,
    SETTINGS_GROUPS,
)


SettingScalar      : TypeAlias = bool | int | float
SystemSettingChange: TypeAlias = tuple[SystemSettingDisplay, SettingScalar]


# Access control layout settings
ENABLE_ACCESS_CONTROL_STRIPES  : bool = True
ACCESS_CONTROL_TOGGLES_ON_LEFT : bool = False


class SettingsDialog(PopoverBase):
    """Application-wide settings popover."""
    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND
    BUBBLE_BORDER     = CARD_OUTLINE
    DRAW_ARROW_JOIN   = True

    IDENTIFIER_SCOPE_CONTROL_WIDTH = 230

    # Require fresh master-password authentication before applying these changes.
    PRIVILEGED_SETTING_KEYS = frozenset({
        TFCSettingKey.AUTO_LOCK_TIMEOUT,
        TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
        TFCSettingKey.ACCEPT_FILES_BY_DEFAULT,
        TFCSettingKey.LOG_MESSAGES_BY_DEFAULT,
        TFCSettingKey.DEL_MSG_ON_REQUEST,
        TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT,
        TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT,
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
        GUI_SETTING_DOUBLE_SPACE_ACTION,
        TFCSettingKey.AUTH_NEW_LOCAL_KEY,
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
    })

    # Keep local settings and future authentication policies editable while masking.
    TRAFFIC_MASKING_EDITABLE_SETTING_KEYS = frozenset({
        TFCSettingKey.MESSAGE_TEXT_CONTRAST,
        TFCSettingKey.CONFIRM_TM_FILES,
        TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
        TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
        TFCSettingKey.PSK_TIME_COST,
        TFCSettingKey.PSK_MEMORY_COST,
        TFCSettingKey.PSK_PARALLELISM,
        TFCSettingKey.AUTH_NEW_LOCAL_KEY,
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
    })

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent           : QWidget,
                 backend          : TransmitterBackend,
                 display_settings : GuiDisplaySettings,
                 ) -> None:
        """Create a settings dialog."""
        super().__init__(parent,
                         title       = 'Settings',
                         object_name = 'settingsPopover',
                         arrow_tip_x = 0)

        # Bind this edit session to one backend snapshot and one display-settings value.
        self._backend          : TransmitterBackend                              = backend
        self._display_settings : GuiDisplaySettings                              = display_settings
        self._controls         : dict[str, tuple[SystemSettingDisplay, QWidget]] = {}

        # Track child popovers so they follow the settings dialog and close with it.
        self._accent_color_selector           : O[AccentColorSelector]           = None
        self._settings_authentication_popover : O[SettingsAuthenticationPopover] = None
        self._settings_cancel_popover         : O[SettingsCancelPopover]         = None

        self._access_control_info = AnchoredPopoverHandle(self)

        # Create persistent controls before helpers configure and place them.
        self._cancel_button   = QPushButton('Cancel')
        self._save_button     = QPushButton('Save')
        self._scroll          = QScrollArea()
        self._settings_layout = QVBoxLayout()
        self._status          = QLabel('')

        # Seed GUI-only editors from the display settings captured for this edit session.
        self._show_truncated_profile_address_in = self._profile_address_scope_combo(display_settings.show_truncated_profile_address_in)
        self._show_truncated_address_in         = self._identifier_scope_combo(display_settings.show_truncated_address_in)
        self._show_group_id_in                  = self._identifier_scope_combo(     display_settings.show_group_id_in)
        self._double_space_action               = self._double_space_action_combo(  display_settings.double_space_action)

        self._configure_surface()
        self._create_content()

    def _configure_surface(self) -> None:
        """Configure dialog dimensions and accent-aware control styling."""
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.resize(760, 640)

        # Derive every accent-sensitive rule from the current saved accent color.
        accent, accent_highlight, _accent_muted = accent_palette(self._display_settings.accent_color)

        settings_scrollbars = scrollbar_qss('QWidget#settingsPopover',
                                            self._display_settings.accent_color,
                                            background   = self.BUBBLE_BACKGROUND,
                                            border       = '0',
                                            track_radius = 4,
                                            orientations = ('vertical',))

        self.setStyleSheet(self._style_sheet(accent, accent_highlight, settings_scrollbars))

    @staticmethod
    def _style_sheet(accent: str, accent_highlight: str, settings_scrollbars: str) -> str:
        """Return the settings surface and editor styling for one accent palette."""
        style_sheet = f'''
            QWidget#settingsPopover {{
                background: transparent;
            }}
            QWidget#settingsPopover QLabel,
            QWidget#settingsPopover QCheckBox,
            QWidget#settingsPopover QWidget[role="settingsSurface"],
            QWidget#settingsPopover QWidget[role="messageContrastControl"],
            QWidget#settingsPopover QWidget[role="settingsRow"] {{
                background: transparent;
            }}
            QWidget#settingsPopover QScrollArea {{
                background: transparent;
                border: 0;
            }}
            QWidget#settingsPopover QScrollArea > QWidget,
            QWidget#settingsPopover QScrollArea > QWidget > QWidget {{
                background: transparent;
            }}
            QWidget#settingsPopover QWidget[role="settingsGroupCard"] {{
                background: __SETTINGS_GROUP_CARD_BACKGROUND__;
                border: 1px solid {CONTROL_BACKGROUND};
                border-radius: 8px;
            }}
            QWidget#settingsPopover QWidget[accessControlStripe="true"] {{
                background: {ACCESS_CONTROL_STRIPE_BACKGROUND};
                border-radius: 4px;
            }}
            __SETTINGS_SCROLLBARS__
        '''
        return (style_sheet
                .replace('__SETTINGS_GROUP_CARD_BACKGROUND__', BG_INPUT_FIELD)
                .replace('__SETTINGS_SCROLLBARS__', settings_scrollbars)
                + settings_input_qss('QWidget#settingsPopover', accent, accent_highlight))

    def _create_content(self) -> None:
        """Create the header, scrolling settings surface, and save status row."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, self.ARROW_HEIGHT + 16, 18, 14)
        layout.setSpacing(10)

        self._create_header(layout)
        self._create_settings_scroll(layout)
        self._create_status(layout)

    def _create_header(self, layout: QVBoxLayout) -> None:
        """Create the title and dialog-level cancellation and save actions."""
        header = QWidget()
        header.setProperty('role', 'settingsSurface')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        title = QLabel('Settings')
        title.setObjectName('pageTitle')
        header_layout.addWidget(title)
        header_layout.addStretch(1)

        # Give both dialog actions matching dimensions and interaction styling.
        for button in (self._cancel_button, self._save_button):
            button.setProperty('role', 'settingsAction')
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setMinimumWidth(86)

        self._cancel_button.clicked.connect(self.reject)
        self._save_button.clicked.connect(self._save)
        header_layout.addWidget(self._cancel_button)
        header_layout.addWidget(self._save_button)
        layout.addWidget(header)

    def _create_settings_scroll(self, layout: QVBoxLayout) -> None:
        """Create the vertically scrolling ordered settings groups."""
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        container = QWidget()
        container.setProperty('role', 'settingsSurface')
        container.setLayout(self._settings_layout)
        self._settings_layout.setContentsMargins(14, 0, 12, 0)
        self._settings_layout.setSpacing(12)

        # Populate every group before attaching the completed content widget.
        self._build_settings_groups()
        self._settings_layout.addStretch(1)

        self._scroll.setWidget(container)

        # Scrolling changes the global anchor used by the selector's child popover.
        self._scroll.verticalScrollBar().valueChanged.connect(self._position_accent_color_selector)
        self._scroll.verticalScrollBar().valueChanged.connect(self._access_control_info.close)
        layout.addWidget(self._scroll, stretch=1)

    def _create_status(self, layout: QVBoxLayout) -> None:
        """Create the hidden row used for save and authentication feedback."""
        self._status.setObjectName('mutedLabel')
        self._status.setWordWrap(True)
        self._status.setVisible(False)
        layout.addWidget(self._status)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Refresh child popovers for the new settings geometry."""
        super().resizeEvent(event)
        self._access_control_info.close()
        self._position_accent_color_selector()
        self._position_settings_authentication_popover()
        self._position_settings_cancel_popover()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Preserve dialog-style Escape cancellation."""
        if event.key() == Qt.Key.Key_Escape:
            if self._access_control_info.is_open():
                self._access_control_info.close()
            elif self._settings_cancel_popover is not None:
                self._settings_cancel_popover.reject()
            else:
                self.reject()
            event.accept()
            return

        super().keyPressEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Close child popovers with the settings dialog."""
        # Dismiss owned popovers before the base class tears down their anchor widgets.
        self._access_control_info.close()
        cast(AccentColorSelector, self._accent_color_selector).close_popover()
        if self._settings_authentication_popover is not None:
            self._settings_authentication_popover.dismiss()
        if self._settings_cancel_popover is not None:
            self._settings_cancel_popover.dismiss()
        super().closeEvent(event)

    def reject(self) -> None:
        """Confirm cancellation when the settings draft contains unsaved changes."""
        self._access_control_info.close()
        if self._settings_cancel_popover is not None:
            self._settings_cancel_popover.raise_()
            return

        previews = self._unsaved_change_previews()
        if not previews:
            super().reject()
            return

        if self._settings_authentication_popover is not None:
            self._settings_authentication_popover.reject()
        cast(AccentColorSelector, self._accent_color_selector).close_popover()

        popover = SettingsCancelPopover(self, previews, self._display_settings.accent_color)
        self._settings_cancel_popover = popover

        def discard_changes() -> None:
            """Close settings only after the user explicitly confirms discarding."""
            PopoverBase.reject(self)

        def keep_changes(_result: int) -> None:
            """Restore the draft editors after the confirmation closes."""
            self._settings_cancel_popover = None
            self._scroll.setEnabled(True)
            self._save_button.setEnabled(True)
            self._cancel_button.setEnabled(True)

        popover.accepted.connect(discard_changes)
        popover.finished.connect(keep_changes)
        self._scroll.setEnabled(False)
        self._save_button.setEnabled(False)
        self._cancel_button.setEnabled(False)
        popover.show()
        self._position_settings_cancel_popover()
        popover.no_button.setFocus()

    def _unsaved_change_previews(self) -> tuple[SettingChangePreview, ...]:
        """Summarize all backend and display drafts, including invalid numeric input."""
        previews: list[SettingChangePreview] = []
        for setting, control in self._controls.values():
            previous = self._display_setting_value(setting, cast(SettingScalar, setting.value))
            try:
                value = self._control_value(setting, control)
            except ValueError:
                # Invalid text is still a draft the user may want to keep editing.
                new = cast(QLineEdit, control).text()
            else:
                if not self._setting_changed(setting, value):
                    continue
                new = self._display_setting_value(setting, value)
            previews.append(SettingChangePreview(self._setting_label(setting.key), previous, new))

        # GUI-only controls save separately from the backend setting registry.
        for name, combo, previous_value in (
                ('Show truncated profile address in', self._show_truncated_profile_address_in,
                 self._display_settings.show_truncated_profile_address_in),
                ('Show truncated contact addresses in', self._show_truncated_address_in,
                 self._display_settings.show_truncated_address_in),
                ('Show group ID in', self._show_group_id_in, self._display_settings.show_group_id_in),
                (self._setting_label(GUI_SETTING_DOUBLE_SPACE_ACTION), self._double_space_action,
                 self._display_settings.double_space_action)):
            if combo.currentData() != previous_value:
                previous = combo.itemText(combo.findData(previous_value))
                previews.append(SettingChangePreview(name, previous, combo.currentText()))

        accent = cast(AccentColorSelector, self._accent_color_selector).color()
        if accent != self._display_settings.accent_color:
            previews.append(SettingChangePreview('Accent color', self._display_settings.accent_color, accent))
        return tuple(previews)

    def _position_settings_cancel_popover(self) -> None:
        """Fit the discard confirmation below Cancel and align its arrow."""
        popover = self._settings_cancel_popover
        if popover is None:
            return

        width = min(popover.POPOVER_WIDTH, max(320, self.width() - 16))
        popover.setFixedWidth(width)

        anchor = self._cancel_button.mapTo(self, QPoint(self._cancel_button.width() // 2,
                                                       self._cancel_button.height()))
        available_height = self.height() - anchor.y() - 8
        popover.resize(width, min(popover.heightForWidth(width), available_height))

        x = max(8, min(anchor.x() - width + popover.ARROW_MARGIN, self.width() - width - 8))
        popover.move(x, anchor.y())
        popover.set_arrow_tip_x(anchor.x() - x)
        popover.raise_()

    @property
    def display_settings(self) -> GuiDisplaySettings:
        """Return the edited GUI display settings."""
        accent_selector = cast(AccentColorSelector, self._accent_color_selector)

        # Convert the editor values to the types used by the GUI settings model.
        return GuiDisplaySettings(
            show_truncated_profile_address_in = ProfileAddressVisibility(self._show_truncated_profile_address_in.currentData()),
            show_truncated_address_in         = SecondaryIdentifierVisibility(self._show_truncated_address_in.currentData()),
            show_group_id_in                  = SecondaryIdentifierVisibility(self._show_group_id_in.currentData()),
            double_space_action               = str(self._double_space_action.currentData()),
            accent_color                      = accent_selector.color())

    @staticmethod
    def _settings_group_card(title: str) -> tuple[QWidget, QVBoxLayout]:
        """Create one lighter card for a settings category."""
        card = QWidget()
        card.setProperty('role', 'settingsGroupCard')

        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        category = QLabel(title)
        category.setObjectName('pageTitle')
        layout.addWidget(category)
        return card, layout

    def _build_settings_groups(self) -> None:
        """Build settings in the explicit UI order."""
        # Index the backend snapshot once so unavailable settings can be omitted cheaply.
        settings_by_key = {setting.key: setting for setting in self._backend.list_system_settings()}

        # Preserve the finalized category order while omitting groups with no available settings.
        for title, items in SETTINGS_GROUPS:
            card, card_layout = self._settings_group_card(title)

            # Database padding needs a warning before its ordinary setting rows.
            if title == DATABASE_PADDING_GROUP:
                self._add_database_padding_warning(card_layout)

            # Access controls use a sectioned grid instead of the standard row layout.
            if title == ACCESS_CONTROLS_GROUP:
                added_setting = self._populate_access_control_group(card_layout, settings_by_key)
                if added_setting:
                    self._settings_layout.addWidget(card)
                continue

            added_setting = self._populate_standard_settings_group(card_layout, items, settings_by_key)
            if added_setting:
                self._settings_layout.addWidget(card)

    @staticmethod
    def _add_database_padding_warning(layout: QVBoxLayout) -> None:
        """Add the persistence-cost warning above database padding controls."""
        warning = QLabel(DATABASE_PADDING_WARNING)
        warning.setObjectName('databasePaddingWarning')
        warning.setWordWrap(True)
        warning.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        layout.addWidget(warning)

    def _populate_standard_settings_group(self,
                                          layout          : QVBoxLayout,
                                          items           : tuple[TFCSettingKey | str, ...],
                                          settings_by_key : dict[str, SystemSettingDisplay],
                                          ) -> bool:
        """Add every available ordinary or GUI-only setting row to one group."""
        added_setting = False
        for item in items:
            row = self._settings_group_row(item, settings_by_key)
            if row is None:
                continue

            layout.addWidget(row)
            added_setting = True

        return added_setting

    def _populate_access_control_group(self,
                                       layout          : QVBoxLayout,
                                       settings_by_key : dict[str, SystemSettingDisplay],
                                       ) -> bool:
        """Add protected-action toggles in their finalized two-column sections."""
        # Explain that these switches control future action authentication.
        explanation = QLabel('Require the current master password before these actions.')
        explanation.setObjectName('mutedLabel')
        explanation.setWordWrap(True)
        layout.addWidget(explanation)

        # Create the shared grid before adding each named access-control section.
        grid_surface = QWidget()
        grid_surface.setObjectName('accessControlsGrid')
        grid_surface.setProperty('role', 'settingsRow')
        grid = QGridLayout(grid_surface)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(10)

        added_setting = False
        grid_row      = 0
        for section_title, columns in ACCESS_CONTROL_SECTIONS:
            # Span each section heading across the two action columns beneath it.
            section = QLabel(section_title)
            section.setObjectName('accessControlSectionTitle')
            section_font = section.font()
            section_font.setBold(True)
            section.setFont(section_font)
            section.setStyleSheet('font-size: 15px;')
            section.setContentsMargins(0, 9, 0, 0)
            grid.addWidget(section, grid_row, 0, 1, 2)

            grid_row += 1

            # Keep both configured columns present so section alignment remains stable.
            for column_index, column_items in enumerate(columns):
                column, column_has_settings = self._access_control_column(
                    section_title, column_index, column_items, settings_by_key)
                grid.addWidget(column, grid_row, column_index)
                added_setting = added_setting or column_has_settings

            grid_row += 1

        # Share remaining width evenly between the two action columns.
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        layout.addWidget(grid_surface)

        return added_setting

    def _access_control_column(self,
                               section_title   : str,
                               column_index    : int,
                               column_items    : tuple[TFCSettingKey, ...],
                               settings_by_key : dict[str, SystemSettingDisplay],
                               ) -> tuple[QWidget, bool]:
        """Create one access-control column and report whether it contains settings."""
        column = QWidget()
        column.setObjectName(f'accessControl{section_title.replace(" ", "")}Column{column_index + 1}')
        column.setProperty('role', 'settingsRow')
        column_layout = QVBoxLayout(column)
        column_layout.setContentsMargins(0, 0, 0, 0)
        column_layout.setSpacing(10)

        added_setting = False

        # Skip settings the active backend does not expose without collapsing the column.
        for item in column_items:
            setting = settings_by_key.get(item)
            if setting is None:
                continue

            cell = self._access_control_cell(setting)

            striped = ENABLE_ACCESS_CONTROL_STRIPES and column_layout.count() % 2 == 0
            cell.setProperty('accessControlStripe', 'true' if striped else 'false')
            column_layout.addWidget(cell)
            added_setting = True

        # Pin short columns to the top beside a longer neighboring column.
        column_layout.addStretch(1)

        return column, added_setting

    def _settings_group_row(self,
                            item            : TFCSettingKey | str,
                            settings_by_key : dict[str, SystemSettingDisplay],
                            ) -> O[QWidget]:
        """Return a settings row for a backend or GUI-only setting."""
        if item == GUI_SETTING_SHOW_TRUNCATED_PROFILE_ACCOUNT:
            # Profile identities use a dedicated scope with no conversation-only option.
            return self._gui_setting_row('Show truncated profile address in',
                                         'Show the truncated profile address as muted secondary text.',
                                         self._show_truncated_profile_address_in,
                                         default='Profile list')

        if item == GUI_SETTING_SHOW_TRUNCATED_ACCOUNTS:
            # Contact identifiers can be shown independently in lists and conversations.
            return self._gui_setting_row('Show truncated contact addresses in',
                                         'Show the truncated contact address as muted secondary text.',
                                         self._show_truncated_address_in,
                                         default='Both')

        if item == GUI_SETTING_SHOW_GROUP_ID:
            # Group identifiers share the same list/conversation visibility choices.
            return self._gui_setting_row('Show group ID in',
                                         'Show the group ID as muted secondary text.',
                                         self._show_group_id_in,
                                         default='Both')

        if item == GUI_SETTING_DOUBLE_SPACE_ACTION:
            # Composer behavior is GUI-only but participates in privileged-change review.
            return self._gui_setting_row(self._setting_label(item),
                                         'Choose what happens when a contact message contains exactly two spaces.',
                                         self._double_space_action)

        if item == GUI_SETTING_ACCENT_COLOR:
            # The selector owns its picker popover but anchors it to this scroll area.
            selector = AccentColorSelector(self,
                                           self._scroll,
                                           self._display_settings.accent_color)
            self._accent_color_selector = selector
            if self._backend.settings.traffic_masking:
                selector.setEnabled(False)
                selector.setToolTip('Disabled during Traffic Masking')
            return self._gui_setting_row('Accent color',
                                         'Choose the interface accent color.',
                                         selector)

        # The remaining entries in SETTINGS_GROUPS are backend setting keys.
        setting = settings_by_key.get(cast(TFCSettingKey, item))
        return self._setting_row(setting) if setting is not None else None

    def _position_accent_color_selector(self) -> None:
        """Position the accent color picker under its settings button."""
        cast(AccentColorSelector, self._accent_color_selector).position_popover()

    @staticmethod
    def _identifier_scope_combo(selected_scope: SecondaryIdentifierVisibility) -> QComboBox:
        """Create a dropdown for selecting where secondary identifiers appear."""
        combo = NoWheelComboBox()
        for label, visibility in SECONDARY_IDENTIFIER_VISIBILITY_OPTIONS:
            combo.addItem(label, visibility)

        combo.setCurrentIndex(combo.findData(selected_scope))
        combo.setFixedWidth(SettingsDialog.IDENTIFIER_SCOPE_CONTROL_WIDTH)
        combo.view().setMinimumWidth(SettingsDialog.IDENTIFIER_SCOPE_CONTROL_WIDTH)
        return combo

    @staticmethod
    def _profile_address_scope_combo(selected_scope: ProfileAddressVisibility) -> QComboBox:
        """Create a dropdown for profile-account visibility."""
        combo = NoWheelComboBox()
        for label, visibility in PROFILE_ACCOUNT_VISIBILITY_OPTIONS:
            combo.addItem(label, visibility)

        combo.setCurrentIndex(combo.findData(selected_scope))
        combo.setFixedWidth(SettingsDialog.IDENTIFIER_SCOPE_CONTROL_WIDTH)
        combo.view().setMinimumWidth(SettingsDialog.IDENTIFIER_SCOPE_CONTROL_WIDTH)
        return combo

    @staticmethod
    def _double_space_action_combo(selected_action: str) -> QComboBox:
        """Create a dropdown for double-space composer behavior."""
        combo = NoWheelComboBox()
        for label, action in DOUBLE_SPACE_ACTION_OPTIONS:
            combo.addItem(label, action)

        # Preserve safe deselection behavior if a retired action value is encountered.
        selected_index = combo.findData(selected_action)
        fallback_index = combo.findData(DOUBLE_SPACE_ACTION_DESELECT_CONTACT)
        combo.setCurrentIndex(selected_index if selected_index >= 0 else fallback_index)
        combo.setMinimumWidth(230)
        return combo

    def _gui_setting_row(self,
                         title      : str,
                         description: str,
                         control    : QWidget,
                         *,
                         default    : O[str] = None,
                         ) -> QWidget:
        """Build one GUI-only setting row."""
        row = QWidget()
        row.setProperty('role', 'settingsRow')
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(14)

        # Let descriptive text consume spare width while keeping the editor compact.
        text = self._setting_description_column(title, description, default)
        row_layout.addWidget(text, stretch=1)
        row_layout.addWidget(control)
        return row

    @staticmethod
    def _setting_description_column(title      : str,
                                    description: str,
                                    default    : O[str],
                                    ) -> QWidget:
        """Create a setting title, explanation, and optional default-value column."""
        text = QWidget()
        text.setProperty('role', 'settingsRow')
        text_layout = QVBoxLayout(text)
        text_layout.setContentsMargins(0, 0, 0, 0)
        text_layout.setSpacing(3)

        name = QLabel(title)
        text_layout.addWidget(name)

        desc = QLabel(description)
        desc.setObjectName('mutedLabel')
        desc.setWordWrap(True)
        text_layout.addWidget(desc)

        if default is not None:
            default_label = QLabel(f'Default: {default}')
            default_label.setObjectName('mutedLabel')
            text_layout.addWidget(default_label)

        return text

    def _access_control_cell(self, setting: SystemSettingDisplay) -> QWidget:
        """Build a password requirement switch and its adjacent help button."""
        cell = QWidget()
        cell.setProperty('role', 'settingsRow')
        layout = QGridLayout(cell)
        if ENABLE_ACCESS_CONTROL_STRIPES:
            layout.setContentsMargins(8, 4, 8, 4)
        else:
            layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        label = QLabel(self._setting_label(setting.key))
        label.setWordWrap(True)

        risk_color, description = ACCESS_CONTROL_HELP[setting.key]
        control = SettingsToggleSwitch(self._display_settings.accent_color, unchecked_color=risk_color)
        control.setChecked(bool(setting.value))
        control.setToolTip(f'{setting.description}. Default: {setting.default}.')
        label.setBuddy(control)

        name        = label.text().removesuffix(' *')
        help_button = QPushButton('?')
        configure_round_help_button(help_button, f'{setting.key}HelpButton', self._display_settings.accent_color,
                                    background='transparent')
        help_button.setAccessibleName(f'Help with {name}')
        help_button.clicked.connect(partial(self._toggle_access_control_info, help_button, name, description, risk_color))

        if ACCESS_CONTROL_TOGGLES_ON_LEFT:
            layout.addWidget(control,     0, 0)
            layout.addWidget(label,       0, 2)
            layout.addWidget(help_button, 0, 1)
            layout.setColumnStretch(2, 1)
        else:
            layout.addWidget(label,       0, 0)
            layout.addWidget(control,     0, 1)
            layout.addWidget(help_button, 0, 2)
            layout.setColumnStretch(0, 1)

        self._controls[setting.key] = (setting, control)
        return cell

    def _toggle_access_control_info(self,
                                    anchor      : QPushButton,
                                    name        : str,
                                    description : str,
                                    risk_color  : str,
                                    ) -> None:
        """Toggle the risk description anchored to its help button."""
        self._access_control_info.toggle(lambda: AccessControlInfoPopover(self, name, description, risk_color), anchor)

    def _setting_row(self, setting: SystemSettingDisplay) -> QWidget:
        """Build one setting row."""
        row = QWidget()
        row.setProperty('role', 'settingsRow')
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(14)

        default = (PSK_MEMORY_COSTS[int(setting.default)]
                   if setting.key == TFCSettingKey.PSK_MEMORY_COST else str(setting.default))
        text = self._setting_description_column(self._setting_label(setting.key), setting.description, default)
        row_layout.addWidget(text, stretch=1)

        control = self._setting_control(setting)
        if setting.key == TFCSettingKey.SERIAL_BAUDRATE:
            # Move the row upward before opening a dropdown taller than the remaining viewport.
            cast(DownwardScrollableComboBox, control).popup_about_to_show.connect(partial(self._scroll_setting_row_to_top, row))

        # Disable changes that would reveal externally observable traffic while masking.
        if (self._backend.settings.traffic_masking
                and setting.key not in self.TRAFFIC_MASKING_EDITABLE_SETTING_KEYS):
            control.setEnabled(False)
            control.setToolTip('Disabled during Traffic Masking')

        row_layout.addWidget(control)

        # Retain the original value and editor together for change detection at save time.
        self._controls[setting.key] = (setting, control)

        return row

    def _scroll_setting_row_to_top(self, row: QWidget) -> None:
        """Place a setting row at the top before opening a tall dropdown."""
        container = cast(QWidget, self._scroll.widget())

        # Convert the row origin into content coordinates before clamping the scrollbar.
        target    = row.mapTo(container, QPoint(0, 0)).y()
        scrollbar = self._scroll.verticalScrollBar()
        scrollbar.setValue(min(target, scrollbar.maximum()))

    @staticmethod
    def _setting_label(key: str) -> str:
        """Return the label shown for a backend setting key."""
        label = SETTING_LABELS.get(key, key.replace('_', ' ').capitalize())
        return f'{label} *' if key in SettingsDialog.PRIVILEGED_SETTING_KEYS else label

    def _setting_control(self, setting: SystemSettingDisplay) -> QWidget:
        """Create an editor widget for a setting."""
        if setting.kind == 'file_reception':
            assert isinstance(setting.value, FileReceptionMode)
            return file_reception_combo(setting.value)

        if setting.kind == 'bool':
            bool_control = SettingsToggleSwitch(self._display_settings.accent_color)
            bool_control.setChecked(bool(setting.value))
            return bool_control

        # Numeric controls depend on limits supplied by the backend setting schema.
        minimum = setting.minimum
        maximum = setting.maximum
        if minimum is None or maximum is None:
            raise RuntimeError(f'Setting {setting.key} is missing numeric limits.')

        if setting.kind == 'int':
            # Use specialized integer editors where generic stepping would harm usability.
            if setting.key == TFCSettingKey.SERIAL_BAUDRATE:
                return serial_baudrate_combo(int(setting.value))
            if setting.key == TFCSettingKey.MESSAGE_TEXT_CONTRAST:
                return MessageTextContrastSlider(int(minimum), int(maximum), int(setting.value))
            if setting.key == TFCSettingKey.SERIAL_ERROR_CORRECTION:
                return serial_error_correction_input(str(int(setting.value)))
            if setting.key == TFCSettingKey.PSK_TIME_COST:
                # QSpinBox stops at a signed 32-bit integer. A double represents every unsigned 32-bit value exactly.
                time_control = NoWheelDoubleSpinBox()
                time_control.lineEdit().setTextMargins(time_control.fontMetrics().horizontalAdvance('0'), 0, 0, 0)
                time_control.setDecimals(0)
                time_control.setRange(float(minimum), float(maximum))
                time_control.setValue(float(setting.value))
                time_control.setMinimumWidth(150)
                return time_control
            if setting.key == TFCSettingKey.PSK_MEMORY_COST:
                memory_control = NoWheelComboBox()
                for cost in sorted(PSK_MEMORY_COSTS):
                    if cost > maximum:
                        break
                    memory_control.addItem(PSK_MEMORY_COSTS[cost], cost)
                selected_index = memory_control.findData(setting.value)
                if selected_index == -1:
                    saved_label = PSK_MEMORY_COSTS[int(setting.value)]
                    memory_control.setPlaceholderText(f'{saved_label} (unavailable)')
                memory_control.setCurrentIndex(selected_index)
                memory_control.setEnabled(memory_control.count() > 0)
                memory_control.setMinimumWidth(150)
                return memory_control

            int_control = NoWheelSpinBox()
            int_control.lineEdit().setTextMargins(int_control.fontMetrics().horizontalAdvance('0'), 0, 0, 0)
            if setting.key in {TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                               TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                               TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
                               TFCSettingKey.MAX_NUMBER_OF_PROFILES}:
                int_control.setSingleStep(DatabaseLiterals.DB_PADDING_MULTIPLIER)
            int_control.setRange(int(minimum), int(maximum))
            int_control.setValue(int(setting.value))
            int_control.setMinimumWidth(150)
            return int_control

        # Reject schema drift instead of silently treating an unknown kind as a float.
        if setting.kind != 'float':
            raise RuntimeError(f'Setting {setting.key} has unknown kind {setting.kind}.')

        float_control = NoWheelDoubleSpinBox()
        float_control.lineEdit().setTextMargins(float_control.fontMetrics().horizontalAdvance('0'), 0, 0, 0)
        float_control.setRange(float(minimum), float(maximum))
        float_control.setDecimals(2)
        float_control.setSingleStep(0.1)
        float_control.setValue(float(setting.value))
        float_control.setMinimumWidth(150)
        return float_control

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                 Backend connection / authenticated changes                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _save(self) -> None:
        """Authenticate privileged changes before applying the complete save."""
        self._access_control_info.close()
        try:
            changes = self._changed_system_settings()
        except ValueError as error:
            self._status.setText(str(error))
            self._status.setVisible(True)
            return

        previews = self._privileged_change_previews(changes)

        # Protected changes must authenticate before any captured setting is applied.
        if previews:
            self._open_settings_authentication_popover(tuple(changes), previews)
            return

        self._apply_system_setting_changes(tuple(changes))

    def _changed_system_settings(self) -> list[SystemSettingChange]:
        """Return the system setting values that differ from the displayed originals."""
        changes: list[SystemSettingChange] = []
        for setting, control in self._controls.values():
            # Read and compare values according to the backend-declared setting kind.
            new_value = self._control_value(setting, control)
            if not self._setting_changed(setting, new_value):
                continue

            changes.append((setting, new_value))

        return changes

    def _privileged_change_previews(self,
                                    changes: list[SystemSettingChange],
                                    ) -> tuple[SettingChangePreview, ...]:
        """Return previews for protected system and GUI-only changes."""
        protected_keys = set(self.PRIVILEGED_SETTING_KEYS)
        if self._backend.settings.auth_relay_settings:
            protected_keys.update((TFCSettingKey.REQUIRE_RESENDS,
                                   TFCSettingKey.AUTOREPLAY_TIMES,
                                   TFCSettingKey.ALLOW_CONTACT_REQUESTS))

        # Summarize only backend changes covered by the privileged-setting policy.
        previews = [
            SettingChangePreview(
                name     = self._setting_label(setting.key),
                previous = self._display_setting_value(setting, cast(SettingScalar, setting.value)),
                new      = self._display_setting_value(setting, new_value),
            )
            for setting, new_value in changes
            if setting.key in protected_keys
        ]

        # Add the privileged GUI-only composer action outside the backend control registry.
        double_space_action = str(self._double_space_action.currentData())
        if double_space_action != self._display_settings.double_space_action:
            previous_label = next(
                (label for label, action in DOUBLE_SPACE_ACTION_OPTIONS
                 if action == self._display_settings.double_space_action),
                self._display_settings.double_space_action,
            )
            previews.append(SettingChangePreview(
                name     = self._setting_label(GUI_SETTING_DOUBLE_SPACE_ACTION),
                previous = previous_label,
                new      = self._double_space_action.currentText(),
            ))

        return tuple(previews)

    def _open_settings_authentication_popover(self,
                                              changes  : tuple[SystemSettingChange, ...],
                                              previews : tuple[SettingChangePreview, ...],
                                              ) -> None:
        """Show privileged changes below Save and request the current master password."""
        current = self._settings_authentication_popover

        # Replace an earlier prompt so only one captured save can remain actionable.
        if current is not None:
            current.reject()

        popover = SettingsAuthenticationPopover(self, previews)
        self._settings_authentication_popover = popover

        # Bind signals to this exact popover and immutable snapshot of pending changes.
        def authenticate_captured_changes(password: str) -> None:
            """Authenticate the settings captured when this popover opened."""
            self._authenticate_setting_changes(popover, changes, password)

        def clear_closed_popover(_result: int) -> None:
            """Release this popover only if it remains the active prompt."""
            self._clear_settings_authentication_popover(popover)

        popover.submitted.connect(authenticate_captured_changes)
        popover.rejected.connect(self._settings_authentication_rejected)
        popover.finished.connect(clear_closed_popover)

        # Suspend the underlying editors until this authentication attempt closes.
        self._scroll.setEnabled(False)
        self._save_button.setEnabled(False)
        popover.show()
        self._position_settings_authentication_popover()
        popover.raise_()

    def _authenticate_setting_changes(self,
                                      popover : SettingsAuthenticationPopover,
                                      changes : tuple[SystemSettingChange, ...],
                                      password: str,
                                      ) -> None:
        """Apply the captured save only after current-master-password authentication."""
        # Ignore signals from a prompt that has already been replaced or dismissed.
        if self._settings_authentication_popover is not popover:
            return

        # Expected authentication failures stay visible without closing the prompt.
        try:
            authenticated = self._backend.authenticate_master_password(password)
        except (RuntimeError, SoftError) as error:
            popover.show_error(str(error))
            return

        # Keep the prompt open after a failed comparison so no change can escape authentication.
        if not authenticated:
            popover.show_error('Invalid master password.')
            return

        # Close the authenticated prompt before applying its captured changes.
        popover.accept()
        self._apply_system_setting_changes(changes)

    def _apply_system_setting_changes(self,
                                      changes: tuple[SystemSettingChange, ...],
                                      ) -> None:
        """Validate the complete proposed save before applying any setting."""
        serialized_changes = tuple((setting.key, self._value_to_string(setting, new_value))
                                   for setting, new_value in changes)
        try:
            # Reject invalid later fields before an earlier security toggle can persist.
            for key, value in serialized_changes:
                self._backend.validate_system_setting_change(key, value)
            for key, value in serialized_changes:
                self._backend.change_system_setting(key, value)
        except (RuntimeError, SoftError, ValidationError, ValueError) as error:
            self._status.setText(str(error))
            self._status.setVisible(True)
            return

        # Close only after the backend accepted every collected setting change.
        self._status.setVisible(False)
        self.accept()

    def _settings_authentication_rejected(self) -> None:
        """Keep the edited controls intact after authentication is canceled."""
        self._status.setText('Setting changes were not saved.')
        self._status.setVisible(True)

    def _clear_settings_authentication_popover(self,
                                               popover: SettingsAuthenticationPopover,
                                               ) -> None:
        """Release the authentication popover and restore the settings controls."""
        # A stale popover finishing must not re-enable controls under a newer prompt.
        if self._settings_authentication_popover is popover:
            self._settings_authentication_popover = None
            self._scroll.setEnabled(True)
            self._save_button.setEnabled(True)

    def _position_settings_authentication_popover(self) -> None:
        """Point the popover's upper-right arrow at the bottom of Save."""
        popover = self._settings_authentication_popover
        if popover is None:
            return

        width = min(popover.POPOVER_WIDTH, max(320, self.width() - 16))
        popover.setFixedWidth(width)

        # Map the Save-button midpoint into dialog coordinates as the fixed arrow target.
        anchor_tip = self.mapFromGlobal(
            self._save_button.mapToGlobal(
                QPoint(self._save_button.width() // 2, self._save_button.height())))
        arrow_margin = popover.ARROW_MARGIN

        # Clamp the popover body while preserving its arrow alignment with Save.
        x = anchor_tip.x() - (width - arrow_margin)
        x = max(8, min(x, max(8, self.width() - width - 8)))
        y = anchor_tip.y()

        popover.move(x, y)
        popover.fit_height()
        popover.set_arrow_tip_x(anchor_tip.x() - x)
        if popover.isVisible():
            popover.raise_()

    @staticmethod
    def _display_setting_value(setting : SystemSettingDisplay,
                               value   : SettingScalar,
                               ) -> str:
        """Return a concise value for the privileged-change preview."""
        if setting.kind == 'file_reception':
            return FileReceptionMode(int(value)).label
        if setting.kind == 'bool':
            return 'On' if bool(value) else 'Off'
        if setting.kind == 'int':
            if setting.key == TFCSettingKey.PSK_MEMORY_COST:
                return PSK_MEMORY_COSTS[int(value)]
            return str(int(value))
        return str(float(value))

    @staticmethod
    def _control_value(setting: SystemSettingDisplay, control: QWidget) -> SettingScalar:
        """Return the current editor value."""
        # Every control was constructed from this schema by _setting_control.
        if setting.kind == 'file_reception':
            return int(cast(QComboBox, control).currentData())
        if setting.kind == 'bool':
            return cast(QCheckBox, control).isChecked()
        if setting.kind == 'int':
            if setting.key == TFCSettingKey.SERIAL_BAUDRATE:
                return int(cast(QComboBox, control).currentData())
            if setting.key == TFCSettingKey.PSK_MEMORY_COST:
                current = cast(QComboBox, control).currentData()
                return int(setting.value if current is None else current)
            if setting.key == TFCSettingKey.SERIAL_ERROR_CORRECTION:
                return parse_serial_error_correction(cast(QLineEdit, control).text())
            if setting.key == TFCSettingKey.PSK_TIME_COST:
                return int(cast(QDoubleSpinBox, control).value())
            return cast(QSpinBox | MessageTextContrastSlider, control).value()
        return cast(QDoubleSpinBox, control).value()

    @staticmethod
    def _setting_changed(setting: SystemSettingDisplay, value: SettingScalar) -> bool:
        """Return True if a setting value changed."""
        if setting.kind == 'bool':
            return bool(setting.value) != bool(value)
        if setting.kind in ('int', 'file_reception'):
            return int(setting.value) != int(value)
        # Ignore insignificant binary floating-point noise from the spin box.
        return abs(float(setting.value) - float(value)) > 1e-9

    @staticmethod
    def _value_to_string(setting: SystemSettingDisplay, value: SettingScalar) -> str:
        """Convert an editor value to the backend's serialized form."""
        # Match the textual protocol expected by the backend settings command.
        if setting.kind == 'bool':
            return 'true' if bool(value) else 'false'
        if setting.kind in ('int', 'file_reception'):
            return str(int(value))
        return str(float(value))
