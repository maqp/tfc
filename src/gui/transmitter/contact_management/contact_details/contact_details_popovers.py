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

from dataclasses import dataclass, replace
from functools import partial
from typing import Optional as O

from PySide6.QtCore import QPoint, QRegularExpression, Qt, Signal
from PySide6.QtGui import QKeyEvent, QRegularExpressionValidator, QResizeEvent
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.common.statics import SELF_DESTRUCT_MSG_TIMER_LABELS, KexMethod
from src.common.statics import FileReceptionMode
from src.common.types_custom import IntSelfDestructMsgTimer
from src.gui.common.theme.colors import (
    AUTHENTICATION_BACKGROUND as AUTHENTICATION_POPOVER_BACKGROUND,
    accent_palette,
    BG_1_PANEL,
    BG_INPUT_DARK,
    BG_INPUT_FIELD,
    BUTTON_CARD,
    CARD_INPUT,
    CONTROL_BACKGROUND,
    CARD_OUTLINE,
    DANGER,
    TEXT_DANGER,
    TEXT_DISABLED,
    TEXT_NORMAL,
    TEXT_SECONDARY,
    WHITE,
)
from src.gui.common.theme.qss import scrollbar_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.no_wheel import NoWheelComboBox
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase
from src.gui.transmitter.settings.settings_cancel_popover import SettingsCancelPopover
from src.gui.transmitter.settings.settings_controls import file_reception_combo, SettingsToggleSwitch
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.statics import NICK_MAX_LENGTH


@dataclass(frozen=True, slots=True)
class ContactSettingsSnapshot:
    """Original editable contact settings captured when the card opens."""
    nick                      : str
    log_messages              : bool
    file_reception            : FileReceptionMode
    notifications             : bool
    is_blocked                : bool
    self_destruct_msg_timer   : IntSelfDestructMsgTimer = IntSelfDestructMsgTimer(0)
    show_message_preview      : bool                    = False
    respect_whisper_msg       : bool                    = True
    respect_self_destruct_msg : bool                    = True
    respect_msg_del_req       : bool                    = True

    @classmethod
    def from_contact(cls, contact: ContactDisplay) -> 'ContactSettingsSnapshot':
        """Capture the settings relevant to contact-detail editing."""
        return cls(nick                      = contact.nick,
                   log_messages              = contact.log_messages,
                   respect_whisper_msg       = contact.respect_whisper_msg,
                   respect_self_destruct_msg = contact.respect_self_destruct_msg,
                   respect_msg_del_req       = contact.respect_msg_del_req,
                   file_reception            = contact.file_reception,
                   notifications             = contact.notifications,
                   is_blocked                = contact.is_blocked,
                   show_message_preview      = contact.show_message_preview,
                   self_destruct_msg_timer   = contact.self_destruct_msg_timer)


class KeyExchangeMethodPopover(PopoverBase):
    """Choose the replacement key-exchange method before changing contact state."""
    method_selected = Signal(str)

    ARROW_EDGE: PopoverArrowEdge = 'bottom'

    ARROW_HEIGHT           = 12
    ARROW_WIDTH            = 22
    ARROW_MARGIN           = 42
    BORDER_RADIUS          = 8
    BUBBLE_BACKGROUND      = AUTHENTICATION_POPOVER_BACKGROUND
    BUBBLE_BORDER          = CARD_OUTLINE
    DRAW_ARROW_JOIN        = True
    EMIT_REJECTED_ON_CLOSE = True
    POPOVER_WIDTH          = 470

    arrow_alignment = 'left'

    def __init__(self, parent: QWidget, contact_name: str) -> None:
        """Create the method selector without committing either method."""
        super().__init__(parent,
                         title       = 'Choose key exchange',
                         object_name = 'keyExchangeMethodPopover',
                         arrow_tip_x = self.ARROW_MARGIN)

        self.cancel_button     : ActionButton
        self.public_key_button : ActionButton
        self.psk_button        : ActionButton

        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'''
            QWidget#keyExchangeMethodPopover,
            QWidget#keyExchangeMethodActions {{
                background: transparent;
            }}
            QWidget#keyExchangeMethodPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#keyExchangeMethodPopover QLabel#mutedLabel {{
                color: {TEXT_SECONDARY};
            }}
        ''')

        self._create_content(contact_name)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_content(self, contact_name: str) -> None:
        """Create the explanatory text and key-exchange choices."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, self.ARROW_HEIGHT + 20)
        layout.setSpacing(12)

        title = QLabel('Choose key exchange')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        description = QLabel(
            f"Choose the replacement key-exchange method for '{contact_name}'. "
            'Existing keys remain active until the selected replacement is actually started.')
        description.setObjectName('mutedLabel')
        description.setTextFormat(Qt.TextFormat.PlainText)
        description.setWordWrap(True)
        layout.addWidget(description)

        actions = QWidget()
        actions.setObjectName('keyExchangeMethodActions')
        action_layout = QHBoxLayout(actions)
        action_layout.setContentsMargins(0, 4, 0, 0)
        action_layout.setSpacing(10)
        action_layout.addStretch(1)

        self.cancel_button = ActionButton('Cancel')
        self.cancel_button.clicked.connect(self.reject)
        action_layout.addWidget(self.cancel_button)

        self.public_key_button = ActionButton('Public key')
        self.public_key_button.clicked.connect(partial(self._select_method, KexMethod.MLKEM1024_X448))
        action_layout.addWidget(self.public_key_button)

        self.psk_button = ActionButton('Pre-shared key (PSK)')
        self.psk_button.clicked.connect(partial(self._select_method, KexMethod.PSK))
        action_layout.addWidget(self.psk_button)

        layout.addWidget(actions)

    def preferred_arrow_x(self) -> int:
        """Return the left-aligned arrow position used by the shared positioner."""
        return self.ARROW_MARGIN

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Key-exchange selection                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _select_method(self, method: str) -> None:
        """Close the selector before handing the committed choice to the caller."""
        self.accept()
        self.method_selected.emit(method)


class ContactSettingsCard(QDialog):
    """Edit contact preferences in a scrollable conversation card."""

    start_new_key_exchange_requested = Signal(str)
    export_logs_requested            = Signal(str)
    remove_logs_requested            = Signal(str)
    remove_contact_requested         = Signal(str)
    change_address_requested         = Signal(str)
    copy_address_requested           = Signal(str)
    save_requested                   = Signal()

    AUTHENTICATION_BACKGROUND = AUTHENTICATION_POPOVER_BACKGROUND

    def __init__(self,
                 parent       : QWidget,
                 contact      : ContactDisplay,
                 accent_color : str,
                 ) -> None:
        """Create the embedded contact settings card."""
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.Widget)
        self.setObjectName('contactSettingsCard')
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self._contact_address   : str                      = contact.address
        self._original_settings : ContactSettingsSnapshot  = ContactSettingsSnapshot.from_contact(contact)
        self._accent_color      : str                      = accent_color
        self._cancel_popover    : O[SettingsCancelPopover] = None

        self._scroll                    : QScrollArea
        self._nick                      : QLineEdit
        self._self_destruct_msg_timer   : NoWheelComboBox
        self._start_key_exchange_button : ActionButton
        self._change_address_button     : ActionButton
        self._copy_address_button       : ActionButton
        self._export_logs_button        : ActionButton
        self._remove_logs_button        : ActionButton
        self._remove_contact_button     : ActionButton
        self._cancel_button             : ActionButton
        self._save_button               : ActionButton
        self._contact_blocking_label    : QLabel
        self._status                    : QLabel

        self._log_messages              : SettingsToggleSwitch
        self._file_reception            : NoWheelComboBox
        self._notifications             : SettingsToggleSwitch
        self._show_message_preview      : SettingsToggleSwitch
        self._block_contact_toggle      : SettingsToggleSwitch
        self._respect_whisper_msg       : SettingsToggleSwitch
        self._respect_self_destruct_msg : SettingsToggleSwitch
        self._respect_msg_del_req       : SettingsToggleSwitch

        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        accent, accent_highlight, _accent_muted = accent_palette(accent_color)
        settings_scrollbars = scrollbar_qss('QWidget#contactSettingsCard',
                                            accent_color,
                                            background   = BG_1_PANEL,
                                            border       = '0',
                                            track_radius = 4,
                                            orientations = ('vertical',))
        self.setStyleSheet(f'''
            QWidget#contactSettingsCard {{
                background: {BG_1_PANEL};
            }}
            QWidget#contactSettingsActions,
            QWidget#contactSettingsNickRow,
            QWidget#contactSettingsCard QWidget[role="settingsSurface"],
            QWidget#contactSettingsCard QWidget[role="settingsRow"],
            QWidget#contactSettingsCard QCheckBox {{
                background: transparent;
            }}
            QWidget#contactSettingsCard QScrollArea {{
                background: transparent;
                border: 0;
            }}
            QWidget#contactSettingsCard QScrollArea > QWidget,
            QWidget#contactSettingsCard QScrollArea > QWidget > QWidget {{
                background: transparent;
            }}
            QWidget#contactSettingsCard QWidget[role="settingsGroupCard"] {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {CONTROL_BACKGROUND};
                border-radius: 8px;
            }}
            QWidget#contactSettingsCard QLineEdit,
            QWidget#contactSettingsCard QComboBox {{
                background: {BUTTON_CARD};
                border: 1px solid transparent;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 34px;
                padding: 4px 30px 4px 10px;
                selection-background-color: {accent};
                selection-color: {WHITE};
            }}
            QWidget#contactSettingsCard QLineEdit:focus,
            QWidget#contactSettingsCard QComboBox:focus {{
                border: 1px solid {accent_highlight};
            }}
            QWidget#contactSettingsCard QLineEdit {{
                background: {BG_INPUT_DARK};
            }}
            QWidget#contactSettingsCard QPushButton[role="neutralAction"]:enabled:!hover:!pressed {{
                background: {BUTTON_CARD};
            }}
            QWidget#contactSettingsCard QPushButton[role="neutralAction"][variant="danger"]:enabled:focus:!hover:!pressed {{
                background: {DANGER};
            }}
            QWidget#contactSettingsCard QComboBox::drop-down {{
                background: {BUTTON_CARD};
                border: 0;
                subcontrol-origin: padding;
                subcontrol-position: top right;
                width: 28px;
            }}
            QWidget#contactSettingsCard QComboBox::down-arrow {{
                image: none;
                height: 0;
                width: 0;
            }}
            QWidget#contactSettingsCard QComboBox QAbstractItemView {{
                background: {BUTTON_CARD};
                border: 1px solid {CARD_INPUT};
                color: {TEXT_NORMAL};
                outline: 0;
                selection-background-color: {accent};
                selection-color: {WHITE};
            }}
            QWidget#contactSettingsCard QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#contactSettingsCard QLabel#mutedLabel {{
                color: {TEXT_DISABLED};
            }}
            {settings_scrollbars}
        ''')

        self._create_content(contact, accent_color)
        self.finished.connect(self._dismiss_cancel_confirmation)
        self._nick.selectAll()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _create_content(self, contact: ContactDisplay, accent_color: str) -> None:
        """Create the editable settings and contact actions."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(self._create_header())

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        content = QWidget()
        content.setProperty('role', 'settingsSurface')
        body = QVBoxLayout(content)
        body.setContentsMargins(14, 0, 12, 0)
        body.setSpacing(12)
        body.addLayout(self._create_settings_groups(contact, accent_color))
        body.addStretch(1)
        self._scroll.setWidget(content)
        layout.addWidget(self._scroll, stretch=1)

        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('mutedLabel')
        self._status.setWordWrap(True)
        self._status.setVisible(False)
        layout.addWidget(self._status)

    def _create_header(self) -> QWidget:
        """Create the title and save/cancel controls."""
        header = QWidget()
        header.setObjectName('contactSettingsActions')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        title = QLabel('Contact Settings')
        title.setObjectName('pageTitle')
        header_layout.addWidget(title)
        header_layout.addStretch(1)

        self._cancel_button = ActionButton('Cancel')
        self._cancel_button.clicked.connect(self._confirm_cancel)
        header_layout.addWidget(self._cancel_button)

        self._save_button = ActionButton('Save')
        self._save_button.clicked.connect(self.save_requested.emit)
        header_layout.addWidget(self._save_button)

        for button in (self._cancel_button, self._save_button):
            button.setProperty('role', 'settingsAction')
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setMinimumWidth(86)

        return header

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Settings cancellation                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _confirm_cancel(self) -> None:
        """Confirm discarding edited contact preferences before returning to chat."""
        if self._cancel_popover is not None:
            self._cancel_popover.raise_()
            return

        changes = self.protected_setting_changes()
        if not changes:
            self.reject()
            return

        popover = SettingsCancelPopover(self, changes, self._accent_color)
        self._cancel_popover = popover

        # Preserve nickname-validation state when the user returns to the draft.
        save_enabled = self._save_button.isEnabled()

        def restore_draft(_result: int) -> None:
            """Release the confirmation and restore the original editor state."""
            self._cancel_popover = None
            self._scroll.setEnabled(True)
            self._cancel_button.setEnabled(True)
            self._save_button.setEnabled(save_enabled)

        popover.accepted.connect(self.reject)
        popover.finished.connect(restore_draft)
        self._scroll.setEnabled(False)
        self._cancel_button.setEnabled(False)
        self._save_button.setEnabled(False)
        popover.show()
        self._position_cancel_confirmation()
        popover.no_button.setFocus()

    def _dismiss_cancel_confirmation(self) -> None:
        """Retire the confirmation when the card finishes or navigation closes it."""
        if self._cancel_popover is not None:
            self._cancel_popover.dismiss()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Let Escape keep an open draft or request cancellation confirmation."""
        if event.key() == Qt.Key.Key_Escape:
            if self._cancel_popover is not None:
                self._cancel_popover.reject()
            else:
                self._confirm_cancel()
            event.accept()
            return
        super().keyPressEvent(event)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the cancellation confirmation anchored while the card resizes."""
        super().resizeEvent(event)
        self._position_cancel_confirmation()

    def _position_cancel_confirmation(self) -> None:
        """Point the confirmation arrow at the bottom of Cancel."""
        popover = self._cancel_popover
        if popover is None:
            return

        width = min(popover.POPOVER_WIDTH, max(1, self.width() - 16))
        popover.setFixedWidth(width)
        popover.adjustSize()

        anchor = self._cancel_button.mapTo(self, QPoint(self._cancel_button.width() // 2,
                                                        self._cancel_button.height()))
        x = max(8, min(anchor.x() - width + popover.ARROW_MARGIN, self.width() - width - 8))
        popover.move(x, anchor.y())
        popover.set_arrow_tip_x(anchor.x() - x)
        popover.raise_()

    @staticmethod
    def _settings_group_card(title: str) -> tuple[QWidget, QVBoxLayout]:
        """Create a section card with the Transmitter Settings appearance."""
        card = QWidget()
        card.setProperty('role', 'settingsGroupCard')
        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        category = QLabel(title)
        category.setObjectName('pageTitle')
        layout.addWidget(category)
        return card, layout

    @staticmethod
    def _setting_row(label: str, control: QWidget) -> QWidget:
        """Place a contact setting's label and control at opposite row edges."""
        row = QWidget()
        row.setProperty('role', 'settingsRow')
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)

        name = QLabel(label)
        name.setWordWrap(True)
        name.setBuddy(control)
        layout.addWidget(name, stretch=1)
        layout.addWidget(control)
        return row

    def _create_settings_groups(self,
                                contact      : ContactDisplay,
                                accent_color : str,
                                ) -> QVBoxLayout:
        """Create the four sections of contact preferences and actions."""
        groups = QVBoxLayout()
        groups.setSpacing(12)

        card, section = self._settings_group_card('Contact Details')
        groups.addWidget(card)
        section.addWidget(self._setting_row('Nick', self._create_nick_row(contact.nick)))

        self._block_contact_toggle = SettingsToggleSwitch(DANGER)
        self._block_contact_toggle.setChecked(contact.is_blocked)
        self._block_contact_toggle.setAccessibleName('Block contact')
        self._contact_blocking_label = QLabel()
        self._contact_blocking_label.setBuddy(self._block_contact_toggle)
        self._render_contact_blocking(contact.is_blocked)
        self._block_contact_toggle.toggled.connect(self._render_contact_blocking)

        blocking = QWidget()
        blocking.setProperty('role', 'settingsSurface')
        blocking_row = QHBoxLayout(blocking)
        blocking_row.setContentsMargins(0, 0, 0, 0)
        blocking_row.setSpacing(8)
        blocking_row.addWidget(self._block_contact_toggle)
        blocking_row.addWidget(self._contact_blocking_label)

        section.addWidget(self._setting_row('Block contact', blocking))
        section.addWidget(self._create_contact_actions())

        card, section = self._settings_group_card('Message Logging')
        groups.addWidget(card)

        self._self_destruct_msg_timer = NoWheelComboBox()
        self._self_destruct_msg_timer.setObjectName('selfDestructingMessagesComboBox')

        # Use a list popup so Qt honors the visible-item limit and scrollbar.
        self._self_destruct_msg_timer.setStyleSheet(f'''
            QComboBox {{ combobox-popup: 0; }}
            {scrollbar_qss('QComboBox QAbstractItemView', accent_color, background=BUTTON_CARD)}
        ''')
        self._self_destruct_msg_timer.setMaxVisibleItems(5)
        self._self_destruct_msg_timer.view().setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self._self_destruct_msg_timer.view().setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        for seconds, label in SELF_DESTRUCT_MSG_TIMER_LABELS.items():
            self._self_destruct_msg_timer.addItem(label, seconds)
        timer_index = self._self_destruct_msg_timer.findData(contact.self_destruct_msg_timer)
        if timer_index == -1:
            self._self_destruct_msg_timer.addItem(f'{contact.self_destruct_msg_timer} seconds',
                                                  contact.self_destruct_msg_timer)
            timer_index = self._self_destruct_msg_timer.count() - 1
        self._self_destruct_msg_timer.setCurrentIndex(timer_index)

        section.addWidget(self._setting_row('Self-destructing messages', self._self_destruct_msg_timer))

        self._log_messages = SettingsToggleSwitch(accent_color)
        self._log_messages.setChecked(contact.log_messages)
        section.addWidget(self._setting_row('Message logging', self._log_messages))

        self._respect_msg_del_req = SettingsToggleSwitch(accent_color)
        self._respect_msg_del_req.setChecked(contact.respect_msg_del_req)
        section.addWidget(self._setting_row('Respect message-deletion requests', self._respect_msg_del_req))

        self._respect_self_destruct_msg = SettingsToggleSwitch(accent_color)
        self._respect_self_destruct_msg.setChecked(contact.respect_self_destruct_msg)
        section.addWidget(self._setting_row('Respect self-destructing messages', self._respect_self_destruct_msg))

        self._respect_whisper_msg = SettingsToggleSwitch(accent_color)
        self._respect_whisper_msg.setChecked(contact.respect_whisper_msg)
        section.addWidget(self._setting_row('Respect whisper messages', self._respect_whisper_msg))

        log_actions = QHBoxLayout()
        log_actions.setSpacing(8)

        self._export_logs_button = self._danger_hover_button('Export Logs')
        self._remove_logs_button = self._danger_hover_button('Remove Logs')
        self._export_logs_button.clicked.connect(self._request_log_export)
        self._remove_logs_button.clicked.connect(self._request_log_removal)
        log_actions.addWidget(self._export_logs_button)
        log_actions.addWidget(self._remove_logs_button)
        log_actions.addStretch(1)
        section.addLayout(log_actions)

        card, section = self._settings_group_card('File Reception')
        groups.addWidget(card)

        self._file_reception = file_reception_combo(contact.file_reception)
        section.addWidget(self._setting_row('File reception', self._file_reception))

        card, section = self._settings_group_card('Notifications')
        groups.addWidget(card)

        self._notifications = SettingsToggleSwitch(accent_color)
        self._notifications.setChecked(contact.notifications)
        section.addWidget(self._setting_row('Show unread counter', self._notifications))

        self._show_message_preview = SettingsToggleSwitch(accent_color)
        self._show_message_preview.setChecked(contact.show_message_preview)
        section.addWidget(self._setting_row('Show message preview', self._show_message_preview))

        return groups

    def _create_nick_row(self, nick: str) -> QWidget:
        """Place address copying immediately to the right of the nickname."""
        nick_row = QWidget()
        nick_row.setObjectName('contactSettingsNickRow')
        row_layout = QHBoxLayout(nick_row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(8)

        self._nick = QLineEdit(nick)
        self._nick.setValidator(QRegularExpressionValidator(QRegularExpression(f'.{{0,{NICK_MAX_LENGTH}}}'), self._nick))
        self._nick.inputRejected.connect(self._reject_nick_input)
        self._nick.textEdited.connect(self._nick_edited)
        row_layout.addWidget(self._nick, stretch=1)

        self._copy_address_button = ActionButton('Copy Address')
        self._copy_address_button.clicked.connect(self._request_address_copy)
        row_layout.addWidget(self._copy_address_button)

        return nick_row

    def _reject_nick_input(self) -> None:
        """Keep the nickname draft and report a rejected edit before saving."""
        self._save_button.setEnabled(False)
        self.set_status(f'Nicknames must be printable and at most {NICK_MAX_LENGTH} characters.')

    def _nick_edited(self, _text: str) -> None:
        """Allow saving again after a valid nickname edit."""
        self._save_button.setEnabled(True)
        self.set_status('')

    def _create_contact_actions(self) -> QWidget:
        """Create key replacement, address change, and contact removal controls."""
        actions = QWidget()
        actions.setObjectName('contactSettingsActions')
        action_layout = QGridLayout(actions)
        action_layout.setContentsMargins(0, 0, 0, 0)
        action_layout.setSpacing(8)
        action_layout.setColumnStretch(0, 1)
        action_layout.setColumnStretch(2, 1)

        self._start_key_exchange_button = self._danger_hover_button('New Key Exchange')
        self._start_key_exchange_button.clicked.connect(self._request_new_key_exchange)
        action_layout.addWidget(self._start_key_exchange_button, 0, 1, Qt.AlignmentFlag.AlignCenter)

        self._change_address_button = ActionButton('Change Address')
        self._change_address_button.clicked.connect(self._request_address_change)
        action_layout.addWidget(self._change_address_button, 0, 0, Qt.AlignmentFlag.AlignLeft)

        self._remove_contact_button = self._danger_hover_button('Delete Contact')
        self._remove_contact_button.clicked.connect(self._request_contact_removal)
        action_layout.addWidget(self._remove_contact_button, 0, 2, Qt.AlignmentFlag.AlignRight)

        return actions

    def _render_contact_blocking(self, is_blocked: bool) -> None:
        """Render the selected blocked state in the contact-settings label."""
        self._contact_blocking_label.setText('Contact is blocked' if is_blocked else 'Contact is unblocked')
        label_color = TEXT_DANGER if is_blocked else TEXT_NORMAL
        self._contact_blocking_label.setStyleSheet(f'color: {label_color};')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Contact action requests                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _request_new_key_exchange(self) -> None:
        """Request replacement-key authorization for this contact."""
        self.start_new_key_exchange_requested.emit(self._contact_address)

    def _request_log_export(self) -> None:
        """Request export of this contact's stored message logs."""
        self.export_logs_requested.emit(self._contact_address)

    def _request_log_removal(self) -> None:
        """Request removal of this contact's stored message logs."""
        self.remove_logs_requested.emit(self._contact_address)

    def _request_contact_removal(self) -> None:
        """Request removal of this contact."""
        self.remove_contact_requested.emit(self._contact_address)

    def _request_address_change(self) -> None:
        """Request authenticated entry of this contact's replacement address."""
        self.change_address_requested.emit(self._contact_address)

    def _request_address_copy(self) -> None:
        """Request authorization before copying this contact's address."""
        self.copy_address_requested.emit(self._contact_address)

    def set_contact_blocked(self, is_blocked: bool) -> None:
        """Synchronize the toggle with the backend's confirmed contact state."""
        self._original_settings = replace(self._original_settings, is_blocked=is_blocked)
        self._block_contact_toggle.setChecked(is_blocked)

    @staticmethod
    def _danger_hover_button(text: str) -> ActionButton:
        """Create a gray action that uses the theme's danger interaction states."""
        button = ActionButton(text)
        button.setProperty('variant', 'danger')
        button.style().unpolish(button)
        button.style().polish(button)
        button.update()
        return button

    @property
    def contact_address(self) -> str:
        """Return the address this card edits."""
        return self._contact_address

    @property
    def save_button(self) -> ActionButton:
        """Return the control that anchors settings authentication."""
        return self._save_button

    @property
    def start_key_exchange_button(self) -> ActionButton:
        """Return the control that anchors key-exchange authentication."""
        return self._start_key_exchange_button

    @property
    def export_logs_button(self) -> ActionButton:
        """Return the control that anchors log-export authorization."""
        return self._export_logs_button

    @property
    def remove_logs_button(self) -> ActionButton:
        """Return the control that anchors log-removal authentication."""
        return self._remove_logs_button

    @property
    def remove_contact_button(self) -> ActionButton:
        """Return the control that anchors contact-removal authentication."""
        return self._remove_contact_button

    @property
    def change_address_button(self) -> ActionButton:
        """Return the control that anchors address-change authentication."""
        return self._change_address_button

    @property
    def copy_address_button(self) -> ActionButton:
        """Return the control that anchors address-copy authentication."""
        return self._copy_address_button

    def copy_contact_address(self) -> None:
        """Copy the contact's TFC address without revealing it onscreen."""
        QApplication.clipboard().setText(self._contact_address)

    @property
    def nick(self) -> str:
        """Return the edited nick."""
        return self._nick.text()

    @property
    def log_messages(self) -> bool:
        """Return the edited message logging setting."""
        return self._log_messages.isChecked()

    @property
    def file_reception(self) -> FileReceptionMode:
        """Return the edited file reception setting."""
        return FileReceptionMode(self._file_reception.currentData())

    @property
    def notifications(self) -> bool:
        """Return the edited unread counter setting."""
        return self._notifications.isChecked()

    @property
    def show_message_preview(self) -> bool:
        """Return the edited message preview setting."""
        return self._show_message_preview.isChecked()

    @property
    def respect_whisper_msg(self) -> bool:
        """Return whether to respect whisper no-log requests."""
        return self._respect_whisper_msg.isChecked()

    @property
    def respect_self_destruct_msg(self) -> bool:
        """Return whether to respect sender expiry requests."""
        return self._respect_self_destruct_msg.isChecked()

    @property
    def respect_msg_del_req(self) -> bool:
        """Return whether to respect message-deletion requests."""
        return self._respect_msg_del_req.isChecked()

    @property
    def is_blocked(self) -> bool:
        """Return the draft blocking state to apply when settings are saved."""
        return self._block_contact_toggle.isChecked()

    @property
    def self_destruct_msg_timer(self) -> IntSelfDestructMsgTimer:
        """Return the selected self-destruct timer in seconds."""
        return IntSelfDestructMsgTimer(int(self._self_destruct_msg_timer.currentData()))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Authentication preview                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def protected_setting_changes(self) -> tuple[SettingChangePreview, ...]:
        """Return security-sensitive contact setting changes awaiting authentication."""
        original = self._original_settings
        changes: list[SettingChangePreview] = []

        self._append_boolean_change(changes, 'Message logging',                   original.log_messages,              self.log_messages)
        if original.file_reception != self.file_reception:
            changes.append(SettingChangePreview(name     = 'File reception',
                                                previous = original.file_reception.label,
                                                new      = self.file_reception.label))
        self._append_boolean_change(changes, 'Unread messages counter',           original.notifications,             self.notifications)
        self._append_boolean_change(changes, 'Respect whisper messages',          original.respect_whisper_msg,       self.respect_whisper_msg)
        self._append_boolean_change(changes, 'Respect self-destructing messages', original.respect_self_destruct_msg, self.respect_self_destruct_msg)
        self._append_boolean_change(changes, 'Respect message-deletion requests', original.respect_msg_del_req,       self.respect_msg_del_req)
        self._append_boolean_change(changes, 'Block contact',                     original.is_blocked,                self.is_blocked)
        self._append_boolean_change(changes, 'Message preview',                   original.show_message_preview,      self.show_message_preview)

        if self.self_destruct_msg_timer != original.self_destruct_msg_timer:
            previous_index = self._self_destruct_msg_timer.findData(original.self_destruct_msg_timer)
            changes.append(SettingChangePreview(
                name     = 'Self-destructing messages',
                previous = self._self_destruct_msg_timer.itemText(previous_index),
                new      = self._self_destruct_msg_timer.currentText()))

        trimmed_nick = self.nick.strip()
        if trimmed_nick != original.nick:
            changes.append(SettingChangePreview(
                name     = 'Nickname',
                previous = original.nick,
                new      = trimmed_nick))

        return tuple(changes)

    @staticmethod
    def _append_boolean_change(changes  : list[SettingChangePreview],
                               name     : str,
                               previous : bool,
                               new      : bool,
                               ) -> None:
        """Append one changed Boolean preference to an authentication preview."""
        if previous == new:
            return

        changes.append(SettingChangePreview(name     = name,
                                            previous = 'On' if previous else 'Off',
                                            new      = 'On' if new else 'Off'))

    def set_status(self, message: str) -> None:
        """Set the card status text."""
        self._status.setText(message)
        self._status.setVisible(bool(message))

    def focus_nick(self) -> None:
        """Focus the nick field for immediate editing."""
        self._nick.setFocus()
        self._nick.selectAll()
