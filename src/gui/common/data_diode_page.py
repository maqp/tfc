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

import os.path

from collections.abc import Callable, Sequence
from functools import partial
from typing import Optional as O

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QHideEvent, QResizeEvent
from PySide6.QtWidgets import QFormLayout, QFrame, QHBoxLayout, QLabel, QScrollArea, QToolButton, QVBoxLayout, QWidget

from src.common.exceptions import SoftError
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.statics import ProgramName
from src.common.types_custom import IntSerialBaudrate, IntSerialErrorCorrection
from src.database.db_settings_gateway import GatewaySettings
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_MUTED, TEXT_NORMAL
from src.gui.common.theme.qss import transparent_label_qss
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Page, Panel
from src.gui.common.widgets.gateway_info import InfoLine
from src.gui.common.widgets.popover import PopoverBase
from src.gui.common.widgets.serial_interface_card import SerialInterfaceCard, SerialInterfaceRemovePopover
from src.gui.common.widgets.settings_inputs import (
    parse_serial_error_correction,
    serial_baudrate_combo,
    serial_error_correction_input,
)


class SerialSettingsWarning(PopoverBase):
    """Confirm a local override before writing serial link settings."""

    def __init__(self, parent: QWidget) -> None:
        """Create the recovery warning with Cancel and Yes actions."""
        super().__init__(parent, object_name='serialSettingsWarning')
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'QWidget#serialSettingsWarning {{ background: transparent; }} '
                           f'QWidget#serialSettingsWarning QLabel {{ background: transparent; color: {TEXT_NORMAL}; }}')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 18, 20, 18)
        layout.setSpacing(12)
        message = QLabel('Warning: All three devices must use same baud rate and error correction value. '
                         "These settings are controlled from Transmitter Program's settings. "
                         'You should only edit the settings here if a packet drop caused the settings to become '
                         'inconsistent across devices and data can no longer pass through. '
                         'Are you sure you want to apply settings?')
        message.setWordWrap(True)
        layout.addWidget(message)

        buttons = QHBoxLayout()
        buttons.addStretch(1)

        cancel = ActionButton('Cancel')
        yes    = ActionButton('Yes')
        yes.setProperty('variant', 'danger')
        cancel.clicked.connect(self.reject)
        yes.clicked.connect(self.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(yes)
        layout.addLayout(buttons)


class DataDiodePage(Page):
    """Display data diode configuration and collapsible connection information."""

    back_requested = Signal()

    def __init__(self,
                 program_name  : ProgramName,
                 *,
                 local_testing : bool = False,
                 ) -> None:
        """Create the configuration page and its connection details card."""
        super().__init__()
        self._interface_cards: list[SerialInterfaceCard] = []
        self._settings: O[GatewaySettings] = None
        self._local_testing = local_testing

        self._interfaces_edited   = False
        self._save_confirmation   = AnchoredPopoverHandle(self)
        self._remove_confirmation = AnchoredPopoverHandle(self)

        header = QHBoxLayout()
        title  = QLabel('Configure Data Diode')
        title.setObjectName('pageTitle')
        header.addWidget(title)
        header.addStretch(1)

        self._save_button = ActionButton('Save')
        self._save_button.setEnabled(False)
        self._save_button.clicked.connect(self._request_save)
        header.addWidget(self._save_button)

        back_button = ActionButton('Return')
        back_button.clicked.connect(self.back_requested.emit)
        header.addWidget(back_button)
        self._page_layout.addLayout(header)

        self._save_status = QLabel()
        self._save_status.setTextFormat(Qt.TextFormat.PlainText)
        self._save_status.setWordWrap(True)
        self._save_status.hide()
        self._page_layout.addWidget(self._save_status)

        # Keep long connection details accessible at smaller window sizes.
        scroll  = QScrollArea()
        content = QWidget()
        scroll.setObjectName('dataDiodeScroll')
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(content)
        scroll.verticalScrollBar().valueChanged.connect(self._remove_confirmation.close)
        scroll.horizontalScrollBar().valueChanged.connect(self._remove_confirmation.close)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 10, 0)
        content_layout.setSpacing(18)

        card        = Panel()
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(12)

        self._details_toggle = QToolButton()
        self._details_toggle.setStyleSheet('QToolButton { background: transparent; border: none; }')
        self._details_toggle.setText('Connection Details')
        self._details_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._details_toggle.setCheckable(True)
        self._details_toggle.setChecked(False)
        self._details_toggle.setArrowType(Qt.ArrowType.RightArrow)
        self._details_toggle.toggled.connect(self._set_details_expanded)
        card_layout.addWidget(self._details_toggle)

        self._details_content = QWidget()
        self._details_content.hide()
        self._details_content.setProperty('role', 'panelFill')
        self._details_form = QFormLayout(self._details_content)
        self._details_form.setContentsMargins(0, 0, 0, 0)
        self._details_form.setHorizontalSpacing(18)
        self._details_form.setVerticalSpacing(10)
        self._details_form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self._details_form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        card_layout.addWidget(self._details_content)
        content_layout.addWidget(card)

        self._serial_settings_panel = Panel()
        self._serial_settings_panel.setObjectName('serialSettingsPanel')
        serial_layout = QVBoxLayout(self._serial_settings_panel)
        serial_layout.setContentsMargins(18, 16, 18, 16)
        serial_layout.setSpacing(10)

        self._baudrate         = serial_baudrate_combo(19_200)
        self._error_correction = serial_error_correction_input('')
        self._baudrate.currentIndexChanged.connect(self._serial_settings_edited)
        self._error_correction.textChanged.connect(self._serial_settings_edited)

        for caption, control in (('Serial baud rate', self._baudrate),
                                 ('Serial error correction', self._error_correction)):
            row   = QHBoxLayout()
            label = QLabel(caption)
            row.setSpacing(14)
            label.setStyleSheet(transparent_label_qss())
            label.setWordWrap(True)
            label.setBuddy(control)
            row.addWidget(label, stretch=1)
            row.addWidget(control)
            serial_layout.addLayout(row)

        self._serial_settings_panel.setEnabled(False)
        content_layout.addWidget(self._serial_settings_panel)

        interfaces_title = QLabel('Serial Interfaces')
        content_layout.addWidget(interfaces_title)

        description_label = QLabel(
            f'Specify data diode interface(s) for {program_name} Program here. '
            'Multiple interfaces are used with multiple HW data diodes to improve reliability.')
        description_label.setObjectName('pageSubtitle')
        description_label.setWordWrap(True)
        content_layout.addWidget(description_label)

        self._interfaces_layout = QVBoxLayout()
        self._interfaces_layout.setSpacing(18)
        content_layout.addLayout(self._interfaces_layout)
        self._add_interface()

        add_button = ActionButton('+')
        add_button.setAccessibleName('Add serial interface')
        add_button.setToolTip('Add serial interface')
        add_button.clicked.connect(self._add_interface)
        content_layout.addWidget(add_button, alignment=Qt.AlignmentFlag.AlignHCenter)
        content_layout.addStretch(1)
        self._page_layout.addWidget(scroll, stretch=1)

    def set_settings(self, settings: GatewaySettings) -> None:
        """Load current serial settings and retain interface drafts for the same backend."""
        self._save_confirmation.close()
        self._baudrate.setCurrentIndex(self._baudrate.findData(settings.serial_baudrate))
        self._error_correction.setText(str(settings.serial_error_correction))
        self._serial_settings_panel.setEnabled(True)

        if self._settings is not settings:
            self._remove_confirmation.close()
            for card in self._interface_cards:
                self._interfaces_layout.removeWidget(card)
                card.remove()
            self._interface_cards.clear()
            self._settings      = settings
            self._local_testing = bool(settings.local_testing_mode)

            self._save_status.hide()
            local_link = settings.local_test_output or settings.local_test_input
            interfaces = local_link.interfaces[:] if local_link is not None else settings.serial_interfaces
            if self._local_testing and local_link is None:
                interfaces = settings.local_test_interfaces
            if not self._local_testing and not interfaces and settings.session_serial_interface is not None:
                interfaces = [SerialInterfaceSettings(settings.session_serial_interface, '', True)]
            for interface in interfaces:
                card = self._add_interface()
                card.set_settings(interface)
            if not self._interface_cards:
                self._add_interface()
            self._interfaces_edited = False
            self._save_button.setEnabled(True)

    def _add_interface(self) -> SerialInterfaceCard:
        """Append an unnamed interface card with detected devices and custom input."""
        card = SerialInterfaceCard(self._device_is_available,
                                   mock_number=len(self._interface_cards) if self._local_testing else None)
        card.remove_requested.connect(partial(self._request_remove_interface, card))
        card.settings_edited.connect(self._serial_interfaces_edited)
        self._interface_cards.append(card)
        self._interfaces_layout.addWidget(card)
        self._serial_interfaces_edited()
        return card

    def _serial_settings_edited(self) -> None:
        """Dismiss confirmation of values that are no longer selected."""
        self._save_confirmation.close()
        self._save_status.hide()

    def _serial_interfaces_edited(self) -> None:
        """Mark interface drafts for validation at the next Save."""
        self._interfaces_edited = True
        self._serial_settings_edited()

    def _request_save(self) -> None:
        """Validate interface edits and request confirmation for recovery settings."""
        self._save_status.hide()
        settings = self._settings
        if settings is None:
            return
        if self._save_confirmation.is_open():
            self._save_confirmation.close()
            return

        try:
            error_correction = IntSerialErrorCorrection(parse_serial_error_correction(self._error_correction.text()))
            settings.validate_serial_error_correction_value(error_correction)
        except (SoftError, ValueError) as error:
            self._show_save_error(f'Could not save serial settings: {error}')
            return

        baudrate       = IntSerialBaudrate(self._baudrate.currentData())
        serial_changed = (baudrate != settings.serial_baudrate or error_correction != settings.serial_error_correction)

        # Recovery can proceed without selecting an interface on a disconnected device.
        interfaces = None
        if self._interfaces_edited or not serial_changed:
            # Validate every card so all invalid fields can be shown in one pass.
            valid = True
            for card in self._interface_cards:
                if not card.validate_selection():
                    valid = False
            if not valid:
                return
            interfaces = [card.settings() for card in self._interface_cards]

        if serial_changed:
            self._remove_confirmation.close()
            popover = SerialSettingsWarning(self)
            save    = partial(settings.save_serial_settings, baudrate, error_correction, interfaces=interfaces)
            popover.accepted.connect(partial(self._save, save, restart_required=True))
            self._save_confirmation.open(popover, self._save_button)
            return
        assert interfaces is not None
        self._save(partial(settings.save_serial_interfaces, interfaces))

    def _save(self,
              save             : Callable[[], None],
              *,
              restart_required : bool = False,
              ) -> None:
        """Report the result of the gateway's settings write."""
        try:
            save()
        except (EOFError, OSError, SoftError, ValueError) as error:
            subject = 'settings' if restart_required else 'interfaces'
            self._show_save_error(f'Could not save serial {subject}: {error}')
            return

        self._interfaces_edited = False
        if restart_required:
            message = 'Saved to serial settings. Restart this program to apply baud rate and error correction.'
        elif self._local_testing:
            message = 'Applied to local testing.'
        else:
            message = 'Saved to serial settings.'
        self._save_status.setText(message)
        self._save_status.setStyleSheet(f'color: {TEXT_MUTED};')
        self._save_status.show()

    def _show_save_error(self, message: str) -> None:
        """Display a validation or persistence failure above the draft."""
        self._save_status.setText(message)
        self._save_status.setStyleSheet(f'color: {TEXT_CAUTION};')
        self._save_status.show()

    def _request_remove_interface(self, card: SerialInterfaceCard) -> None:
        """Toggle a confirmation anchored to the chosen interface's remove button."""
        self._save_confirmation.close()
        if self._remove_confirmation.is_open_for(card.remove_button):
            self._remove_confirmation.close()
            return
        popover = SerialInterfaceRemovePopover(self, card.serial_interface)
        popover.removal_confirmed.connect(partial(self._remove_interface, card, card.serial_interface))
        self._remove_confirmation.open(popover, card.remove_button)

    def _remove_interface(self,
                          card             : SerialInterfaceCard,
                          serial_interface : str,
                          ) -> None:
        """Remove a confirmed card and release its device-path reservation."""
        if card.serial_interface != serial_interface:
            self._request_remove_interface(card)
            return
        self._interface_cards.remove(card)
        self._interfaces_layout.removeWidget(card)
        card.remove()
        if self._settings is not None and self._settings.local_testing_mode:
            for index, remaining in enumerate(self._interface_cards):
                remaining.set_mock_number(index)
        self._serial_interfaces_edited()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep confirmations anchored on resize."""
        super().resizeEvent(event)
        self._save_confirmation.position()
        self._remove_confirmation.position()

    def hideEvent(self, event: QHideEvent) -> None:
        """Dismiss confirmations when leaving the page."""
        self._save_confirmation.close()
        self._remove_confirmation.close()
        super().hideEvent(event)

    def _device_is_available(self,
                             card : SerialInterfaceCard,
                             path : str,
                             ) -> bool:
        """Reserve device paths across enabled and disabled interface cards."""
        # Compare resolved paths so custom aliases cannot select the same device twice.
        device_path = os.path.realpath(path)
        for other_card in self._interface_cards:
            if other_card is card:
                continue
            other_path = other_card.serial_interface
            if not os.path.isabs(other_path) or '\x00' in other_path:
                continue
            if os.path.realpath(other_path) == device_path:
                return False
        return True

    def set_connection_details(self, lines: Sequence[InfoLine]) -> None:
        """Replace displayed rows with connection information supplied by the shell."""
        while self._details_form.rowCount():
            self._details_form.removeRow(0)

        for line in lines:
            label = QLabel(line.label)
            value = QLabel(line.value)
            label.setProperty('role', 'infoLabel')
            value.setProperty('role', 'infoValue')
            label.setTextFormat(Qt.TextFormat.PlainText)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self._details_form.addRow(label, value)

    def _set_details_expanded(self, expanded: bool) -> None:
        """Show or hide connection rows and match the disclosure arrow."""
        self._details_content.setVisible(expanded)
        self._details_toggle.setArrowType(Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow)
