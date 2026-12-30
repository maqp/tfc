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

from collections.abc import Callable
from typing import Optional as O

from PySide6.QtCore import QProcess, QSignalBlocker, Qt, Signal
from PySide6.QtGui import QHideEvent
from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLabel, QLineEdit, QVBoxLayout, QWidget
from serial.tools import list_ports

from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.gateway.serial_ports import known_uart_ports
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_DISABLED, TEXT_MUTED, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle, IconButton
from src.gui.common.widgets.chrome import Panel
from src.gui.common.widgets.no_wheel import NoWheelComboBox
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.settings.settings_controls import SettingsToggleSwitch


class SerialInterfaceRemovePopover(PopoverBase):
    """Ask for confirmation before removing one serial interface card."""

    removal_confirmed = Signal()

    def __init__(self,
                 parent           : QWidget,
                 serial_interface : str,
                 ) -> None:
        """Create the interface-specific confirmation and removal actions."""
        super().__init__(parent, title='Remove Interface', object_name='serialInterfaceRemovePopover')
        self.setMinimumWidth(330)
        self.setStyleSheet(f'''
            QWidget#serialInterfaceRemovePopover {{ background: transparent; }}
            QWidget#serialInterfaceRemovePopover QLabel {{ background: transparent; color: {TEXT_NORMAL}; }}
            QWidget#serialInterfaceRemovePopover QLabel#pageSubtitle {{ color: {TEXT_DISABLED}; }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 18, 20, 18)
        layout.setSpacing(12)
        title = QLabel('Remove Interface')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        message = (f'Are you sure you want to remove interface {serial_interface}?'
                   if serial_interface else 'Are you sure you want to remove this unconfigured interface?')
        message_label = QLabel(message)
        message_label.setTextFormat(Qt.TextFormat.PlainText)
        message_label.setObjectName('pageSubtitle')
        message_label.setWordWrap(True)
        layout.addWidget(message_label)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.close)
        buttons.addWidget(cancel_button)
        remove_button = ActionButton('Remove', ButtonStyle.DESTRUCTIVE)
        remove_button.clicked.connect(self._confirm_removal)
        buttons.addWidget(remove_button)
        layout.addLayout(buttons)

    def _confirm_removal(self) -> None:
        """Close the confirmation before requesting removal of the card."""
        self.close()
        self.removal_confirmed.emit()


class SerialInterfaceCard(Panel):
    """Edit one serial interface while reserving its selected device path."""

    remove_requested = Signal()
    settings_edited  = Signal()

    def __init__(self,
                 device_is_available : Callable[['SerialInterfaceCard', str], bool],
                 *,
                 mock_number         : O[int] = None,
                 ) -> None:
        """Create an unnamed interface with detected devices and a custom path option."""
        super().__init__()
        self._device_is_available = device_is_available
        self._mock_number = mock_number

        self._known_uart_ports: set[str] = set()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        header     = QHBoxLayout()
        self._name = QLineEdit()
        self._name.setPlaceholderText('GIve a name for this interface')
        self._name.setAccessibleName('Interface name')
        header.addWidget(self._name, stretch=1)
        self._enabled = SettingsToggleSwitch()
        self._enabled.setObjectName('serialInterfaceEnabled')
        self._enabled.setAccessibleName('Enabled')
        self._enabled.setChecked(True)

        enabled_label = QLabel('Enabled')
        enabled_label.setProperty('role', 'panelFill')
        enabled_label.setBuddy(self._enabled)
        header.addWidget(enabled_label)
        header.addWidget(self._enabled)
        self.remove_button = IconButton('X', 'Remove serial interface')
        self.remove_button.setAccessibleName('Remove serial interface')
        self.remove_button.setProperty('variant', 'danger')
        self.remove_button.clicked.connect(self.remove_requested.emit)
        header.addWidget(self.remove_button)
        layout.addLayout(header)

        self._device_settings = QWidget()
        self._device_settings.setProperty('role', 'panelFill')
        form = QFormLayout(self._device_settings)
        form.setContentsMargins(0, 0, 0, 0)
        form.setHorizontalSpacing(18)
        form.setVerticalSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        device_row = QWidget()
        device_row.setProperty('role', 'panelFill')
        device_layout = QHBoxLayout(device_row)
        device_layout.setContentsMargins(0, 0, 0, 0)
        self._device_choice = NoWheelComboBox()
        self._device_choice.setPlaceholderText('Select From List')
        self._device_choice.addItem('Custom')
        self._device_choice.setCurrentIndex(-1)
        self._sync_selection_color()
        device_layout.addWidget(self._device_choice, stretch=1)
        self._refresh_button = ActionButton('Refresh')
        self._refresh_button.setToolTip('Refresh serial interface list (requires sudo).')
        self._refresh_button.clicked.connect(self.refresh_devices)
        device_layout.addWidget(self._refresh_button)

        self._device_path = QLineEdit()
        self._device_path.setPlaceholderText('/dev/...')
        self._device_path.setReadOnly(True)

        for text, control in (('Selection', device_row),
                              ('Selected', self._device_path)):
            label = QLabel(text)
            label.setProperty('role', 'infoLabel')
            label.setBuddy(control)
            form.addRow(label, control)
        layout.addWidget(self._device_settings)

        self._device_error = QLabel()
        self._device_error.setTextFormat(Qt.TextFormat.PlainText)
        self._device_error.setWordWrap(True)
        self._device_error.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        self._device_error.hide()
        layout.addWidget(self._device_error)

        self._enabled.toggled.connect(self._device_settings.setEnabled)
        self._name.textEdited.connect(self.settings_edited)
        self._enabled.toggled.connect(self.settings_edited)
        self._device_choice.currentIndexChanged.connect(self.settings_edited)
        self._device_path.textEdited.connect(self.settings_edited)
        self._device_choice.currentIndexChanged.connect(self._choose_device)
        self._device_path.textEdited.connect(self._device_error.hide)
        self._serial_scan = QProcess(self)
        self._serial_scan.setProgram('/usr/bin/pkexec')
        self._serial_scan.setArguments(['/usr/bin/cat', '/proc/tty/driver/serial'])
        self._serial_scan.finished.connect(self._serial_scan_finished)
        self._serial_scan.errorOccurred.connect(self._serial_scan_error)
        if mock_number is None:
            self._list_devices()
        else:
            self.set_mock_number(mock_number)

    @property
    def serial_interface(self) -> str:
        """Return the selected device path, including custom input awaiting Save."""
        return self._device_path.text()

    def set_settings(self, settings: SerialInterfaceSettings) -> None:
        """Populate a card from validated settings, retaining unplugged paths."""
        self._name.setText(settings.name)
        index = self._device_choice.findText(settings.serial_interface)
        if index < 0:
            index = self._device_choice.count() - 1
        with QSignalBlocker(self._device_choice):
            self._device_choice.setCurrentIndex(index)
        self._sync_selection_color()
        self._device_path.setReadOnly(index < self._device_choice.count() - 1)
        self._device_path.setText(settings.serial_interface)
        self._enabled.setChecked(settings.enabled)
        self._device_error.hide()
        if self._mock_number is not None:
            self.set_mock_number(self._mock_number)

    def set_mock_number(self, number: int) -> None:
        """Show one fixed simulator device without enumerating host hardware."""
        self._mock_number = number

        path = f'/dev/ttyUSB{number}'
        with QSignalBlocker(self._device_choice):
            self._device_choice.clear()
            self._device_choice.addItem(path)
            self._device_choice.setCurrentIndex(0)
        self._sync_selection_color()
        self._device_choice.setEnabled(False)
        self._refresh_button.hide()
        self._device_path.setText(path)
        self._device_path.setReadOnly(True)

    def settings(self) -> SerialInterfaceSettings:
        """Read the draft card as domain settings, rejecting invalid input."""
        return SerialInterfaceSettings(self.serial_interface, self._name.text(), self._enabled.isChecked())

    def remove(self) -> None:
        """Hide this card and delete it after any pending UART scan stops."""
        if self._serial_scan.state() == QProcess.ProcessState.NotRunning:
            self.deleteLater()
        else:
            self._serial_scan.finished.connect(self.deleteLater)
            self._serial_scan.errorOccurred.connect(self._delete_after_scan_start_failure)
            self._serial_scan.kill()
        self.hide()

    def _delete_after_scan_start_failure(self, error: QProcess.ProcessError) -> None:
        """Delete a removed card when its scan fails without emitting finished."""
        if error == QProcess.ProcessError.FailedToStart:
            self.deleteLater()

    def refresh_devices(self) -> None:
        """Ask Polkit to read UART information without blocking the GUI."""
        if self._serial_scan.state() != QProcess.ProcessState.NotRunning:
            return
        self._refresh_button.setEnabled(False)
        self._refresh_button.setText('Checking…')
        self._device_error.hide()
        self._serial_scan.start()

    def _serial_scan_finished(self,
                              exit_code   : int,
                              exit_status : QProcess.ExitStatus,
                              ) -> None:
        """Filter detected ports after the privileged read completes."""
        self._refresh_button.setEnabled(True)
        self._refresh_button.setText('Refresh')
        if exit_status != QProcess.ExitStatus.NormalExit or exit_code != 0:
            message = 'Could not read UART information. Use Custom or try Refresh again.'
            if exit_status == QProcess.ExitStatus.NormalExit and exit_code == 126:
                message = 'UART check cancelled. Your device selection has been kept.'
            self._device_error.setText(message)
            self._device_error.show()
            return

        try:
            driver_bytes = bytes(self._serial_scan.readAllStandardOutput().data())
            devices      = known_uart_ports(driver_bytes.decode())
        except ValueError:
            self._device_error.setText('Could not read valid UART information. Your device selection has been kept.')
            self._device_error.show()
            return

        self._known_uart_ports = devices
        self._list_devices()

    def _serial_scan_error(self, error: QProcess.ProcessError) -> None:
        """Report a missing or unlaunchable Polkit executable."""
        if error != QProcess.ProcessError.FailedToStart:
            return
        self._refresh_button.setEnabled(True)
        self._refresh_button.setText('Refresh')
        self._device_error.setText('Could not start Polkit. Use Custom or check that pkexec is installed.')
        self._device_error.show()

    def hideEvent(self, event: QHideEvent) -> None:
        """Cancel a pending authentication request when leaving this view."""
        if self._serial_scan.state() != QProcess.ProcessState.NotRunning:
            self._serial_scan.kill()
        super().hideEvent(event)

    def _list_devices(self) -> None:
        """List detected ports, accepting ttyS entries only after UART identification."""
        try:
            detected = sorted({port.device for port in list_ports.comports()})
        except OSError:
            self._device_error.setText('Could not list serial devices. Use Custom or try Refresh again.')
            self._device_error.show()
            return

        devices = []
        for device in detected:
            number = device.removeprefix('/dev/ttyS')
            if device.startswith('/dev/ttyS') and number.isascii() and number.isdecimal():
                if device not in self._known_uart_ports:
                    continue
            devices.append(device)

        previous_index = self._device_choice.currentIndex()
        selected_path  = self._device_path.text()

        selected_index = -1
        if previous_index >= 0:
            custom = previous_index == self._device_choice.count() - 1
            if not custom and selected_path in devices:
                selected_index = devices.index(selected_path)
            else:
                selected_index = len(devices)

        with QSignalBlocker(self._device_choice):
            self._device_choice.clear()
            self._device_choice.addItems(devices)
            self._device_choice.addItem('Custom')
            self._device_choice.setCurrentIndex(selected_index)
        self._sync_selection_color()
        self._device_path.setReadOnly(selected_index < len(devices))
        self._device_path.setText(selected_path)
        self._device_error.hide()

    def _choose_device(self) -> None:
        """Select a detected device or unlock custom input, rejecting duplicates."""
        self._sync_selection_color()
        if self._device_choice.currentIndex() < 0:
            self._device_path.setReadOnly(True)
            self._device_path.clear()
            self._device_error.hide()
            return
        custom = self._device_choice.currentIndex() == self._device_choice.count() - 1
        if custom:
            self._device_path.setReadOnly(False)
            self._device_path.setFocus()
            self._device_path.selectAll()
            self._device_error.hide()
            return

        path = self._device_choice.currentText()
        if not self._device_is_available(self, path):
            previous_index = self._device_choice.findText(self._device_path.text())
            if previous_index < 0 and not self._device_path.isReadOnly():
                previous_index = self._device_choice.count() - 1
            with QSignalBlocker(self._device_choice):
                self._device_choice.setCurrentIndex(previous_index)
            self._sync_selection_color()
            self._device_path.setReadOnly(previous_index < self._device_choice.count() - 1)
            self._device_error.hide()
            return

        self._device_path.setReadOnly(True)
        self._device_path.setText(path)
        self._device_error.hide()

    def _sync_selection_color(self) -> None:
        """Mute the placeholder while keeping selections and popup items readable."""
        color = TEXT_MUTED if self._device_choice.currentIndex() < 0 else TEXT_NORMAL
        self._device_choice.setStyleSheet(
            f'QComboBox {{ color: {color}; }} '
            f'QComboBox QAbstractItemView {{ color: {TEXT_NORMAL}; }}')

    def validate_selection(self) -> bool:
        """Show invalid input cautions only when the page requests Save."""
        try:
            settings = self.settings()
        except ValueError as validation_error:
            self._device_error.setText(str(validation_error))
            self._device_error.show()
            return False

        if not self._device_is_available(self, settings.serial_interface):
            error = 'This device file is already selected by another interface.'
        else:
            self._device_error.hide()
            return True

        self._device_error.setText(error)
        self._device_error.show()
        return False
