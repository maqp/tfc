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

import json
import os
import pty
import select
import sys
import time

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from multiprocessing import Queue
from pathlib import Path
from queue import Empty
from typing import TYPE_CHECKING
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel, QPushButton, QWidget
from serial.tools.list_ports_common import ListPortInfo

from src.common.gateway.gateway import Gateway
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.gateway.serial_receive import SerialPacketCopy
from src.common.statics import ProgramID
from src.common.types_custom import BoolLocalTest, IntSerialBaudrate, IntSerialErrorCorrection
from src.database.db_settings_gateway import GatewaySettings
from src.gui.common.data_diode_page import DataDiodePage
from src.gui.common.serial_interface import SerialInterfaceDialog
from src.gui.common.widgets.serial_interface_card import SerialInterfaceCard
from src.gui.local_testing.local_testing import LocalTestProgram
from src.gui.relay.application_shell.window_shell import RelayMainWindow
from tests.end_to_end.common.e2e_settings import (
    GUI_UPDATE_TIMEOUT_SECONDS,
    SERIAL_PORT_OPEN_TIMEOUT_SECONDS,
    SERIAL_READ_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


if TYPE_CHECKING:
    from src.common.launch_args import LaunchArgumentsTCB, LaunchArgumentsRelay


TEST_BAUDRATE         = IntSerialBaudrate(38400)
TEST_ERROR_CORRECTION = IntSerialErrorCorrection(8)
DEFAULT_BAUDRATE      = 19200
DEFAULT_CORRECTION    = 5

INVALID_INTERFACE_RECORDS = ('enable state', 'baud rate', 'error correction', 'disabled alias')


def wait_for_diode(description: str, ready: Callable[[], bool]) -> None:
    """Keep the live GUIs running while configured lanes or device scans settle."""
    deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if ready():
            return
        QTest.qWait(25)
    raise AssertionError(f'Timed out waiting for {description}')


def click_button(owner: QWidget, text: str) -> None:
    """Click the uniquely labeled button in the currently visible workflow."""
    buttons = [button for button in owner.findChildren(QPushButton) if button.text() == text and button.isVisible()]
    if len(buttons) != 1:
        raise AssertionError(f'Expected one visible {text} button')
    QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)


# noinspection PyProtectedMember
def open_diode_page(shell: LocalTestProgram) -> DataDiodePage:
    """Open Configure Data Diode through the program's connection and packet-tracking controls."""
    button = (shell._header.connection_button if isinstance(shell, RelayMainWindow)
              else shell._conversation_page._info_button)
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    click_button(shell._packet_tracking_page, 'Configure Data Diode')
    page = shell._data_diode_page
    if not page.isVisible() or not page._save_button.isEnabled():
        raise AssertionError('Configure Data Diode did not open with an available Save action')
    return page


# noinspection PyProtectedMember
def add_interface(page: DataDiodePage) -> SerialInterfaceCard:
    """Add an interface and allow Qt to display its new validation and device controls."""
    click_button(page, '+')
    card = page._interface_cards[-1]
    wait_for_diode('new interface card to become visible', card.isVisible)
    return card


# noinspection PyProtectedMember
def close_diode_page(shell: LocalTestProgram) -> None:
    """Return through packet tracking to the program's ordinary conversation screen."""
    click_button(shell._data_diode_page, 'Return')
    click_button(shell._packet_tracking_page, 'Close')


# noinspection PyProtectedMember
def type_custom_interface(card : SerialInterfaceCard,
                          path : str,
                          name : str,
                          ) -> None:
    """Choose Custom and enter a full device path and a readable interface name."""
    card._device_choice.setCurrentText('Custom')
    QTest.keyClick(card._device_path, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    QTest.keyClicks(card._device_path, path)
    QTest.keyClick(card._name, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    QTest.keyClicks(card._name, name)


# noinspection PyProtectedMember
def remove_interface(page   : DataDiodePage,
                     card   : SerialInterfaceCard,
                     *,
                     cancel : bool,
                     ) -> None:
    """Confirm or cancel removal of the exact interface named in its visible warning."""
    before = len(page._interface_cards)
    QTest.mouseClick(card.remove_button, Qt.MouseButton.LeftButton)
    popover = page._remove_confirmation.popover
    if popover is None or not popover.isVisible():
        raise AssertionError('Removing an interface did not ask for confirmation')
    if not any(card.serial_interface in label.text() for label in popover.findChildren(QLabel)):
        raise AssertionError('Removal confirmation did not identify the selected device path')
    click_button(popover, 'Cancel' if cancel else 'Remove')
    expected_count = before if cancel else before - 1
    if len(page._interface_cards) != expected_count:
        raise AssertionError('Removal confirmation did not preserve or remove the selected card')


# noinspection PyProtectedMember
class DataDiodeJourney(PreparedUsersJourney):
    """Configure each program through its real shared page while ordinary encrypted chat remains available."""

    def resume_navigation(self) -> None:
        """Retry the normal Relay setup confirmation while independently started diode bridges connect."""
        tx   = self.window.transmitter
        page = tx._relay_setup_page
        if (tx._stack.currentWidget() is page and not page._confirmation_code.text()
                and not page._resend_status.text() and page._resend_button.isEnabled()):
            QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
        super().resume_navigation()

    def run_command(self, command: dict[str, str]) -> None:
        """Run the requested configuration scenario without changing the established user actions."""
        if command['action'] != 'configure_diodes':
            super().run_command(command)
            return
        self.last_command = command['id']
        self.pending_id   = command['id']
        self.stage        = 'configure data diode interfaces'

        shells = {'transmitter': self.window.transmitter, 'receiver': self.window.receiver, 'relay': self.window.relay}

        shell    = shells[command['which']]
        scenario = command['method']
        if scenario == 'local':
            self.configure_local_interfaces(shell)
        elif scenario == 'production':
            self.configure_production_interfaces(shell)
        elif scenario == 'validation':
            self.reject_duplicate_and_relative_paths(shell)
        elif scenario == 'damage-serial-settings':
            self.damage_serial_settings(shell, command['text'])
        elif scenario == 'check-reset':
            self.check_reset_serial_settings(shell)
        elif scenario in ('cancel-recovery', 'save-recovery', 'check-recovery'):
            self.configure_recovery_settings(shell, scenario)
        elif scenario == 'drafts':
            self.retain_drafts_and_recover_save_failure(shell)
        elif scenario == 'detected':
            self.select_detected_and_disconnected_devices(shell)
        elif scenario == 'restart':
            self.check_saved_interfaces_after_restart(shell)
        elif scenario == 'local-restart':
            self.check_local_interfaces_after_restart(shell)
        elif scenario == 'check-canceled-recovery':
            self.check_local_interfaces_after_restart(shell, check_serial_defaults=True)
        else:
            raise AssertionError('Unknown data diode configuration scenario')
        self.finish_command()

    def configure_local_interfaces(self, shell: LocalTestProgram) -> None:
        """Apply named simulated lanes, cancel removal, and retain only enabled bridges without writing JSON."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Local interface configuration needs a running backend')
        settings = backend.gateway.settings
        before   = Path(settings.file_name).read_bytes()
        page     = open_diode_page(shell)
        while len(page._interface_cards) > 1:
            remove_interface(page, page._interface_cards[-1], cancel=False)
        first = page._interface_cards[0]
        QTest.keyClick(first._name, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(first._name, 'Unapplied draft')
        link = settings.local_test_output or settings.local_test_input
        if link is None:
            raise AssertionError('The live test stack did not start real configurable diode routes')
        previous = link.interfaces[:]
        close_diode_page(shell)
        page = open_diode_page(shell)
        if (page._save_status.isVisible() or first._name.text() != 'Unapplied draft'
                or link.interfaces[:] != previous or Path(settings.file_name).read_bytes() != before):
            raise AssertionError('Return saved a draft, claimed success, or lost the unsaved interface name')
        QTest.keyClick(first._name, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(first._name, 'Primary diode')
        for name in ('Backup diode', 'Spare diode'):
            card = add_interface(page)
            QTest.keyClicks(card._name, name)
        remove_interface(page, page._interface_cards[-1], cancel=True)
        if first._enabled.isChecked():
            QTest.mouseClick(first._enabled, Qt.MouseButton.LeftButton)
        click_button(page, 'Save')
        expected = [SerialInterfaceSettings('/dev/ttyUSB0', 'Primary diode', False),
                    SerialInterfaceSettings('/dev/ttyUSB1', 'Backup diode', True),
                    SerialInterfaceSettings('/dev/ttyUSB2', 'Spare diode', True)]
        if link.interfaces[:] != expected or page._save_status.text() != 'Applied to local testing.':
            raise AssertionError('Save did not apply the named enabled/disabled local interfaces')
        panel = next(panel for panel in self.window._diode_panels if panel._local_link == link)
        wait_for_diode('enabled simulated bridges', lambda: set(panel._bridges) == {'/dev/ttyUSB1', '/dev/ttyUSB2'})
        QTest.mouseClick(first._enabled, Qt.MouseButton.LeftButton)
        click_button(page, 'Save')
        wait_for_diode('re-enabled primary bridge',
                       lambda: set(panel._bridges) == {'/dev/ttyUSB0', '/dev/ttyUSB1', '/dev/ttyUSB2'})
        if not link.interfaces[0].enabled:
            raise AssertionError('Enabling the primary interface did not reactivate its lane')
        QTest.mouseClick(first._enabled, Qt.MouseButton.LeftButton)
        click_button(page, 'Save')
        wait_for_diode('disabled primary bridge to close',
                       lambda: set(panel._bridges) == {'/dev/ttyUSB1', '/dev/ttyUSB2'})
        if Path(settings.file_name).read_bytes() != before:
            raise AssertionError('Applying local-test interfaces changed production serial settings')
        remove_interface(page, page._interface_cards[-1], cancel=False)
        click_button(page, 'Save')
        wait_for_diode('removed simulator bridge to close', lambda: set(panel._bridges) == {'/dev/ttyUSB1'})
        close_diode_page(shell)

    @staticmethod
    def production_arguments(shell: LocalTestProgram) -> 'LaunchArgumentsTCB | LaunchArgumentsRelay':
        """Select production persistence without attaching the live endpoint workers to physical hardware."""
        arguments = shell.launch_arguments if isinstance(shell, RelayMainWindow) else shell._login_page._launch_arguments
        return replace(arguments, local_test=BoolLocalTest(False),
                       local_test_input=None, local_test_output=None)

    def configure_production_interfaces(self, shell: LocalTestProgram) -> None:
        """Save three real terminal device paths and verify a freshly loaded Gateway uses only the enabled two."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Production configuration needs a running program shell')
        arguments = self.production_arguments(shell)
        settings  = GatewaySettings(arguments)
        settings.set_setting_value('serial_baudrate', TEST_BAUDRATE)
        settings.set_setting_value('serial_error_correction', TEST_ERROR_CORRECTION)
        settings.store_settings()

        with ExitStack() as terminals:
            masters = []
            paths   = []
            for _ in range(3):
                master, slave = pty.openpty()
                terminals.callback(os.close, master)
                terminals.callback(os.close, slave)
                masters.append(master)
                paths.append(os.ttyname(slave))
            expected = [SerialInterfaceSettings(path, f'Serial lane {index + 1}', index < 2)
                        for index, path in enumerate(paths)]
            with patch.object(backend.gateway, 'settings', settings):
                page = open_diode_page(shell)
                while len(page._interface_cards) < 3:
                    add_interface(page)
                for card, interface in zip(page._interface_cards, expected, strict=True):
                    type_custom_interface(card, interface.serial_interface, interface.name)
                remove_interface(page, page._interface_cards[-1], cancel=True)
                QTest.mouseClick(page._interface_cards[-1]._enabled, Qt.MouseButton.LeftButton)
                click_button(page, 'Save')
                if settings.serial_interfaces != expected or page._save_status.text() != 'Saved to serial settings.':
                    raise AssertionError('Production Save did not persist the selected serial interfaces')
                records = [{'serial_interface': entry.serial_interface, 'name': entry.name, 'enabled': entry.enabled}
                           for entry in expected]
                saved = json.loads(Path(settings.file_name).read_text())
                if saved['serial_interfaces'] != records:
                    raise AssertionError('Serial settings did not store the exact paths, names, and enable states')
                if (saved['serial_baudrate'] != TEST_BAUDRATE
                        or saved['serial_error_correction'] != TEST_ERROR_CORRECTION):
                    raise AssertionError('Saving interfaces changed the shared baud rate or error correction')
                publish(self.file(self.side, f'diode_{settings.program_id}'), {'interfaces': json.dumps(records)})
                close_diode_page(shell)
            gateway = Gateway(arguments)
            if (gateway.settings.session_serial_baudrate != TEST_BAUDRATE
                    or gateway.settings.session_serial_error_correction != TEST_ERROR_CORRECTION):
                raise AssertionError('The reloaded Gateway did not use the shared baud rate and error correction')
            payload = b'Configured serial interfaces carry this probe'
            wire    = gateway.add_error_correction(payload)
            if settings.program_id == ProgramID.RX:
                copies: Queue[SerialPacketCopy] = Queue()
                readers = gateway.start_serial_readers(copies)
                try:
                    observed: set[str] = set()
                    deadline = time.monotonic() + SERIAL_PORT_OPEN_TIMEOUT_SECONDS
                    while len(observed) < 2 and time.monotonic() < deadline:
                        for master in masters:
                            os.write(master, wire)
                        QTest.qWait(100)
                        while True:
                            try:
                                copy = copies.get_nowait()
                            except Empty:
                                break
                            if copy.packet != wire or copy.interface.serial_interface not in paths[:2]:
                                raise AssertionError('Receiver used a disabled lane or returned altered serial bytes')
                            observed.add(copy.interface.serial_interface)
                    if observed != set(paths[:2]) or len(readers) != 2:
                        raise AssertionError('Receiver did not read from exactly the two saved enabled interfaces')
                finally:
                    gateway.stop_serial_readers(readers)
                    copies.close()
                    copies.join_thread()
            else:
                try:
                    gateway.send_numbered_packet(payload)
                    for master in masters[:2]:
                        if (not select.select([master], [], [], SERIAL_READ_TIMEOUT_SECONDS)[0]
                                or os.read(master, 65536) != wire):
                            raise AssertionError('A saved enabled serial interface did not transmit the complete probe')
                    if select.select([masters[-1]], [], [], 0.1)[0]:
                        raise AssertionError('A saved disabled interface transmitted serial data')
                finally:
                    gateway.close_serial_outputs()
            gateway.serial_events.close()
            gateway.serial_health_events.close()

    def reject_duplicate_and_relative_paths(self, shell: LocalTestProgram) -> None:
        """Reject relative paths and aliases of both enabled and disabled devices without changing saved settings."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Device-path validation needs a running backend')
        settings = GatewaySettings(self.production_arguments(shell))
        target   = self.installation / f'{settings.program_id}-device'
        alias    = self.installation / f'{settings.program_id}-alias'
        target.touch()
        alias.symlink_to(target)
        before = Path(settings.file_name).read_bytes()
        with patch.object(backend.gateway, 'settings', settings):
            page  = open_diode_page(shell)
            first = page._interface_cards[0]
            type_custom_interface(first, str(target), 'First adapter')
            second = add_interface(page)
            for enabled in (True, False):
                if first._enabled.isChecked() != enabled:
                    QTest.mouseClick(first._enabled, Qt.MouseButton.LeftButton)
                for path in ('relative-device', str(target), str(alias)):
                    type_custom_interface(second, path, 'Duplicate adapter')
                    click_button(page, 'Save')
                    if not second._device_error.isVisible() or page._save_status.isVisible():
                        raise AssertionError(f'Invalid path {path!r}: entered={second.serial_interface!r}, '
                                             f'error_visible={second._device_error.isVisible()}, '
                                             f'error={second._device_error.text()!r}, '
                                             f'status_visible={page._save_status.isVisible()}, '
                                             f'status={page._save_status.text()!r}')
                    if Path(settings.file_name).read_bytes() != before:
                        raise AssertionError('Rejected device input changed persisted serial settings')
            type_custom_interface(second, str(self.installation / 'unplugged-adapter'), 'Disconnected adapter')
            click_button(page, 'Save')
            if page._save_status.text() != 'Saved to serial settings.':
                raise AssertionError('A valid absolute path was rejected merely because its device was disconnected')
            close_diode_page(shell)

    def damage_serial_settings(self, shell: LocalTestProgram, record: str) -> None:
        """Inject one invalid interface record for the next launch to recover."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Serial settings corruption needs a saved installation')
        settings = backend.gateway.settings
        path     = Path(settings.file_name)

        device = self.installation / f'{settings.program_id}-adapter'
        alias  = self.installation / f'{settings.program_id}-alias'
        device.touch()
        if not alias.is_symlink():
            alias.symlink_to(device)

        adapter   = {'serial_interface': str(device), 'name': 'Adapter', 'enabled': True}
        duplicate = {'serial_interface': str(alias), 'name': 'Disabled alias', 'enabled': False}

        invalid_records = {
            'enable state': [{**adapter, 'enabled': 'yes'}],
            'baud rate': [{**adapter, 'serial_baudrate': TEST_BAUDRATE}],
            'error correction': [{**adapter, 'serial_error_correction': TEST_ERROR_CORRECTION}],
            'disabled alias': [adapter, duplicate],
        }
        edited = settings.to_dict()
        edited.update(serial_baudrate=TEST_BAUDRATE, serial_error_correction=TEST_ERROR_CORRECTION,
                      serial_interfaces=invalid_records[record])
        path.write_text(json.dumps(edited))

    @staticmethod
    def check_reset_serial_settings(shell: LocalTestProgram) -> None:
        """Dismiss the real startup warning and check the displayed and saved defaults."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Serial settings reset needs a running program')
        settings = backend.gateway.settings
        warnings = [dialog for dialog in shell.findChildren(SerialInterfaceDialog) if dialog.isVisible()]
        expected = (f"Invalid JSON format in '{settings.file_name}'.\n"
                    'Serial interface settings have been set to default values.')
        if len(warnings) != 1 or warnings[0].message.text() != expected:
            raise AssertionError(f'{settings.program_id}: opening TFC did not display its serial settings reset warning')
        click_button(warnings[0], 'Close')

        expected_settings: dict[str, object] = {**settings.defaults, 'serial_interfaces': []}
        if settings.program_id in (ProgramID.TX, ProgramID.RP):
            expected_settings['require_resends'] = settings.require_resends
        saved = json.loads(Path(settings.file_name).read_text())
        if saved != expected_settings:
            raise AssertionError(f'{settings.program_id}: expected reset serial settings {expected_settings!r}, got {saved!r}')

        page = open_diode_page(shell)
        if (page._baudrate.currentData() != DEFAULT_BAUDRATE
                or page._error_correction.text() != str(DEFAULT_CORRECTION)):
            raise AssertionError('Configure Data Diode did not show the reset baud rate and error correction')
        close_diode_page(shell)

    def configure_recovery_settings(self, shell: LocalTestProgram, scenario: str) -> None:
        """Cancel or save matched recovery settings and select the backup diode."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Serial recovery needs a running program')
        settings = backend.gateway.settings
        link     = settings.local_test_output or settings.local_test_input
        if link is None:
            raise AssertionError('Serial recovery needs a socket-backed diode link')
        path = Path(settings.file_name)
        page = open_diode_page(shell)
        if scenario == 'check-recovery':
            if (page._baudrate.currentData() != TEST_BAUDRATE
                    or page._error_correction.text() != str(TEST_ERROR_CORRECTION)
                    or settings.session_serial_baudrate != TEST_BAUDRATE
                    or settings.session_serial_error_correction != TEST_ERROR_CORRECTION):
                raise AssertionError('TFC did not reopen with the saved baud rate and error correction')
        else:
            index = page._baudrate.findText(f'{TEST_BAUDRATE} bauds')
            if index < 0:
                raise AssertionError('Serial baud rate did not offer 38400 bauds')
            QTest.keyClick(page._baudrate, Qt.Key.Key_Home)
            for _ in range(index):
                QTest.keyClick(page._baudrate, Qt.Key.Key_Down)
            page._error_correction.selectAll()
            QTest.keyClicks(page._error_correction, str(TEST_ERROR_CORRECTION))

        # Local-test interfaces are session-only, so select the backup again after reopening.
        before     = path.read_bytes()
        interfaces = link.interfaces[:]
        primary    = page._interface_cards[0]

        # Relay and Receiver share the destination link in local testing.
        if len(page._interface_cards) == 1:
            backup = add_interface(page)
            QTest.keyClicks(backup._name, 'Backup diode')
        else:
            backup = page._interface_cards[1]
        if primary._enabled.isChecked():
            QTest.mouseClick(primary._enabled, Qt.MouseButton.LeftButton)
        if primary._enabled.isChecked() or not backup._enabled.isChecked():
            raise AssertionError('The interface switches did not leave only the backup diode enabled')

        click_button(page, 'Save')
        if scenario != 'check-recovery':
            warning = page._save_confirmation.popover
            if warning is None or not warning.isVisible() or not any(
                    'All three devices must use same baud rate and error correction' in label.text()
                    for label in warning.findChildren(QLabel)):
                raise AssertionError('Save did not warn that all three programs need matching serial settings')
            if path.read_bytes() != before or link.interfaces[:] != interfaces or page._save_status.isVisible():
                raise AssertionError('The serial draft took effect before the warning was answered')
            click_button(warning, 'Cancel' if scenario == 'cancel-recovery' else 'Yes')

        if scenario == 'cancel-recovery':
            if (path.read_bytes() != before or link.interfaces[:] != interfaces
                    or page._save_status.isVisible() or page._save_confirmation.is_open()):
                raise AssertionError('Cancel applied the draft or claimed a save')
        else:
            status = ('Applied to local testing.' if scenario == 'check-recovery'
                      else 'Saved to serial settings. Restart this program to apply baud rate and error correction.')
            if not page._save_status.isVisible() or page._save_status.text() != status:
                raise AssertionError('Configure Data Diode did not confirm the change')
            saved = json.loads(path.read_text())
            if (saved['serial_baudrate'] != TEST_BAUDRATE
                    or saved['serial_error_correction'] != TEST_ERROR_CORRECTION
                    or saved['serial_interfaces'] != json.loads(before)['serial_interfaces']):
                raise AssertionError('Save did not persist the serial choices while keeping simulated paths out of JSON')
            if link.interfaces[:] != [primary.settings(), backup.settings()]:
                raise AssertionError('Save did not apply the primary and backup interface switches')
            panel = next(panel for panel in self.window._diode_panels if panel._local_link == link)
            wait_for_diode('only the enabled backup bridge', lambda: set(panel._bridges) == {'/dev/ttyUSB1'})
        close_diode_page(shell)

    def retain_drafts_and_recover_save_failure(self, shell: LocalTestProgram) -> None:
        """Keep unsaved edits across Return and preserve the old file and runtime state when atomic saving fails."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Serial settings save needs a running backend')
        settings = GatewaySettings(self.production_arguments(shell))
        before   = Path(settings.file_name).read_bytes()
        previous = settings.serial_interfaces[:]
        with patch.object(backend.gateway, 'settings', settings):
            page = open_diode_page(shell)
            type_custom_interface(page._interface_cards[0], str(self.installation / 'disconnected-device'), 'Kept draft')
            close_diode_page(shell)
            page = open_diode_page(shell)
            if page._save_status.isVisible() or Path(settings.file_name).read_bytes() != before:
                raise AssertionError('Return claimed a save or wrote the unapproved interface draft')
            with patch('src.database.db_settings_gateway.os.replace', side_effect=OSError('test write failure')):
                click_button(page, 'Save')
            if (not page._save_status.text().startswith('Could not save serial interfaces:')
                    or settings.serial_interfaces != previous or Path(settings.file_name).read_bytes() != before
                    or page._interface_cards[0]._name.text() != 'Kept draft'):
                raise AssertionError('A failed save lost the draft, changed runtime settings, or overwrote the previous file')
            click_button(page, 'Save')
            reloaded = GatewaySettings(self.production_arguments(shell))
            if (page._save_status.text() != 'Saved to serial settings.'
                    or reloaded.serial_interfaces != [card.settings() for card in page._interface_cards]):
                raise AssertionError('Retry did not persist the retained interface draft')
            close_diode_page(shell)

    def select_detected_and_disconnected_devices(self, shell: LocalTestProgram) -> None:
        """Select an enumerated USB adapter, cancel UART authentication, then retain its unplugged custom path."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Device enumeration needs a running backend')
        settings = GatewaySettings(self.production_arguments(shell))
        with patch.object(backend.gateway, 'settings', settings), \
             patch('src.gui.common.widgets.serial_interface_card.list_ports.comports',
                   return_value=[ListPortInfo('/dev/ttyUSB77'), ListPortInfo('/dev/ttyS7')]):
            page = open_diode_page(shell)
            card = page._interface_cards[0]
            if card._device_choice.findText('/dev/ttyUSB77') < 0 or card._device_choice.findText('/dev/ttyS7') >= 0:
                raise AssertionError('Detected USB devices or unidentified built-in UARTs were listed incorrectly')
            card._device_choice.setCurrentText('/dev/ttyUSB77')
            if card.serial_interface != '/dev/ttyUSB77' or not card._device_path.isReadOnly():
                raise AssertionError('Selecting a detected adapter did not retain its exact read-only device path')
            card._serial_scan.setProgram(sys.executable)
            card._serial_scan.setArguments(['-c', 'raise SystemExit(126)'])
            QTest.mouseClick(card._refresh_button, Qt.MouseButton.LeftButton)
            wait_for_diode('cancelled UART scan', lambda: card._refresh_button.isEnabled())
            if 'cancelled' not in card._device_error.text() or card.serial_interface != '/dev/ttyUSB77':
                raise AssertionError('Cancelling UART authentication lost the selected adapter or omitted its warning')
            click_button(page, 'Save')
            with patch('src.gui.common.widgets.serial_interface_card.list_ports.comports', return_value=[]):
                card._serial_scan.setArguments(['-c', 'print("serinfo:1.0 driver revision:\\n7: uart:16550A")'])
                QTest.mouseClick(card._refresh_button, Qt.MouseButton.LeftButton)
                wait_for_diode('device refresh after disconnection', lambda: card._refresh_button.isEnabled())
            if card.serial_interface != '/dev/ttyUSB77' or card._device_choice.currentText() != 'Custom':
                raise AssertionError('Refreshing after disconnection discarded the saved device path')
            close_diode_page(shell)

    def check_saved_interfaces_after_restart(self, shell: LocalTestProgram) -> None:
        """Reload production settings after a full application restart and retain even disconnected devices."""
        backend = shell.backend
        if backend is None:
            raise AssertionError('Restart verification needs the restored backend')
        settings = GatewaySettings(self.production_arguments(shell))
        record   = self.required_record(self.side, f'diode_{settings.program_id}')
        expected = [SerialInterfaceSettings.from_dict(value) for value in json.loads(record['interfaces'])]
        if settings.serial_baudrate != TEST_BAUDRATE or settings.serial_error_correction != TEST_ERROR_CORRECTION:
            raise AssertionError('Application restart changed the shared baud rate or error correction')
        with patch.object(backend.gateway, 'settings', settings):
            page = open_diode_page(shell)
            if [card.settings() for card in page._interface_cards] != expected:
                raise AssertionError('Application restart changed saved interface names, paths, or enable states')
            if page._save_status.isVisible():
                raise AssertionError('Opening restored configuration claimed a new Save')
            close_diode_page(shell)

    @staticmethod
    def check_local_interfaces_after_restart(shell: LocalTestProgram, *, check_serial_defaults: bool = False) -> None:
        """Start local simulation with its default lane rather than persisting simulated devices as production settings."""
        page = open_diode_page(shell)
        if [card.settings() for card in page._interface_cards] != [SerialInterfaceSettings('/dev/ttyUSB0', '', True)]:
            raise AssertionError('Restart persisted local-only interface drafts or failed to recreate its default lane')
        if check_serial_defaults and (page._baudrate.currentData() != DEFAULT_BAUDRATE
                                      or page._error_correction.text() != str(DEFAULT_CORRECTION)):
            raise AssertionError('Reopening TFC applied the canceled baud rate or error correction')
        close_diode_page(shell)
