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

import unittest

from unittest.mock import Mock, patch

from PySide6.QtCore import QByteArray, QCoreApplication, QEvent, QProcess
from PySide6.QtGui import QHideEvent
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.serial_interface_card import SerialInterfaceCard, SerialInterfaceRemovePopover


class TestSerialInterfaceCard(unittest.TestCase):
    """Test device selection, validation, and asynchronous UART discovery."""

    app: QCoreApplication

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for widget lifetimes."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Isolate hardware enumeration and device reservations."""
        self.ports = patch('src.gui.common.widgets.serial_interface_card.list_ports.comports',
                           return_value=[Mock(device='/dev/ttyUSB0'), Mock(device='/dev/ttyS0'),
                                         Mock(device='/dev/ttySx'), Mock(device='/dev/ttyUSB0')])
        self.ports.start()
        self.addCleanup(self.ports.stop)
        self.available = Mock(return_value=True)
        self.card = SerialInterfaceCard(self.available)

    def tearDown(self) -> None:
        """Release cards and deferred widget deletions."""
        self.card.close()
        self.card.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_detected_custom_and_empty_selections(self) -> None:
        """Filter unidentified UARTs and switch between detected and custom paths."""
        choice = self.card._device_choice
        self.assertEqual([choice.itemText(i) for i in range(choice.count())],
                         ['/dev/ttySx', '/dev/ttyUSB0', 'Custom'])
        self.assertEqual(choice.currentIndex(), -1)
        self.assertTrue(self.card._device_path.isReadOnly())
        choice.setCurrentIndex(choice.findText('/dev/ttyUSB0'))
        self.assertEqual(self.card.serial_interface, '/dev/ttyUSB0')
        self.assertTrue(self.card._device_path.isReadOnly())
        choice.setCurrentIndex(choice.count() - 1)
        self.card._device_path.setText('/dev/custom')
        self.assertFalse(self.card._device_path.isReadOnly())
        self.card._list_devices()
        self.assertEqual(choice.currentText(), 'Custom')
        self.assertEqual(self.card.serial_interface, '/dev/custom')
        choice.setCurrentIndex(-1)
        self.assertEqual(self.card.serial_interface, '')
        self.assertTrue(self.card._device_path.isReadOnly())

    def test_refresh_retains_detected_and_unplugged_selections(self) -> None:
        """Keep the selected path when enumeration changes or fails."""
        settings = SerialInterfaceSettings('/dev/ttyUSB0', 'Diode', False)
        self.card.set_settings(settings)
        self.assertEqual(self.card.settings(), settings)
        self.assertFalse(self.card._device_settings.isEnabled())
        self.card._list_devices()
        self.assertEqual(self.card._device_choice.currentText(), '/dev/ttyUSB0')
        with patch('src.gui.common.widgets.serial_interface_card.list_ports.comports', return_value=[]):
            self.card._list_devices()
        self.assertEqual(self.card._device_choice.currentText(), 'Custom')
        self.assertEqual(self.card.serial_interface, '/dev/ttyUSB0')
        with patch('src.gui.common.widgets.serial_interface_card.list_ports.comports', side_effect=OSError):
            self.card._list_devices()
        self.assertIn('Could not list', self.card._device_error.text())
        self.assertFalse(self.card._device_error.isHidden())

    def test_duplicate_selection_restores_previous_detected_custom_or_empty_choice(self) -> None:
        """Reject reserved devices without losing an existing draft."""
        for previous in ('/dev/ttySx', '/dev/custom', ''):
            with self.subTest(previous=previous):
                self.available.return_value = True
                if previous:
                    self.card.set_settings(SerialInterfaceSettings(previous, '', True))
                else:
                    self.card._device_choice.setCurrentIndex(-1)
                self.available.return_value = False
                self.card._device_choice.setCurrentIndex(self.card._device_choice.findText('/dev/ttyUSB0'))
                self.assertEqual(self.card.serial_interface, previous)
                self.assertEqual(self.card._device_path.isReadOnly(), previous != '/dev/custom')

    def test_validation_reports_invalid_and_duplicate_paths(self) -> None:
        """Validate drafts only on request and retain the saved names and flags."""
        self.assertFalse(self.card.validate_selection())
        self.assertIn('absolute', self.card._device_error.text())
        self.card.set_settings(SerialInterfaceSettings('/dev/unplugged', 'Diode', True))
        self.available.return_value = False
        self.assertFalse(self.card.validate_selection())
        self.assertIn('already selected', self.card._device_error.text())
        self.available.return_value = True
        self.assertTrue(self.card.validate_selection())
        self.assertTrue(self.card._device_error.isHidden())

    def test_mock_devices_never_enumerate_hardware_and_override_stored_paths(self) -> None:
        """Keep simulator paths fixed while preserving interface names and flags."""
        with patch('src.gui.common.widgets.serial_interface_card.list_ports.comports') as ports:
            card = SerialInterfaceCard(self.available, mock_number=2)
            card.set_settings(SerialInterfaceSettings('/dev/old', 'Simulator', False))
            self.assertEqual(card.settings(), SerialInterfaceSettings('/dev/ttyUSB2', 'Simulator', False))
            self.assertFalse(card._device_choice.isEnabled())
            self.assertTrue(card._refresh_button.isHidden())
            card.set_mock_number(1)
            self.assertEqual(card.serial_interface, '/dev/ttyUSB1')
            card.deleteLater()
        ports.assert_not_called()

    def test_scan_start_and_success_refresh_known_uart_ports(self) -> None:
        """Launch one scan at a time and apply only identified UART devices."""
        scan = Mock(spec=QProcess)
        scan.state.return_value = QProcess.ProcessState.NotRunning
        scan.readAllStandardOutput.return_value = QByteArray(b'serinfo:1.0\n0: uart:16550A\n')
        self.card._serial_scan = scan
        self.card.refresh_devices()
        scan.start.assert_called_once_with()
        self.assertFalse(self.card._refresh_button.isEnabled())
        self.assertEqual(self.card._refresh_button.text(), 'Checking…')
        scan.state.return_value = QProcess.ProcessState.Running
        self.card.refresh_devices()
        scan.start.assert_called_once_with()
        self.card._serial_scan_finished(0, QProcess.ExitStatus.NormalExit)
        self.assertTrue(self.card._refresh_button.isEnabled())
        self.assertEqual(self.card._refresh_button.text(), 'Refresh')
        self.assertGreaterEqual(self.card._device_choice.findText('/dev/ttyS0'), 0)
        scan.state.return_value = QProcess.ProcessState.NotRunning

    def test_scan_failures_keep_the_selected_device(self) -> None:
        """Report cancellation, crashes, invalid output, and launch failures."""
        self.card.set_settings(SerialInterfaceSettings('/dev/ttyUSB0', '', True))
        scan = Mock(spec=QProcess)
        scan.state.return_value = QProcess.ProcessState.NotRunning
        self.card._serial_scan = scan
        for code, status, message in ((126, QProcess.ExitStatus.NormalExit, 'cancelled'),
                                      (1, QProcess.ExitStatus.NormalExit, 'Could not read'),
                                      (0, QProcess.ExitStatus.CrashExit, 'Could not read')):
            with self.subTest(code=code, status=status):
                self.card._serial_scan_finished(code, status)
                self.assertIn(message, self.card._device_error.text())
                self.assertEqual(self.card.serial_interface, '/dev/ttyUSB0')
        for output in (b'invalid', b'\xff'):
            scan.readAllStandardOutput.return_value = QByteArray(output)
            self.card._serial_scan_finished(0, QProcess.ExitStatus.NormalExit)
            self.assertIn('valid UART', self.card._device_error.text())
        self.card._device_error.hide()
        self.card._serial_scan_error(QProcess.ProcessError.Crashed)
        self.assertTrue(self.card._device_error.isHidden())
        self.card._serial_scan_error(QProcess.ProcessError.FailedToStart)
        self.assertIn('Could not start Polkit', self.card._device_error.text())
        self.assertFalse(self.card._device_error.isHidden())

    def test_hiding_and_removal_stop_scans_before_deleting_cards(self) -> None:
        """Defer deletion until a running scan finishes or fails to start."""
        scan = Mock(spec=QProcess)
        scan.state.return_value = QProcess.ProcessState.Running
        self.card._serial_scan = scan
        self.card.hideEvent(QHideEvent())
        scan.kill.assert_called_once_with()
        with patch.object(self.card, self.card.deleteLater.__name__) as delete:
            self.card.remove()
            scan.finished.connect.assert_called_once_with(delete)
            scan.errorOccurred.connect.assert_called_once_with(self.card._delete_after_scan_start_failure)
            delete.assert_not_called()
            self.card._delete_after_scan_start_failure(QProcess.ProcessError.Crashed)
            delete.assert_not_called()
            self.card._delete_after_scan_start_failure(QProcess.ProcessError.FailedToStart)
            delete.assert_called_once_with()
            scan.state.return_value = QProcess.ProcessState.NotRunning
            self.card.remove()
            self.assertEqual(delete.call_count, 2)
        self.card.hideEvent(QHideEvent())
        self.assertEqual(scan.kill.call_count, 2)

    def test_remove_confirmation_names_device_and_emits_only_on_confirmation(self) -> None:
        """Distinguish cancellation and confirmation for named and unnamed devices."""
        owner = QWidget()
        for path in ('/dev/ttyUSB0', ''):
            popover = SerialInterfaceRemovePopover(owner, path)
            confirmed = Mock()
            popover.removal_confirmed.connect(confirmed)
            labels = [label.text() for label in popover.findChildren(QLabel)]
            self.assertTrue(any((path or 'unconfigured') in label for label in labels))
            buttons = {button.text(): button for button in popover.findChildren(ActionButton)}
            popover.show()
            buttons['Cancel'].click()
            confirmed.assert_not_called()
            popover.show()
            buttons['Remove'].click()
            confirmed.assert_called_once_with()
            self.assertFalse(popover.isVisible())
        owner.deleteLater()
