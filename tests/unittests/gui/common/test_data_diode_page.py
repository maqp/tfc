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

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSize, Qt
from PySide6.QtGui import QHideEvent, QResizeEvent
from PySide6.QtWidgets import QApplication, QLabel

from src.common.exceptions import SoftError
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.statics import ProgramName
from src.database.db_settings_gateway import GatewaySettings
from src.gui.common.data_diode_page import DataDiodePage, SerialSettingsWarning
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.gateway_info import InfoLine
from src.gui.common.widgets.serial_interface_card import SerialInterfaceRemovePopover


class TestDataDiodePage(unittest.TestCase):
    """Test serial drafts, backend persistence, and removal confirmations."""

    app: QCoreApplication

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for widget lifetimes."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a page without reading hardware or writing settings files."""
        self.ports = patch('src.gui.common.widgets.serial_interface_card.list_ports.comports', return_value=[])
        self.ports.start()
        self.addCleanup(self.ports.stop)
        self.page = DataDiodePage(ProgramName.TRANSMITTER)
        self.settings = Mock(spec=GatewaySettings, serial_baudrate=19200, serial_error_correction=5)
        self.settings.local_testing_mode = False
        self.settings.local_test_output = None
        self.settings.local_test_input = None
        self.settings.serial_interfaces = [SerialInterfaceSettings('/dev/ttyUSB0', 'Diode', True)]

    def tearDown(self) -> None:
        """Dismiss popovers and release all child widgets."""
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_loading_settings_preserves_drafts_until_backend_changes(self) -> None:
        """Load settings from the backend once and replace drafts when switching backends."""
        self.assertFalse(self.page._save_button.isEnabled())
        self.page._request_save()
        self.settings.save_serial_interfaces.assert_not_called()
        self.page.set_settings(self.settings)
        self.assertTrue(self.page._save_button.isEnabled())
        card = self.page._interface_cards[0]
        self.assertEqual(card.settings(), self.settings.serial_interfaces[0])
        card._name.setText('Draft')
        self.page.set_settings(self.settings)
        self.assertIs(self.page._interface_cards[0], card)
        self.assertEqual(card.settings().name, 'Draft')
        replacement = Mock(spec=GatewaySettings, serial_baudrate=38400, serial_error_correction=8)
        replacement.local_testing_mode = False
        replacement.local_test_output = None
        replacement.local_test_input = None
        replacement.serial_interfaces = []
        replacement.session_serial_interface = None
        self.page.set_settings(replacement)
        self.assertEqual(len(self.page._interface_cards), 1)
        self.assertEqual(self.page._interface_cards[0].serial_interface, '')
        self.assertEqual(self.page._baudrate.currentData(), 38400)
        self.assertEqual(self.page._error_correction.text(), '8')

        self.settings.serial_interfaces = []
        self.settings.session_serial_interface = '/dev/ttyUSB7'
        self.page.set_settings(self.settings)
        self.assertEqual(self.page._interface_cards[0].serial_interface, '/dev/ttyUSB7')
        self.assertEqual(self.settings.serial_interfaces, [])
        self.settings.save_serial_interfaces.assert_not_called()

    def test_local_testing_uses_output_input_or_fallback_interfaces(self) -> None:
        """Load the active local link and use fixed numbered simulator devices."""
        interfaces = [SerialInterfaceSettings('/dev/old', 'Local', False)]
        for link in ('output', 'input', 'fallback'):
            with self.subTest(link=link):
                settings = Mock(spec=GatewaySettings, serial_baudrate=19200, serial_error_correction=5)
                settings.local_testing_mode = True
                settings.local_test_output = Mock(interfaces=interfaces) if link == 'output' else None
                settings.local_test_input = Mock(interfaces=interfaces) if link == 'input' else None
                settings.local_test_interfaces = interfaces
                settings.serial_interfaces = []
                self.page.set_settings(settings)
                self.assertEqual(self.page._interface_cards[0].settings(),
                                 SerialInterfaceSettings('/dev/ttyUSB0', 'Local', False))
                self.page._save_button.click()
                self.assertEqual(self.page._save_status.text(), 'Applied to local testing.')
        page = DataDiodePage(ProgramName.TRANSMITTER, local_testing=True)
        self.assertEqual(page._interface_cards[0].serial_interface, '/dev/ttyUSB0')
        page.deleteLater()

    def test_save_validates_all_cards_before_persisting(self) -> None:
        """Report validation on every invalid card without saving a partial list."""
        self.page.set_settings(self.settings)
        first = self.page._interface_cards[0]
        first._device_path.setText('relative')
        second = self.page._add_interface()
        self.page._request_save()
        self.settings.save_serial_interfaces.assert_not_called()
        self.assertFalse(first._device_error.isHidden())
        self.assertFalse(second._device_error.isHidden())
        first.set_settings(SerialInterfaceSettings('/dev/ttyUSB0', 'First', True))
        second.set_settings(SerialInterfaceSettings('/dev/ttyUSB1', 'Second', False))
        self.page._save_button.click()
        self.settings.save_serial_interfaces.assert_called_once_with([first.settings(), second.settings()])
        self.assertEqual(self.page._save_status.text(), 'Saved to serial settings.')
        self.assertFalse(self.page._save_status.isHidden())
        first.settings_edited.emit()
        self.assertTrue(self.page._save_status.isHidden())

    def test_save_reports_backend_failures_without_claiming_success(self) -> None:
        """Display persistence and validation failures returned by the backend."""
        self.page.set_settings(self.settings)
        for error in (EOFError('closed'), OSError('disk full'), ValueError('invalid interfaces')):
            with self.subTest(error=error):
                self.settings.save_serial_interfaces.side_effect = error
                self.page._request_save()
                self.assertEqual(self.page._save_status.text(), f'Could not save serial interfaces: {error}')
                self.assertFalse(self.page._save_status.isHidden())

    def test_serial_settings_require_confirmation_even_without_a_configured_interface(self) -> None:
        """Keep the saved values on Cancel and anchor the warning to Save on every attempt."""
        self.settings.serial_interfaces = []
        self.settings.session_serial_interface = None
        self.page.set_settings(self.settings)
        self.page.resize(800, 600)
        self.page.show()
        self.page._baudrate.setCurrentIndex(self.page._baudrate.findData(38400))
        self.page._error_correction.setText('8')

        self.page._save_button.click()
        popover = self.page._save_confirmation.popover
        assert isinstance(popover, SerialSettingsWarning)
        save     = self.page._save_button
        save_tip = save.mapTo(self.page, QPoint(save.width() // 2, save.height()))
        self.assertGreaterEqual(popover.y(), save_tip.y())
        self.assertGreater(popover._arrow_tip_x, popover.width() // 2)
        self.assertEqual(popover.x() + popover._arrow_tip_x, save_tip.x())
        self.assertEqual(
            [label.text() for label in popover.findChildren(QLabel)],
            ['Warning: All three devices must use same baud rate and error correction value. '
             "These settings are controlled from Transmitter Program's settings. "
             'You should only edit the settings here if a packet drop caused the settings to become inconsistent '
             'across devices and data can no longer pass through. Are you sure you want to apply settings?'])
        cancel, yes = popover.findChildren(ActionButton)
        self.assertEqual((cancel.text(), cancel.property('role'), cancel.property('variant')),
                         ('Cancel', 'neutralAction', None))
        self.assertEqual((yes.text(), yes.property('role'), yes.property('variant')),
                         ('Yes', 'neutralAction', 'danger'))
        self.settings.save_serial_settings.assert_not_called()
        cancel.click()
        self.assertFalse(self.page._save_confirmation.is_open())
        self.settings.save_serial_settings.assert_not_called()

        save.click()
        popover = self.page._save_confirmation.popover
        assert isinstance(popover, SerialSettingsWarning)
        popover.findChildren(ActionButton)[1].click()
        self.settings.save_serial_settings.assert_called_once_with(38400, 8, interfaces=None)
        self.settings.save_serial_interfaces.assert_not_called()
        self.assertIn('Restart this program', self.page._save_status.text())

    def test_serial_settings_save_validates_interface_edits_and_keeps_drafts_on_failure(self) -> None:
        """Validate the full draft and report a failed combined save."""
        self.page.set_settings(self.settings)
        self.page._error_correction.setText('8')
        card = self.page._add_interface()
        self.page._save_button.click()
        self.assertFalse(self.page._save_confirmation.is_open())
        self.assertFalse(card._device_error.isHidden())
        card.set_settings(SerialInterfaceSettings('/dev/ttyUSB1', 'Spare', True))

        self.settings.save_serial_settings.side_effect = OSError('disk full')
        self.page._save_button.click()
        popover = self.page._save_confirmation.popover
        assert isinstance(popover, SerialSettingsWarning)
        popover.accept()
        self.settings.save_serial_settings.assert_called_once_with(
            19200, 8, interfaces=[self.settings.serial_interfaces[0], card.settings()])
        self.assertEqual(self.page._save_status.text(), 'Could not save serial settings: disk full')
        self.assertEqual(self.page._error_correction.text(), '8')

    def test_serial_correction_rejects_invalid_drafts_before_confirmation(self) -> None:
        """Keep the text available for correction and show the appropriate validation message."""
        self.page.set_settings(self.settings)
        self.page._error_correction.setText('8.5')
        self.page._save_button.click()
        self.assertIn('must be a whole number', self.page._save_status.text())
        self.assertEqual(self.page._error_correction.text(), '8.5')
        self.assertFalse(self.page._save_confirmation.is_open())
        self.settings.validate_serial_error_correction_value.assert_not_called()

        self.settings.validate_serial_error_correction_value.side_effect = SoftError('Choose a value from 1 to 127.')
        self.page._error_correction.setText('128')
        self.page._save_button.click()
        self.assertIn('Choose a value from 1 to 127.', self.page._save_status.text())
        self.assertFalse(self.page._save_confirmation.is_open())
        self.settings.save_serial_settings.assert_not_called()
        self.settings.save_serial_interfaces.assert_not_called()

    def test_serial_settings_confirmation_closes_when_save_is_clicked_again_or_values_change(self) -> None:
        """Discard a pending confirmation without writing the serial settings."""
        self.page.set_settings(self.settings)
        self.page._error_correction.setText('8')
        self.page._save_button.click()
        self.assertTrue(self.page._save_confirmation.is_open())
        self.page._save_button.click()
        self.assertFalse(self.page._save_confirmation.is_open())
        self.page._save_button.click()
        self.page._error_correction.setText('9')
        self.assertFalse(self.page._save_confirmation.is_open())
        self.settings.save_serial_settings.assert_not_called()

    def test_device_reservations_include_disabled_cards_and_resolved_aliases(self) -> None:
        """Reject duplicate resolved devices while ignoring invalid unsaved paths."""
        self.page.set_settings(self.settings)
        first = self.page._interface_cards[0]
        second = self.page._add_interface()
        second.set_settings(SerialInterfaceSettings('/dev/ttyUSB1', '', False))
        self.assertTrue(self.page._device_is_available(first, '/dev/ttyUSB0'))
        self.assertFalse(self.page._device_is_available(first, '/dev/./ttyUSB1'))
        for path in ('relative', '/dev/invalid\x00'):
            second._device_path.setText(path)
            self.assertTrue(self.page._device_is_available(first, '/dev/ttyUSB0'))

    def test_removal_requires_confirmation_and_rechecks_changed_path(self) -> None:
        """Toggle confirmations and renew consent when the selected device changes."""
        self.page.set_settings(self.settings)
        card = self.page._interface_cards[0]
        card.remove_button.click()
        self.assertTrue(self.page._remove_confirmation.is_open_for(card.remove_button))
        card.remove_button.click()
        self.assertFalse(self.page._remove_confirmation.is_open())
        card.remove_button.click()
        card._device_path.setText('/dev/changed')
        popover = self.page._remove_confirmation.popover
        assert isinstance(popover, SerialInterfaceRemovePopover)
        popover._confirm_removal()
        self.assertIn(card, self.page._interface_cards)
        replacement = self.page._remove_confirmation.popover
        assert isinstance(replacement, SerialInterfaceRemovePopover)
        replacement._confirm_removal()
        self.assertEqual(self.page._interface_cards, [])

    def test_local_removal_renumbers_remaining_simulator_cards(self) -> None:
        """Release removed paths and keep local interface numbers consecutive."""
        self.settings.local_testing_mode = True
        self.settings.local_test_interfaces = self.settings.serial_interfaces
        self.page.set_settings(self.settings)
        first = self.page._interface_cards[0]
        second = self.page._add_interface()
        self.assertEqual(second.serial_interface, '/dev/ttyUSB1')
        self.page._remove_interface(first, first.serial_interface)
        self.assertEqual(second.serial_interface, '/dev/ttyUSB0')

    def test_remove_before_settings_and_page_events(self) -> None:
        """Allow draft removal and maintain confirmation placement and lifetime."""
        card = self.page._interface_cards[0]
        self.page._remove_interface(card, card.serial_interface)
        self.assertEqual(self.page._interface_cards, [])
        card = self.page._add_interface()
        self.page._request_remove_interface(card)
        with patch.object(self.page._remove_confirmation, self.page._remove_confirmation.position.__name__) as position:
            self.page.resizeEvent(QResizeEvent(QSize(800, 600), QSize(640, 480)))
        position.assert_called_once_with()
        self.page.hideEvent(QHideEvent())
        self.assertFalse(self.page._remove_confirmation.is_open())

    def test_connection_details_replace_rows_and_toggle_visibility(self) -> None:
        """Render backend strings as selectable plain text and replace stale rows."""
        self.page.set_connection_details([InfoLine('Connection', '<serial>'), InfoLine('Baud', '9600')])
        self.assertEqual(self.page._details_form.rowCount(), 2)
        item = self.page._details_form.itemAt(1)
        assert item is not None
        value = item.widget()
        assert isinstance(value, QLabel)
        self.assertEqual(value.text(), '<serial>')
        self.assertEqual(value.textFormat(), Qt.TextFormat.PlainText)
        self.page._details_toggle.setChecked(True)
        self.assertFalse(self.page._details_content.isHidden())
        self.assertEqual(self.page._details_toggle.arrowType(), Qt.ArrowType.DownArrow)
        self.page._details_toggle.setChecked(False)
        self.assertTrue(self.page._details_content.isHidden())
        self.assertEqual(self.page._details_toggle.arrowType(), Qt.ArrowType.RightArrow)
        self.page.set_connection_details([InfoLine('Updated', 'value')])
        self.assertEqual(self.page._details_form.rowCount(), 1)
