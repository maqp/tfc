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

from tempfile import TemporaryDirectory
from typing import ClassVar, cast
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QObject, QPoint, QPointF, Qt, QTimer
from PySide6.QtGui import QMouseEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QLineEdit, QWidget

from src.backend.transmitter.key_exchanges.pre_shared_key import PSKContactAddDisplay, PSKExportDirectoryStatus
from src.common.crypto.password import Password
from src.gui.common.theme.colors import ACCENT_MUTED, BG_INPUT_FIELD, WHITE
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog, PSKPasswordPopover
from tests.factories import create_contact


MODULE = 'src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup'


class TestPSKSetup(unittest.TestCase):
    """Verify physical export precedes Receiver delivery and passwords follow native workflow ownership."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real form edits, modeless pickers and confirmation signals."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build an embedded PSK dialog with distinct local and contact account projections."""
        self.root = QWidget()
        self.root.resize(1200, 800)
        self.pane = QWidget(self.root)
        self.pane.setGeometry(760, 60, 440, 600)
        self.backend = Mock(spec=TransmitterBackend)
        self.address = create_contact().onion_address
        self.user_address = create_contact('Local address').onion_address
        self.display = PSKContactAddDisplay('Backend Alice', self.user_address, self.address,
                                           '/media/usb/Alice.psk', 'Encrypted printable PSK')
        self.backend.begin_psk_contact_add.return_value = self.display
        self.backend.check_psk_export_directory.return_value = PSKExportDirectoryStatus(True)
        self.dialog = PSKKeyExchangeDialog(self.pane, self.backend, self.address, 'Alice')
        self.dialog.setWindowFlags(Qt.WindowType.Widget)
        self.dialog.setGeometry(0, 0, self.pane.width(), 350)
        self.root.show()
        self.dialog.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Remove application filters and all owned secret-display surfaces deterministically."""
        self.dialog._close_password_popover()
        self.app.processEvents()
        self.root.close()
        self.root.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def passwords(self, text: str = 'Confirmed passphrase') -> None:
        """Enter both native fields with one intended protection password."""
        self.dialog._password.setText(text)
        self.dialog._password_confirm.setText(text)

    def file_export(self) -> None:
        """Select a backend-confirmed removable-media target in the actual form."""
        QTest.mouseClick(self.dialog._file_export_radio, Qt.MouseButton.LeftButton)
        self.passwords()
        self.dialog._directory.setText('/media/usb')

    def generate(self) -> None:
        """Generate one removable-media export through the native button."""
        self.file_export()
        QTest.mouseClick(self.dialog._generate_psk_button, Qt.MouseButton.LeftButton)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_view_stack_clears_previous_height_limits(self) -> None:
        """An empty workflow stack cannot retain a previous page's height cap."""
        stack = self.dialog._view_stack
        while stack.count():
            page = cast(QWidget, stack.widget(0))
            self.assertIsInstance(page, QWidget)
            stack.removeWidget(page)
        self.assertIsNone(stack.currentWidget())
        self.dialog.setMaximumHeight(100)
        stack.setMaximumHeight(80)

        self.dialog._sync_current_view_height()

        self.assertEqual(self.dialog.maximumHeight(), self.dialog.MAX_WIDGET_HEIGHT)
        self.assertEqual(stack.maximumHeight(), self.dialog.MAX_WIDGET_HEIGHT)

    def test_printable_pdf_starts_on_the_left_and_requires_matching_passwords(self) -> None:
        """Default to the left-hand PDF choice and require a destination only after selecting media."""
        self.assertTrue(self.dialog._print_export_radio.isChecked())
        self.assertFalse(self.dialog._file_export_radio.isChecked())
        self.assertLess(self.dialog._print_export_radio.x(), self.dialog._file_export_radio.x())
        self.assertFalse(self.dialog._directory.isVisible())
        self.assertFalse(self.dialog._browse_button.isVisible())
        self.assertEqual(self.dialog.contact_address, self.address)
        self.assertEqual(self.dialog._password.echoMode(), QLineEdit.EchoMode.Password)
        self.assertEqual(self.dialog._password_confirm.echoMode(), QLineEdit.EchoMode.Password)
        self.assertFalse(self.dialog._generate_psk_button.isEnabled())
        self.assertFalse(self.dialog._show_password_button.isEnabled())
        self.assertFalse(self.dialog._receiver_confirmation_code.isEnabled())
        self.assertTrue(self.dialog._directory.isReadOnly())
        self.backend.begin_psk_contact_add.assert_not_called()
        self.backend.check_psk_export_directory.assert_not_called()
        self.dialog._show_password_popover()
        self.assertIsNone(self.dialog._password_popover)
        self.dialog._password.setText('First')
        self.dialog._password_confirm.setText('Second')
        self.assertEqual(self.dialog._setup_status.text(), 'Passwords do not match')
        self.passwords()
        self.assertTrue(self.dialog._show_password_button.isEnabled())
        self.assertTrue(self.dialog._generate_psk_button.isEnabled())
        self.assertEqual(self.dialog._setup_status.text(), 'Passwords match - printable PDF selected')
        QTest.mouseClick(self.dialog._file_export_radio, Qt.MouseButton.LeftButton)
        self.assertFalse(self.dialog._generate_psk_button.isEnabled())
        self.assertEqual(self.dialog._setup_status.text(), 'Passwords match')

    def test_password_popover_expands_left_to_keep_complete_passphrase_and_arrow_visible(self) -> None:
        """An embedded narrow setup pane reveals its full passphrase inside the actual outside owner."""
        passphrase = ('abacus abdomen abiding abnormal abrasion absorb academy accent '
                      'access accident address acoustic')
        self.passwords(passphrase)
        QTest.mouseClick(self.dialog._show_password_button, Qt.MouseButton.LeftButton)
        popover = cast(PSKPasswordPopover, self.dialog._password_popover)
        self.assertIs(popover.parentWidget(), self.root)
        self.assertGreater(popover.width(), self.dialog.width())
        self.assertLess(popover.x(), self.dialog.mapTo(self.root, QPoint(0, 0)).x())
        self.assertEqual(popover.x() + popover.width(), self.dialog.mapTo(self.root, QPoint(self.dialog.width(), 0)).x())
        self.assertEqual(popover._password_field.text(), passphrase)
        self.assertTrue(popover._password_field.isReadOnly())
        available = popover._password_field.width() - popover.PASSWORD_HORIZONTAL_PADDING
        self.assertGreaterEqual(available, popover._password_field.fontMetrics().horizontalAdvance(passphrase))
        tip = self.dialog._show_password_button.mapToGlobal(
            QPoint(self.dialog._show_password_button.width() // 2, self.dialog._show_password_button.height()))
        self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0)), tip + QPoint(0, 2))
        self.pane.resize(430, 600)
        self.dialog.resize(430, 350)
        self.app.processEvents()
        self.assertEqual(popover.x() + popover.width(), self.dialog.mapTo(self.root, QPoint(self.dialog.width(), 0)).x())
        popover._contrast_slider.setValue(100)
        self.assertIn(f'color: {WHITE}', popover.styleSheet())
        popover._contrast_slider.setValue(0)
        self.assertIn(f'color: {BG_INPUT_FIELD}', popover.styleSheet())
        self.assertIn(f'selection-color: {ACCENT_MUTED}', popover.styleSheet())

    def test_export_path_and_backend_status_are_plain_text(self) -> None:
        """Export feedback cannot interpret path or backend error markup as instructions or links."""
        self.backend.begin_psk_contact_add.return_value = PSKContactAddDisplay(
            'Alice', self.user_address, self.address, '/media/<Alice>.psk')
        self.generate()
        self.assertIn('/media/<Alice>.psk', self.dialog._psk_file_label.text())
        for label in (self.dialog._psk_file_label, self.dialog._setup_status,
                      self.dialog._delivery_status, self.dialog._receiver_status):
            self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_print_choice_hides_destination_and_password_edits_retire_secret_popover(self) -> None:
        """Print selection bypasses filesystem choice, while editing either field removes its old revealed copy."""
        self.passwords()
        QTest.mouseClick(self.dialog._print_export_radio, Qt.MouseButton.LeftButton)
        self.assertTrue(self.dialog._generate_psk_button.isEnabled())
        self.assertFalse(self.dialog._directory.isVisible())
        self.assertFalse(self.dialog._browse_button.isVisible())
        self.assertEqual(self.dialog._setup_status.text(), 'Passwords match - printable PDF selected')
        self.dialog._directory.setText('/ignored/print/destination')
        self.backend.check_psk_export_directory.assert_not_called()
        QTest.mouseClick(self.dialog._show_password_button, Qt.MouseButton.LeftButton)
        self.assertIsNotNone(self.dialog._password_popover)
        QTest.mouseClick(self.dialog._show_password_button, Qt.MouseButton.LeftButton)
        self.assertIsNone(self.dialog._password_popover)
        QTest.mouseClick(self.dialog._show_password_button, Qt.MouseButton.LeftButton)
        self.dialog._password_confirm.setText('Changed')
        self.assertIsNone(self.dialog._password_popover)
        QTest.mouseClick(self.dialog._file_export_radio, Qt.MouseButton.LeftButton)
        self.assertTrue(self.dialog._directory.isVisible())
        QTest.mouseClick(self.dialog._print_export_radio, Qt.MouseButton.LeftButton)
        self.assertFalse(self.dialog._directory.isVisible())

    def test_inside_and_outside_native_clicks_follow_password_popover_ownership(self) -> None:
        """Clicks within the secret surface retain it; unrelated application clicks conceal it."""
        self.passwords()
        self.dialog._show_password_popover()
        popover = cast(PSKPasswordPopover, self.dialog._password_popover)
        QTest.mouseClick(popover._password_field, Qt.MouseButton.LeftButton)
        self.assertIs(self.dialog._password_popover, popover)
        position = popover.mapToGlobal(popover.rect().center())
        event = QMouseEvent(QEvent.Type.MouseButtonPress, QPointF(0, 0), QPointF(position),
                            Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        self.assertFalse(self.dialog.eventFilter(QObject(), event))
        self.assertIs(self.dialog._password_popover, popover)
        QTest.mouseClick(self.root, Qt.MouseButton.LeftButton, pos=QPoint(10, 10))
        self.assertIsNone(self.dialog._password_popover)
        self.assertFalse(self.dialog.eventFilter(self.root, QEvent(QEvent.Type.User)))

    def test_modeless_directory_picker_applies_only_accepted_selection(self) -> None:
        """A real nonnative picker applies the exact chosen path; cancellation leaves the previous target."""
        QTest.mouseClick(self.dialog._file_export_radio, Qt.MouseButton.LeftButton)
        QTest.mouseClick(self.dialog._browse_button, Qt.MouseButton.LeftButton)
        picker = cast(QFileDialog, self.dialog.findChild(QFileDialog))
        self.assertFalse(picker.isModal())
        self.assertTrue(picker.testOption(QFileDialog.Option.ShowDirsOnly))
        with TemporaryDirectory() as directory:
            picker.setDirectory(directory)
            picker.accept()
            self.assertEqual(self.dialog._directory.text(), directory)
            self.backend.check_psk_export_directory.assert_called_with(directory)
        QTest.mouseClick(self.dialog._browse_button, Qt.MouseButton.LeftButton)
        pickers = self.dialog.findChildren(QFileDialog)
        pickers[-1].reject()
        self.assertEqual(self.dialog._directory.text(), directory)
        with patch.object(QFileDialog, 'selectedFiles', return_value=[]):
            self.dialog._set_selected_directory(pickers[-1])
        self.assertEqual(self.dialog._directory.text(), directory)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_file_export_rechecks_destination_and_binds_exact_password_identity_before_activation(self) -> None:
        """Receiver activation follows successful backend export for the captured full contact account."""
        self.file_export()
        self.backend.check_psk_export_directory.reset_mock()
        operations = Mock()
        operations.attach_mock(self.backend.begin_psk_contact_add, 'begin')
        operations.attach_mock(self.backend.activate_pending_psk_contact_add, 'activate')
        QTest.mouseClick(self.dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        self.assertGreaterEqual(self.backend.check_psk_export_directory.call_count, 1)
        self.assertEqual(operations.mock_calls, [call.begin(self.address, 'Alice', 'Confirmed passphrase', '/media/usb'),
                                                call.activate()])
        self.assertIs(self.dialog._psk_display, self.display)
        self.assertEqual(self.dialog.contact_address, self.display.contact_address)
        self.assertIs(self.dialog._view_stack.currentWidget(), self.dialog._confirmation_view)
        self.assertFalse(self.dialog._password.isEnabled())
        self.assertTrue(self.dialog._receiver_confirmation_code.isEnabled())
        self.assertIn(self.display.file_path, self.dialog._psk_file_label.text())
        self.assertIn('Contact data sent to Receiver', self.dialog._delivery_status.text())

    def test_generation_rejects_missing_mismatch_unwritable_and_changed_destination(self) -> None:
        """Cached write access cannot authorize generation after a directory becomes unavailable."""
        QTest.mouseClick(self.dialog._file_export_radio, Qt.MouseButton.LeftButton)
        self.dialog._generate_psk()
        self.assertEqual(self.dialog._setup_status.text(), 'Passwords do not match')
        self.passwords()
        self.dialog._generate_psk()
        self.assertEqual(self.dialog._setup_status.text(), 'Select removable media for the PSK file.')
        self.backend.check_psk_export_directory.return_value = PSKExportDirectoryStatus(False, 'Read-only media')
        self.dialog._directory.setText('/media/usb')
        self.assertFalse(self.dialog._generate_psk_button.isEnabled())
        self.assertEqual(self.dialog._setup_status.text(), 'Read-only media')
        self.dialog._generate_psk()
        self.assertEqual(self.dialog._setup_status.text(), 'Read-only media')
        self.backend.check_psk_export_directory.return_value = PSKExportDirectoryStatus(True)
        self.dialog._directory.setText('/media/other')
        self.assertTrue(self.dialog._generate_psk_button.isEnabled())
        self.backend.check_psk_export_directory.return_value = PSKExportDirectoryStatus(False)
        self.dialog._generate_psk()
        self.assertEqual(self.dialog._setup_status.text(), 'Select writable removable media for the PSK file.')
        self.backend.begin_psk_contact_add.assert_not_called()

    def test_generated_password_comes_from_backend_and_generation_failure_keeps_inputs(self) -> None:
        """Only the backend supplies password entropy; a failed request cannot replace existing entries."""
        self.backend.generate_psk_password.return_value = Password('generated protection passphrase', 128)
        QTest.mouseClick(self.dialog._generate_password_button, Qt.MouseButton.LeftButton)
        self.backend.generate_psk_password.assert_called_once_with()
        self.assertEqual(self.dialog._password.text(), 'generated protection passphrase')
        self.assertEqual(self.dialog._password_confirm.text(), 'generated protection passphrase')
        self.assertEqual(self.dialog._setup_status.text(), 'Generated 128-bit PSK password.')
        self.backend.generate_psk_password.side_effect = OSError('Randomness unavailable')
        QTest.mouseClick(self.dialog._generate_password_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.dialog._setup_status.text(), 'Randomness unavailable')
        self.assertEqual(self.dialog._password.text(), 'generated protection passphrase')

    def test_directory_backend_failure_leaves_generation_unavailable(self) -> None:
        """The Qt-facing filesystem probe reports errors and preserves its failed-closed write verdict."""
        QTest.mouseClick(self.dialog._file_export_radio, Qt.MouseButton.LeftButton)
        self.passwords()
        self.backend.check_psk_export_directory.side_effect = OSError('Device disconnected')
        self.dialog._directory.setText('/media/usb')
        self.assertEqual(self.dialog._setup_status.text(), 'Device disconnected')
        self.assertFalse(self.dialog._generate_psk_button.isEnabled())

    def test_print_export_uses_full_addresses_and_finishes_pdf_before_receiver_activation(self) -> None:
        """Printed encrypted key material and both exact identities reach the IO boundary before activation."""
        self.passwords()
        self.dialog._print_export_radio.setChecked(True)
        operations = Mock()
        operations.attach_mock(self.backend.begin_psk_contact_add, 'begin')
        operations.attach_mock(self.backend.activate_pending_psk_contact_add, 'activate')
        with patch(MODULE + '.write_temporary_psk_pdf', return_value='/tmp/psk.pdf') as pdf, \
                patch(MODULE + '.QProcess.startDetached', return_value=(True, 1)) as open_pdf:
            operations.attach_mock(pdf, 'pdf')
            QTest.mouseClick(self.dialog._generate_psk_button, Qt.MouseButton.LeftButton)
            self.assertEqual(operations.mock_calls, [call.begin(self.address, 'Alice', 'Confirmed passphrase', None),
                                                    call.pdf(self.display.printable_psk, self.user_address, self.address),
                                                    call.activate()])
            open_pdf.assert_called_once_with('xdg-open', ['/tmp/psk.pdf'])
        self.assertIn('/tmp/psk.pdf', self.dialog._psk_file_label.text())

    def test_pdf_creation_failure_cancels_pending_material_and_never_activates_receiver(self) -> None:
        """Failed physical export retires the generated exchange before restoring setup for retry."""
        self.passwords()
        self.dialog._print_export_radio.setChecked(True)
        with patch(MODULE + '.write_temporary_psk_pdf', side_effect=OSError('Printer unavailable')):
            QTest.mouseClick(self.dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        self.backend.cancel_pending_psk_contact_add.assert_called_once_with(self.address)
        self.backend.activate_pending_psk_contact_add.assert_not_called()
        self.assertIsNone(self.dialog._psk_display)
        self.assertTrue(self.dialog._generate_psk_button.isEnabled())
        self.assertEqual(self.dialog._setup_status.text(), 'Printable PSK PDF export failed: Printer unavailable')

    def test_missing_pdf_viewer_reports_saved_path_and_still_activates_exported_material(self) -> None:
        """A completed PDF remains a usable export when desktop services cannot open a viewer."""
        self.passwords()
        self.dialog._print_export_radio.setChecked(True)
        with patch(MODULE + '.write_temporary_psk_pdf', return_value='/tmp/psk.pdf'), \
                patch(MODULE + '.QProcess.startDetached', return_value=(False, 0)), \
                patch(MODULE + '.QMessageBox.information') as information:
            self.dialog._generate_psk()
            information.assert_called_once_with(self.dialog, 'Printable PSK PDF created',
                                                'Printable PSK PDF was written to /tmp/psk.pdf')
        self.backend.activate_pending_psk_contact_add.assert_called_once_with()

    def test_backend_generation_and_activation_failures_restore_setup_and_retire_pending_state(self) -> None:
        """Neither derivation failure nor failed Receiver queueing advances to confirmation."""
        self.file_export()
        self.backend.begin_psk_contact_add.side_effect = OSError('Derivation unavailable')
        self.dialog._generate_psk()
        self.backend.activate_pending_psk_contact_add.assert_not_called()
        self.assertEqual(self.dialog._setup_status.text(), 'Derivation unavailable')
        self.assertTrue(self.dialog._password.isEnabled())
        self.backend.begin_psk_contact_add.side_effect = None
        self.backend.activate_pending_psk_contact_add.side_effect = OSError('Receiver unavailable')
        self.dialog._generate_psk()
        self.assertEqual(self.dialog._setup_status.text(), 'Receiver unavailable')
        self.assertEqual(self.backend.cancel_pending_psk_contact_add.call_count, 2)
        self.assertIsNone(self.dialog._psk_display)
        self.assertIsNot(self.dialog._view_stack.currentWidget(), self.dialog._confirmation_view)

    def test_cleanup_failure_is_visible_and_does_not_hide_original_generation_failure(self) -> None:
        """Backend cancellation errors remain visible alongside the failed export operation."""
        self.file_export()
        self.backend.begin_psk_contact_add.side_effect = OSError('Generation failed')
        self.backend.cancel_pending_psk_contact_add.side_effect = OSError('Cancellation failed')
        QTest.mouseClick(self.dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.dialog._setup_status.text(),
                         'Generation failed (PSK cancellation failed: Cancellation failed)')
        self.assertIsNone(self.dialog._psk_display)

    def test_cancellation_during_posted_progress_cannot_restart_closed_exchange(self) -> None:
        """A native close delivered by processEvents cancels before expensive backend generation begins."""
        self.file_export()
        QTimer.singleShot(0, self.dialog, self.dialog.reject)
        self.dialog._generate_psk()
        self.backend.cancel_pending_psk_contact_add.assert_called_once_with(self.address)
        self.backend.begin_psk_contact_add.assert_not_called()
        self.dialog._generate_psk()
        self.backend.begin_psk_contact_add.assert_not_called()
        self.assertEqual(self.dialog._password.text(), '')
        self.assertEqual(self.dialog._password_confirm.text(), '')

    def test_receiver_resend_uses_existing_export_and_handles_failed_queueing(self) -> None:
        """Resend preserves the exported keyset rather than deriving or exporting it again."""
        self.generate()
        self.dialog._receiver_delivery_countdown.resend_requested.emit()
        self.backend.resend_psk_contact_data.assert_called_once_with()
        self.assertEqual(self.backend.begin_psk_contact_add.call_count, 1)
        self.backend.resend_psk_contact_data.side_effect = OSError('Receiver unavailable')
        self.dialog._receiver_delivery_countdown.resend_requested.emit()
        self.assertEqual(self.dialog._delivery_status.text(), 'Receiver unavailable')

    def test_receiver_countdown_runs_after_export_and_stops_after_cancellation(self) -> None:
        """Automatically repeat an activated PSK without re-exporting its secret material."""
        countdown = self.dialog._receiver_delivery_countdown
        self.assertFalse(countdown._timer.isActive())
        self.assertTrue(countdown.isHidden())
        self.generate()
        self.assertTrue(countdown._timer.isActive())
        self.assertTrue(countdown.isVisible())
        with patch.object(countdown, '_elapsed') as clock:
            clock.elapsed.return_value = 5000
            self.assertTrue(QSignalSpy(countdown.resend_requested).wait(1000))
        self.backend.resend_psk_contact_data.assert_called_once_with()
        self.assertEqual(self.backend.begin_psk_contact_add.call_count, 1)
        self.dialog.reject()
        self.assertFalse(countdown._timer.isActive())
        countdown.resend_requested.emit()
        self.backend.resend_psk_contact_data.assert_called_once_with()

    def test_receiver_retry_cannot_send_before_delivery_or_while_disabled(self) -> None:
        """Keep late or blocked timer callbacks from sending outside the delivery step."""
        self.dialog._receiver_delivery_countdown.resend_requested.emit()
        self.backend.resend_psk_contact_data.assert_not_called()
        self.generate()
        self.dialog.setEnabled(False)
        self.dialog._receiver_delivery_countdown.resend_requested.emit()
        self.backend.resend_psk_contact_data.assert_not_called()

    def test_confirmation_rejection_failure_and_success_use_exact_code_once_and_clear_passwords(self) -> None:
        """Only a positive Receiver verdict commits the contact; acceptance clears secrets and stops retries."""
        self.generate()
        self.dialog._complete_contact_add()
        self.assertEqual(self.dialog._receiver_status.text(), 'Enter the 2-character Receiver confirmation code.')
        self.backend.complete_psk_contact_add.return_value = False
        self.dialog._receiver_confirmation_code.setText('AF')
        self.backend.complete_psk_contact_add.assert_called_once_with('AF')
        self.assertEqual(self.dialog._receiver_status.text(), 'Incorrect Receiver confirmation code.')
        self.backend.complete_psk_contact_add.side_effect = OSError('Receiver unavailable')
        QTest.keyClick(self.dialog._receiver_confirmation_code, Qt.Key.Key_Return)
        self.assertEqual(self.dialog._receiver_status.text(), 'Receiver unavailable')
        self.backend.complete_psk_contact_add.side_effect = None
        self.backend.complete_psk_contact_add.return_value = True
        accepted = QSignalSpy(self.dialog.accepted)
        QTest.keyClick(self.dialog._receiver_confirmation_code, Qt.Key.Key_Return)
        self.assertEqual(accepted.count(), 1)
        self.assertFalse(self.dialog._receiver_confirmation_code.isEnabled())
        self.assertFalse(self.dialog._receiver_delivery_countdown._timer.isActive())
        self.assertEqual(self.dialog._password.text(), '')
        self.assertEqual(self.dialog._password_confirm.text(), '')
        self.dialog._receiver_confirmation_code_completed('AF')
        self.assertEqual(self.backend.complete_psk_contact_add.call_count, 3)
        self.dialog.reject()
        self.backend.cancel_pending_psk_contact_add.assert_not_called()

    def test_rejection_cancels_exact_contact_and_disposes_secret_display_only_after_success(self) -> None:
        """A failed cancellation stays open for retry; successful rejection clears all revealed password copies."""
        self.passwords()
        self.dialog._show_password_popover()
        self.backend.cancel_pending_psk_contact_add.side_effect = OSError('Cancellation unavailable')
        rejected = QSignalSpy(self.dialog.rejected)
        self.dialog.reject()
        self.assertEqual(rejected.count(), 0)
        self.assertEqual(self.dialog._setup_status.text(), 'Cancellation unavailable')
        self.assertIsNone(self.dialog._password_popover)
        self.assertTrue(self.dialog.isVisible())
        self.backend.cancel_pending_psk_contact_add.side_effect = None
        self.dialog.reject()
        self.assertEqual(rejected.count(), 1)
        self.dialog._receiver_confirmation_code_completed('AF')
        self.backend.complete_psk_contact_add.assert_not_called()
        self.assertEqual(self.backend.cancel_pending_psk_contact_add.call_args.args, (self.address,))
        self.assertEqual(self.dialog._password.text(), '')
        self.assertEqual(self.dialog._password_confirm.text(), '')
