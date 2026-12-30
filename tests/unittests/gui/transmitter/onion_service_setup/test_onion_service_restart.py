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

from datetime import datetime
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton

from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import accent_palette, BUTTON_CANVAS, DANGER, DANGER_HIGHLIGHT, TEXT_CAUTION, TEXT_NEW
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.onion_service_setup.onion_service_restart import OnionServiceDialog, OnionServiceSetupRestart
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import (
    ActionAuthenticationPopover,
    ActionConfirmationPopover,
)


class TestOnionServiceRestart(unittest.TestCase):
    """Verify Relay replay consent, backend results, and ownership of the confirmation."""

    app: QCoreApplication

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for confirmation signals and owned timers."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Keep backend projection and transport calls behind a real dialog boundary."""
        self.owner = TransmitterMainWindow()
        self.owner.resize(1000, 700)
        self.owner.show()
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(traffic_masking=False)
        self.backend.onion_address = 'a' * 56
        self.backend.resend_initial_relay_setup.return_value = 'b' * 56
        self.dialog = OnionServiceDialog(self.owner, self.backend, '#5798e8')
        self.dialog.resend_requested.connect(self.dialog.resend_relay_setup)
        self.dialog.show()
        self.buttons = self.dialog.findChildren(QPushButton)
        self.resend  = next(button for button in self.buttons if button.text() == 'Resend Relay Setup Data')
        self.close   = next(button for button in self.buttons if button.text() == 'Close')

    def tearDown(self) -> None:
        """Delete owner-bound timers and dialogs before the next test."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_address_is_hidden_and_confirmation_requires_a_replay(self) -> None:
        """Keep the initial account internally and hide it and the premature confirmation field."""
        self.assertEqual(self.dialog.windowTitle(), 'Relay Setup')
        self.assertEqual(self.dialog._address.text(), 'a' * 56)
        self.assertTrue(self.dialog._address.isHidden())
        self.assertTrue(self.dialog._confirmation_label.isHidden())
        self.assertTrue(self.dialog._confirmation_code.isHidden())
        self.assertTrue(self.dialog._confirmation_code.sizePolicy().retainSizeWhenHidden())
        self.assertEqual(self.dialog._status.text(), 'Ready')
        self.assertEqual(self.dialog._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.dialog.minimumWidth(), 680)
        self.assertEqual(self.dialog._confirmation_timer.interval(), 500)
        self.assertTrue(self.dialog._confirmation_timer.isSingleShot())
        self.assertFalse(self.dialog._confirmation_timer.isActive())
        for accent in ('#5798e8', '#b77cda'):
            self.dialog.set_accent_color(accent)
            for color in accent_palette(accent):
                self.assertIn(color, self.dialog.styleSheet())
            self.assertNotIn('__ONION_', self.dialog.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Opening and Closing Dialogs                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_controller_reuses_only_its_active_dialog_and_ignores_late_finished_signals(self) -> None:
        """A replaced dialog's delayed completion cannot release the current replay surface."""
        controller = OnionServiceSetupRestart()
        self.assertIsNone(controller.dialog)
        controller.set_accent_color('#5798e8')
        first = controller.open(self.owner, self.backend, '#5798e8')
        self.assertIs(controller.dialog, first)
        reused = controller.open(self.owner, self.backend, '#b77cda')
        self.assertIs(reused, first)
        self.assertIn('#b77cda', first.styleSheet())
        controller.set_accent_color('#5798e8')
        self.assertIn('#5798e8', first.styleSheet())
        self.assertIsNone(controller.toggle(self.owner, self.backend, '#5798e8'))
        self.assertIsNone(controller.dialog)
        second = controller.toggle(self.owner, self.backend, '#b77cda')
        assert isinstance(second, OnionServiceDialog)
        first.finished.emit(int(QDialog.DialogCode.Rejected))
        self.assertIs(controller.dialog, second)
        second.reject()
        self.assertIsNone(controller.dialog)

    def test_close_cancels_without_resending_or_confirming_backend_data(self) -> None:
        """The explicit close button never sends Relay data or consumes a confirmation."""
        rejected = QSignalSpy(self.dialog.rejected)
        QTest.mouseClick(self.close, Qt.MouseButton.LeftButton)
        self.assertEqual(rejected.count(), 1)
        self.backend.resend_initial_relay_setup.assert_not_called()
        self.backend.complete_relay_setup.assert_not_called()

    def test_new_replay_cancels_the_previous_success_timer_and_resets_confirmation(self) -> None:
        """A second setup batch cannot be closed by the previous batch's delayed acceptance."""
        QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        self.backend.complete_relay_setup.return_value = True
        self.dialog._confirmation_code.setText('aa')
        self.assertTrue(self.dialog._confirmation_timer.isActive())
        self.assertFalse(self.dialog._confirmation_code.isEnabled())
        self.backend.resend_initial_relay_setup.return_value = 'c' * 56
        accepted = QSignalSpy(self.dialog.accepted)
        QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        self.assertFalse(self.dialog._confirmation_timer.isActive())
        self.assertEqual(self.dialog._address.text(), 'c' * 56)
        self.assertEqual(self.dialog._confirmation_code.text(), '')
        self.assertTrue(self.dialog._confirmation_code.isEnabled())
        self.assertFalse(self.dialog._closing_after_confirm)
        self.assertEqual(accepted.count(), 0)
        self.dialog._confirmation_code.setText('bb')
        self.backend.complete_relay_setup.assert_called_with('bb')
        self.assertEqual(self.backend.complete_relay_setup.call_count, 2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unmasked_replay_uses_exact_backend_address_and_preserves_other_dialog_identity(self) -> None:
        """Success reveals only confirmation controls and adopts the account returned by that dialog's backend."""
        other_backend = Mock(spec=TransmitterBackend)
        other_backend.settings = Mock(traffic_masking=False)
        other_backend.onion_address = 'd' * 56
        other = OnionServiceDialog(self.owner, other_backend)
        fixed_time = datetime(2026, 10, 2, 12, 34, 56)
        with patch('src.gui.transmitter.onion_service_setup.onion_service_restart.datetime') as clock:
            clock.now.return_value = fixed_time
            QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        self.backend.resend_initial_relay_setup.assert_called_once_with(confirmed_traffic_masking_recovery=False)
        self.assertEqual(self.dialog._address.text(), 'b' * 56)
        self.assertTrue(self.dialog._address.isHidden())
        self.assertFalse(self.dialog._confirmation_label.isHidden())
        self.assertFalse(self.dialog._confirmation_code.isHidden())
        self.assertTrue(self.dialog._confirmation_code.isEnabled())
        self.assertEqual(self.dialog._status.text(), '12:34:56 - Relay setup data sent')
        self.assertEqual(other._address.text(), 'd' * 56)
        other_backend.resend_initial_relay_setup.assert_not_called()
        other_backend.complete_relay_setup.assert_not_called()

    def test_masked_replay_requires_explicit_consent_and_defaults_to_safe_cancel(self) -> None:
        """Anchor the warning to Resend and require an explicit Yes before replaying."""
        self.backend.settings.traffic_masking = True
        QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        popover = self.owner._action_confirmation_popover
        assert isinstance(popover, ActionConfirmationPopover)
        self.assertTrue(popover.isVisible())
        self.assertFalse(popover.isWindow())
        self.assertEqual(popover.windowTitle(), 'Reveal active endpoint use?')
        description = popover.findChild(QLabel, 'mutedLabel')
        assert description is not None
        self.assertEqual(description.text(),
                         'Resending Relay setup data while Traffic Masking is active reveals that this endpoint '
                         'is in use. Only continue if Relay Program had to be restarted and needs its setup data again.')
        self.assertEqual(popover.ARROW_EDGE, 'top')
        self.assertEqual(popover.arrow_alignment, 'center')
        self.assertEqual(popover._arrow_tip_x, popover.width() // 2)
        self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, 0)),
                         self.resend.mapToGlobal(QPoint(self.resend.width() // 2, self.resend.height())))
        self.assertIs(self.owner.focusWidget(), popover.cancel_button)
        self.assertFalse(self.resend.isEnabled())
        self.backend.resend_initial_relay_setup.assert_not_called()

        QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
        self.backend.resend_initial_relay_setup.assert_not_called()
        self.assertEqual(self.dialog._status.text(), 'Relay setup data was not resent.')
        self.assertTrue(self.dialog._confirmation_code.isHidden())
        self.assertTrue(self.resend.isEnabled())

        QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        popover = self.owner._action_confirmation_popover
        assert isinstance(popover, ActionConfirmationPopover)
        QTest.mouseClick(popover.confirm_button, Qt.MouseButton.LeftButton)
        self.backend.resend_initial_relay_setup.assert_called_once_with(confirmed_traffic_masking_recovery=True)
        self.assertTrue(self.resend.isEnabled())

    def test_closing_relay_setup_dismisses_authenticated_masking_warning(self) -> None:
        """Require consent after authentication and discard it if Relay Setup closes."""
        self.owner._backend = self.backend
        self.backend.settings.traffic_masking = True
        self.backend.settings.auth_resend_relay_setup = True
        self.backend.authenticate_master_password.return_value = True
        self.owner.open_onion_service()
        dialog = self.owner.onion_service_restart.dialog
        assert isinstance(dialog, OnionServiceDialog)
        dialog.resend_button.click()
        authentication = self.owner._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.assertIsNone(self.owner._action_confirmation_popover)
        authentication.authenticate_button.click()
        popover = self.owner._action_confirmation_popover
        assert isinstance(popover, ActionConfirmationPopover)
        self.backend.resend_initial_relay_setup.assert_not_called()

        dialog.reject()
        self.assertIsNone(self.owner._action_confirmation_popover)
        self.assertFalse(popover.isVisible())
        popover.confirm_requested.emit()
        self.backend.resend_initial_relay_setup.assert_not_called()

    def test_masking_warning_yes_uses_the_theme_warning_colors(self) -> None:
        """Render the Yes button with gray idle, red hover, and light red pressed colors."""
        apply_dark_theme(self.owner)
        self.backend.settings.traffic_masking = True
        self.resend.click()
        popover = self.owner._action_confirmation_popover
        assert isinstance(popover, ActionConfirmationPopover)
        yes = popover.confirm_button
        for hovered, pressed, background in ((False, False, BUTTON_CANVAS),
                                              (True,  False, DANGER),
                                              (True,  True,  DANGER_HIGHLIGHT)):
            with self.subTest(hovered=hovered, pressed=pressed):
                QTest.mouseMove(yes if hovered else popover.cancel_button)
                QApplication.processEvents()
                yes.setDown(pressed)
                image = yes.grab().toImage()
                x     = round(8 * image.devicePixelRatio())
                self.assertEqual(image.pixelColor(x, image.height() // 2), QColor(background))

    def test_replay_failures_never_claim_a_new_projection_or_enable_confirmation(self) -> None:
        """Resource, policy, validation and transport failures leave the prior account and hidden confirmation intact."""
        for error in (OSError('transport unavailable'), RuntimeError('projection unavailable'),
                      SoftError('replay rejected'), ValidationError('invalid projection'), ValueError('invalid data')):
            with self.subTest(error=type(error)):
                self.backend.resend_initial_relay_setup.side_effect = error
                QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
                self.assertEqual(self.dialog._status.text(), str(error))
                self.assertEqual(self.dialog._address.text(), 'a' * 56)
                self.assertTrue(self.dialog._confirmation_code.isHidden())
                self.assertFalse(self.dialog._confirmation_timer.isActive())

    def test_confirmation_backend_verdict_gates_delayed_acceptance_and_duplicate_submission(self) -> None:
        """Only the pending projection's accepted code disables input and starts one real acceptance timer."""
        QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        accepted = QSignalSpy(self.dialog.accepted)
        self.backend.complete_relay_setup.side_effect = [False, True]
        self.dialog._confirmation_code.setText('11')
        self.backend.complete_relay_setup.assert_called_once_with('11')
        self.assertEqual(self.dialog._status.text(), 'Incorrect confirmation code')
        self.assertIn(TEXT_CAUTION, self.dialog._status.styleSheet())
        self.assertEqual(self.dialog._confirmation_code.selectedText(), '11')
        self.assertTrue(self.dialog._confirmation_code.isEnabled())
        self.assertEqual(accepted.count(), 0)
        self.dialog._confirmation_code.setText('22')
        self.backend.complete_relay_setup.assert_called_with('22')
        self.assertEqual(self.backend.complete_relay_setup.call_count, 2)
        self.assertEqual(self.dialog._status.text(), 'Confirmation Code OK')
        self.assertIn(TEXT_NEW, self.dialog._status.styleSheet())
        self.assertFalse(self.dialog._confirmation_code.isEnabled())
        self.dialog._confirmation_code.completed.emit('22')
        self.assertEqual(self.backend.complete_relay_setup.call_count, 2)
        self.assertTrue(accepted.wait(1000))
        self.assertEqual(accepted.count(), 1)

    def test_confirmation_errors_keep_input_editable_and_never_accept(self) -> None:
        """A rejected code or failed delivery acknowledgement never reports setup completion."""
        QTest.mouseClick(self.resend, Qt.MouseButton.LeftButton)
        accepted = QSignalSpy(self.dialog.accepted)
        for error in (ValueError('bad code'), OSError('acknowledgement unavailable'),
                      RuntimeError('no pending projection'), SoftError('acknowledgement rejected')):
            with self.subTest(error=type(error)):
                self.backend.complete_relay_setup.side_effect = error
                self.dialog._confirmation_code.clear()
                self.dialog._confirmation_code.setText('33')
                expected = 'Incorrect confirmation code' if isinstance(error, ValueError) else str(error)
                self.assertEqual(self.dialog._status.text(), expected)
                self.assertTrue(self.dialog._confirmation_code.isEnabled())
                self.assertFalse(self.dialog._confirmation_timer.isActive())
                self.assertEqual(accepted.count(), 0)

    def test_controller_authenticates_replay_when_required_and_sends_directly_otherwise(self) -> None:
        """Require the password before resending when replay authentication is enabled."""
        self.owner._backend = self.backend
        controller = OnionServiceSetupRestart()
        dialog = controller.open(self.owner, self.backend, '#5798e8')
        dialog.show()
        self.backend.settings.auth_resend_relay_setup = True
        dialog.resend_button.click()
        authentication = self.owner._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.backend.resend_initial_relay_setup.assert_not_called()
        self.backend.authenticate_master_password.return_value = True
        authentication.authenticate_button.click()
        self.backend.resend_initial_relay_setup.assert_called_once_with(confirmed_traffic_masking_recovery=False)
        self.backend.resend_initial_relay_setup.reset_mock()
        self.backend.settings.auth_resend_relay_setup = False
        dialog.resend_button.click()
        self.backend.resend_initial_relay_setup.assert_called_once_with(confirmed_traffic_masking_recovery=False)
        dialog.reject()
        self.assertIsNone(self.owner._action_authentication_popover)


if __name__ == '__main__':
    unittest.main()
