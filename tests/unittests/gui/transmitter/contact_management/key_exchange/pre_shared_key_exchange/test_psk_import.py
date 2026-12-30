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
from typing import cast, ClassVar
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.statics import KexStatus
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_NEW
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.resend_countdown import ResendCountdown
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_import import (
    ContactPSKImportPopover,
    PSKImportCleanupWarningPopover,
)
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.trust_level_selector import TrustLevelSelector
from src.gui.transmitter.statics import PSK_IMPORT_CLEANUP_WARNING_TEXT, PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS
from tests.factories import create_contact


class TestPSKImport(unittest.TestCase):
    """Drive confirmation and PSK trust controls while preserving each popover's captured account."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for input validation, selection and deferred widget deletion."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show two distinct contact popovers with genuine backend PSK trust projections."""
        self.parent = QWidget()
        self.parent.resize(900, 700)
        self.parent.show()
        self.alice = contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM))
        self.bob = contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING))
        self.first = ContactPSKImportPopover(self.parent, self.alice.address)
        self.second = ContactPSKImportPopover(self.parent, self.bob.address)
        self.first.show()
        self.second.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy all confirmation controls and native timers with their owning window."""
        self.parent.close()
        self.parent.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Confirmation presentation                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_import_countdown_retries_without_selecting_partially_typed_code_and_stops_on_close(self) -> None:
        """Retry automatically while preserving code entry, then stop on cancellation."""
        countdown = cast(ResendCountdown, self.first._resend_countdown)
        field = cast(ConfirmationCodeInput, self.first._confirmation_code)
        field.setText('a')
        field.deselect()
        with patch.object(countdown, '_elapsed') as clock:
            clock.elapsed.return_value = 5000
            self.assertTrue(QSignalSpy(self.first.resend_requested).wait(1000))
        self.assertEqual(field.text(), 'a')
        self.assertEqual(field.selectedText(), '')
        self.assertEqual(countdown._label.text(), 'Resending')
        self.first.close()
        self.assertFalse(countdown._timer.isActive())

    def test_timestamp_status_visibility_and_plain_text_feedback(self) -> None:
        """Display literal backend feedback and the exact queued-command timestamp."""
        self.first.set_sent_timestamp(datetime(2026, 10, 2, 12, 34, 56))
        self.assertEqual(self.first._status.text(), '12:34:56 - Sent "Start PSK Import" command to Receiver')
        self.assertTrue(self.first._status.isVisible())
        self.first.set_status('<b>Import unavailable</b>', TEXT_CAUTION)
        self.assertEqual(self.first._status.text(), '<b>Import unavailable</b>')
        self.assertEqual(self.first._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertIn(TEXT_CAUTION, self.first._status.styleSheet())
        self.first.set_status('')
        self.assertTrue(self.first._status.isHidden())
        self.assertIsNone(self.first.trust_save_button)

    def test_resend_and_two_character_confirmation_emit_only_the_bound_address(self) -> None:
        """Neither identical input nor another popover can change the contact captured at construction."""
        alice_resend = QSignalSpy(self.first.resend_requested)
        bob_resend = QSignalSpy(self.second.resend_requested)
        alice_code = QSignalSpy(self.first.confirmation_code_entered)
        bob_code = QSignalSpy(self.second.confirmation_code_entered)
        self.assertEqual(self.first.address, self.alice.address)
        self.assertEqual(self.second.address, self.bob.address)
        cast(ResendCountdown, self.second._resend_countdown).resend_requested.emit()
        self.assertEqual(bob_resend.count(), 1)
        self.assertEqual(bob_resend.at(0), [self.bob.address])
        self.assertEqual(alice_resend.count(), 0)
        field = cast(ConfirmationCodeInput, self.second._confirmation_code)
        field.setFocus()
        QTest.keyClicks(field, 'a')
        self.assertEqual(bob_code.count(), 0)
        QTest.keyClicks(field, 'f')
        self.assertEqual(bob_code.count(), 1)
        self.assertEqual(bob_code.at(0), [self.bob.address, 'af'])
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual(bob_code.count(), 1)
        self.assertEqual(alice_code.count(), 0)
        self.second.focus_confirmation_code()
        self.assertEqual(field.selectedText(), 'af')
        self.assertTrue(field.hasFocus())

    def test_success_locks_resend_and_confirmation_before_trust_transition(self) -> None:
        """Successful backend confirmation disables the import controls without accepting the popover."""
        resend = QSignalSpy(self.second.resend_requested)
        confirmed = QSignalSpy(self.second.confirmation_code_entered)
        accepted = QSignalSpy(self.second.accepted)
        self.second.set_success()
        countdown = cast(ResendCountdown, self.second._resend_countdown)
        code_field = cast(ConfirmationCodeInput, self.second._confirmation_code)
        self.assertFalse(countdown._timer.isActive())
        self.assertFalse(code_field.isEnabled())
        self.assertEqual(self.second._status.text(), 'Contact PSK Import OK')
        self.assertIn(TEXT_NEW, self.second._status.styleSheet())
        countdown.resend_requested.emit()
        QTest.keyClicks(code_field, 'AF')
        self.assertEqual(resend.count(), 0)
        self.assertEqual(confirmed.count(), 0)
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(self.second.isVisible())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        PSK trust screen and requests                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_trust_transition_retires_confirmation_widgets_and_uses_each_contacts_verdict(self) -> None:
        """The trust selector starts from the supplied backend snapshot and exposes only PSK trust levels."""
        old_input = cast(ConfirmationCodeInput, self.first._confirmation_code)
        old_resend = cast(ResendCountdown, self.first._resend_countdown)
        self.first.set_success()
        self.first.show_psk_trust_level(self.alice)
        self.second.show_psk_trust_level(self.bob)
        self.assertEqual(self.first.windowTitle(), 'PSK Trust Level')
        self.assertTrue(old_input.isHidden())
        self.assertTrue(old_resend.isHidden())
        self.assertIsNone(self.first._confirmation_code)
        self.assertIsNone(self.first._resend_countdown)
        alice_selector = cast(TrustLevelSelector, self.first._trust_selector)
        bob_selector = cast(TrustLevelSelector, self.second._trust_selector)
        self.assertEqual(alice_selector.trust_level, self.alice.trust_level)
        self.assertEqual(bob_selector.trust_level, self.bob.trust_level)
        self.assertNotEqual(alice_selector.trust_level, bob_selector.trust_level)
        self.assertEqual(set(alice_selector._allowed_levels), set(PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS))
        self.first.focus_confirmation_code()
        self.first.set_success()
        self.first.set_status('Trust update unavailable', TEXT_CAUTION)
        self.assertEqual(self.first._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.first.findChildren(QLineEdit), [old_input])
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(self.first.findChildren(QLineEdit), [])

    def test_save_emits_selected_psk_level_once_without_accepting_or_mutating_other_contact(self) -> None:
        """Save requests contain Bob's account and the current selector value, with no implicit backend success."""
        alice_saved = QSignalSpy(self.first.trust_level_saved)
        bob_saved = QSignalSpy(self.second.trust_level_saved)
        accepted = QSignalSpy(self.second.accepted)
        self.second._emit_trust_level_saved()
        self.assertEqual(bob_saved.count(), 0)
        self.first.show_psk_trust_level(self.alice)
        self.second.show_psk_trust_level(self.bob)
        selector = cast(TrustLevelSelector, self.second._trust_selector)
        selector._slider.setFocus()
        QTest.keyClick(selector._slider, Qt.Key.Key_Home)
        self.app.processEvents()
        expected = selector.trust_level
        self.assertIn(expected, PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS)
        self.assertNotEqual(expected, self.bob.trust_level)
        QTest.mouseClick(cast(ActionButton, self.second.trust_save_button), Qt.MouseButton.LeftButton)
        self.assertEqual(bob_saved.count(), 1)
        self.assertEqual(bob_saved.at(0), [self.bob.address, expected])
        self.assertIsInstance(bob_saved.at(0)[1], TrustLevel)
        self.assertEqual(alice_saved.count(), 0)
        self.assertEqual(cast(TrustLevelSelector, self.first._trust_selector).trust_level, self.alice.trust_level)
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(self.second.isVisible())

    def test_repeated_trust_projection_rebuilds_one_active_selector_without_retaining_old_feedback(self) -> None:
        """Replace an already shown trust screen with the latest confirmed projection."""
        self.first.show_psk_trust_level(self.alice)
        self.first.set_status('Old trust error')
        selector = self.first._trust_selector
        self.first.show_psk_trust_level(self.alice)
        self.assertIsNot(self.first._trust_selector, selector)
        self.assertEqual(self.first._status.text(), '')
        self.assertTrue(self.first._status.isHidden())
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(len(self.first.findChildren(TrustLevelSelector)), 1)
        self.assertIsNotNone(self.first.trust_save_button)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Transfer-media warning                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_cleanup_warning_preserves_full_security_text_and_close_finishes_without_import_outcome(self) -> None:
        """Show the complete removable-media cleanup requirement without claiming another import operation."""
        warning = PSKImportCleanupWarningPopover(self.parent)
        warning.setFixedWidth(warning.POPOVER_WIDTH)
        warning.adjustSize()
        warning.show()
        self.app.processEvents()
        label = cast(QLabel, warning.findChild(QLabel, 'pskImportCleanupWarningText'))
        self.assertIsNotNone(label)
        self.assertEqual(label.text(), PSK_IMPORT_CLEANUP_WARNING_TEXT)
        self.assertTrue(label.wordWrap())
        rejected = QSignalSpy(warning.rejected)
        accepted = QSignalSpy(warning.accepted)
        finished = QSignalSpy(warning.finished)
        close = cast(QPushButton, warning.findChild(QPushButton, 'pskImportCleanupWarningClose'))
        self.assertIsNotNone(close)
        QTest.mouseClick(close, Qt.MouseButton.LeftButton)
        self.assertEqual(finished.count(), 1)
        self.assertEqual(rejected.count(), 0)
        self.assertEqual(accepted.count(), 0)
        self.assertFalse(warning.isVisible())


if __name__ == '__main__':
    unittest.main()
