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

from typing import cast, ClassVar, Optional as O
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QScrollArea, QWidget

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.statics import DummyID
from src.gui.common.theme.colors import BG_0_CANVAS, TEXT_CAUTION, TEXT_DANGER, TEXT_NEW
from src.gui.transmitter.contact_management.contact_details.change_contact_address_view import ChangeContactAddressView
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestChangeContactAddressView(unittest.TestCase):
    """Protect account validation and explicit delivery confirmation for a contact."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real account fields, scrolling and confirmation signals."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a profile-bound form with distinct old and replacement contact keys."""
        self.profile     = nick_to_profile_pub_key('Work')
        self.existing    = nick_to_contact_pub_key('Alice')
        self.replacement = nick_to_contact_pub_key('New Alice')

        self.actions: list[str] = []
        self.view = ChangeContactAddressView(profile_pub_key  = self.profile,
                                             existing_address = self.existing.onion_address,
                                             cancel           = lambda: self.actions.append('cancel'),
                                             open_help        = lambda: self.actions.append('help'),
                                             accent_color     = '#123456')
        self.clipboard = QApplication.clipboard().text()
        self.view.resize(800, 600)
        self.view.show()
        self.view.activateWindow()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Restore the clipboard and release the form's owned controls."""
        QApplication.clipboard().setText(self.clipboard)
        self.view.close()
        self.view.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def assert_in_view(self, field: QWidget) -> None:
        """Require the entire focused chunk to fit inside the scroll viewport."""
        viewport = self.view._scroll.viewport()
        self.assertGreaterEqual(field.mapTo(viewport, field.rect().topLeft()).y(), 0)
        self.assertLess(field.mapTo(viewport, field.rect().bottomLeft()).y(), viewport.height())

    def test_initial_form_has_no_selected_address_and_warns_about_provenance(self) -> None:
        """Show empty account entry without changing the existing identity."""
        self.assertIs(self.view.profile_pub_key, self.profile)
        self.assertEqual(self.view.existing_address, self.existing.onion_address)
        self.assertEqual(self.view.address, '')
        self.assertIsNone(self.view.selected_address)
        self.assertEqual(self.view._pages.currentIndex(), 0)
        self.assertIs(self.view._pages.currentWidget(), self.view._scroll)
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
        self.assertEqual(self.view._status.text(), '')
        self.assertEqual(self.view._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(self.view._status.wordWrap())
        warning = next(label for label in self.view.findChildren(QLabel) if 'ONLY type' in label.text())
        self.assertEqual(warning.text(), 'WARNING: ONLY type the address from Networked Computer.')
        self.assertIn(TEXT_DANGER, warning.styleSheet())
        self.assertTrue(warning.wordWrap())
        self.assertEqual(self.view._scroll.frameShape(), QScrollArea.Shape.NoFrame)
        self.assertTrue(self.view._scroll.widgetResizable())
        self.assertEqual(self.view._scroll.verticalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.assertEqual(self.view._scroll.horizontalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

    def test_partial_input_sends_filtered_address_without_showing_an_error(self) -> None:
        """Send the typed prefix while keeping incomplete input unselected and neutral."""
        changed  = QSignalSpy(self.view.address_input_changed)
        selected = QSignalSpy(self.view.address_selected)
        self.view.address_input.set_address_text('  ABC 2  ')
        self.assertEqual(self.view.address, 'abc2')
        self.assertEqual(changed.at(changed.count() - 1), ['abc2'])
        self.assertEqual(self.view._status.text(), '')
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
        self.assertIsNone(self.view.selected_address)
        for field in self.view.address_input._fields:
            self.assertNotIn(TEXT_CAUTION, field.styleSheet())
            self.assertNotIn(TEXT_NEW, field.styleSheet())
        self.view.address_input.clear()
        self.assertEqual(changed.at(changed.count() - 1), [''])
        self.assertEqual(self.view.address, '')
        self.assertEqual(selected.count(), 0)

    def test_whole_address_paste_filters_text_and_reports_full_replacement(self) -> None:
        """Connect whole-account paste to the form without submitting the replacement."""
        changed  = QSignalSpy(self.view.address_input_changed)
        selected = QSignalSpy(self.view.address_selected)
        address  = self.replacement.onion_address

        self.view.address_input.set_address_text('abc')
        formatted = ' '.join(address[index:index + 7].upper() for index in range(0, 56, 7))
        QApplication.clipboard().setText(formatted)
        field = self.view.address_input._fields[-1]
        field.setFocus()
        QTest.keyClick(field, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(self.view.address, address)
        self.assertEqual(changed.at(changed.count() - 1), [address])
        self.assertTrue(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'true')
        self.assertEqual(self.view._status.text(), '')
        self.assertIsNone(self.view.selected_address)
        for field in self.view.address_input._fields:
            self.assertIn(TEXT_NEW, field.styleSheet())
            self.assertNotIn(TEXT_CAUTION, field.styleSheet())
        self.assertEqual(selected.count(), 0)

        QApplication.clipboard().setText(self.profile.onion_address)
        field.paste()
        self.assertEqual(self.view.address, address)
        self.assertIsNone(self.view.selected_address)

    def test_complete_bad_checksum_own_and_reserved_addresses_cannot_be_selected(self) -> None:
        """Use the real validator for malformed and forbidden replacement identities."""
        selected = QSignalSpy(self.view.address_selected)
        cases    = (('a' * 56, 'Checksum error - Check that the entered address is correct.'),
                    (self.profile.onion_address, 'Error: Can not add own address.'),
                    (str(DummyID.DUMMY_CONTACT), 'Error: Can not add reserved address.'),
                    (str(DummyID.DUMMY_MEMBER), 'Error: Can not add reserved address.'))
        for address, message in cases:
            with self.subTest(address=address):
                self.view.address_input.set_address_text(address)
                self.assertEqual(self.view.address, address)
                self.assertEqual(self.view._status.text(), message)
                self.assertFalse(self.view.ok_button.isEnabled())
                self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
                for field in self.view.address_input._fields:
                    self.assertIn(TEXT_CAUTION, field.styleSheet())
                    self.assertNotIn(TEXT_NEW, field.styleSheet())
                self.view.submit()
                self.assertEqual(self.view._status.text(), message)
                self.assertIsNone(self.view.selected_address)
                self.assertEqual(selected.count(), 0)

    def test_direct_submit_rechecks_empty_or_incomplete_addresses(self) -> None:
        """Keep invalid input unselected even if submission bypasses the disabled button."""
        selected = QSignalSpy(self.view.address_selected)
        for address in ('', self.replacement.onion_address[:-1]):
            with self.subTest(address=address):
                self.view.address_input.set_address_text(address)
                self.view.submit()
                self.assertEqual(self.view._status.text(), 'Error: Invalid address length.')
                self.assertIsNone(self.view.selected_address)
                self.assertEqual(selected.count(), 0)

    def test_submission_publishes_backend_key_and_editing_discards_old_selection(self) -> None:
        """Publish the new key before notifying without changing the original identity."""
        selected = QSignalSpy(self.view.address_selected)
        observed: list[O[OnionPublicKeyContact]] = []
        self.view.address_selected.connect(lambda: observed.append(self.view.selected_address))
        self.view.address_input.set_address_text(self.replacement.onion_address)
        QTest.mouseClick(self.view.ok_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.view.selected_address, self.replacement)
        self.assertIsInstance(self.view.selected_address, OnionPublicKeyContact)
        self.assertEqual(observed, [self.replacement])
        self.assertEqual(selected.count(), 1)
        self.assertEqual(self.view.existing_address, self.existing.onion_address)
        self.assertIs(self.view.profile_pub_key, self.profile)
        self.assertEqual(self.view._pages.currentIndex(), 0)

        self.view.address_input.set_address_text(self.existing.onion_address)
        self.assertIsNone(self.view.selected_address)
        self.assertEqual(selected.count(), 1)
        self.assertEqual(self.view.address, self.existing.onion_address)
        self.view.address_input.clear()
        self.assertIsNone(self.view.selected_address)
        self.assertFalse(self.view.ok_button.isEnabled())

    def test_address_status_keeps_literal_backend_feedback_and_entered_address(self) -> None:
        """Display a backend failure without clearing or submitting the account draft."""
        selected = QSignalSpy(self.view.address_selected)
        self.view.address_input.set_address_text(self.replacement.onion_address)
        self.view.set_status('<b>Relay unavailable</b>')
        self.assertEqual(self.view._status.text(), '<b>Relay unavailable</b>')
        self.assertEqual(self.view._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.view.address, self.replacement.onion_address)
        self.assertTrue(self.view.ok_button.isEnabled())
        self.assertEqual(self.view._pages.currentIndex(), 0)
        self.assertIsNone(self.view.selected_address)
        self.assertEqual(selected.count(), 0)

    def test_rejected_address_edit_clears_selection_and_preserves_draft(self) -> None:
        """Require a fresh selection after rejecting an oversized replacement."""
        self.view.address_input.set_address_text(self.replacement.onion_address)
        self.view.submit()
        self.assertEqual(self.view.selected_address, self.replacement)
        selected = QSignalSpy(self.view.address_selected)
        self.view.address_input.set_address_text(self.replacement.onion_address + 'a')
        self.assertEqual(self.view.address, self.replacement.onion_address)
        self.assertIsNone(self.view.selected_address)
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
        self.assertEqual(self.view._status.text(),
                         'Error: Address input is too long or contains invalid characters.')
        self.assertEqual(selected.count(), 0)

    def test_confirmation_stages_name_program_and_clear_stale_codes_and_feedback(self) -> None:
        """Present each backend-requested stage without reusing a previous program's code."""
        entered = QSignalSpy(self.view.confirmation_entered)
        self.view.address_input.set_address_text(self.replacement.onion_address)
        self.view.submit()
        for from_receiver, program in ((True, 'Receiver'), (False, 'Relay')):
            with self.subTest(program=program):
                self.view.show_confirmation(from_receiver=from_receiver)
                self.assertEqual(self.view._pages.currentIndex(), 1)
                self.assertEqual(self.view._instructions.text(),
                                 f'Enter the confirmation code from {program} Program '
                                 'to confirm delivery of the contact address change.')
                self.assertEqual(self.view._instructions.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(self.view._confirmation_label.text(), f'Confirmation Code (from {program})')
                self.assertEqual(self.view._confirmation_code.text(), '')
                self.assertEqual(self.view._confirmation_status.text(), 'Ready')
                self.assertTrue(self.view._confirmation_code.hasFocus())
                self.assertTrue(self.view.ok_button.isEnabled())
                self.assertEqual(self.view.selected_address, self.replacement)
                self.assertEqual(self.view.address, self.replacement.onion_address)
                self.assertEqual(entered.count(), 0)
                self.assertEqual(self.view._receiver_delivery_countdown._timer.isActive(), from_receiver)
                self.assertEqual(self.view._resend_button.isHidden(), from_receiver)
                QTest.keyClicks(self.view._confirmation_code, 'a')
                self.view.set_status('Retry this stage')

    def test_complete_code_and_ok_submit_emit_typed_code_without_reselecting_address(self) -> None:
        """Forward confirmation input to the backend and retain its account binding."""
        entered  = QSignalSpy(self.view.confirmation_entered)
        selected = QSignalSpy(self.view.address_selected)
        self.view.show_confirmation(from_receiver=True)
        QTest.keyClicks(self.view._confirmation_code, 'a')
        QTest.keyClick(self.view._confirmation_code, Qt.Key.Key_Return)
        self.assertEqual(entered.count(), 0)
        QTest.keyClicks(self.view._confirmation_code, 'F')
        self.assertEqual(entered.at(0), ['aF'])
        self.assertEqual(entered.count(), 1)
        QTest.mouseClick(self.view.ok_button, Qt.MouseButton.LeftButton)
        self.assertEqual(entered.at(1), ['aF'])
        self.assertEqual(entered.count(), 2)
        self.assertEqual(selected.count(), 0)
        self.assertIsNone(self.view.selected_address)
        self.assertEqual(self.view._confirmation_status.text(), 'Ready')
        self.assertTrue(self.view._confirmation_code.isEnabled())
        self.assertEqual(self.view._pages.currentIndex(), 1)

    def test_confirmation_failure_selects_input_and_keeps_retry_controls(self) -> None:
        """Show literal backend feedback without accepting or clearing the entered code."""
        entered = QSignalSpy(self.view.confirmation_entered)
        self.view.show_confirmation(from_receiver=False)
        QTest.keyClicks(self.view._confirmation_code, '00')
        self.view.set_status('<b>Incorrect confirmation code</b>')
        self.assertEqual(self.view._confirmation_status.text(), '<b>Incorrect confirmation code</b>')
        self.assertEqual(self.view._confirmation_status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.view._confirmation_code.selectedText(), '00')
        self.assertTrue(self.view._confirmation_code.hasFocus())
        self.assertTrue(self.view._confirmation_code.isEnabled())
        self.assertTrue(self.view.ok_button.isEnabled())
        self.assertTrue(self.view._resend_button.isEnabled())
        self.assertEqual(entered.count(), 1)
        QTest.keyClicks(self.view._confirmation_code, 'ff')
        self.assertEqual(entered.at(1), ['ff'])
        self.assertEqual(entered.count(), 2)

    def test_resend_only_requests_delivery_and_keeps_confirmation_input(self) -> None:
        """Leave backend delivery state authoritative when the user resends a change."""
        resend   = QSignalSpy(self.view.resend_requested)
        entered  = QSignalSpy(self.view.confirmation_entered)
        selected = QSignalSpy(self.view.address_selected)
        self.view.show_confirmation(from_receiver=False)
        QTest.keyClicks(self.view._confirmation_code, 'a')
        for attempt in range(1, 3):
            with self.subTest(attempt=attempt):
                QTest.mouseClick(self.view._resend_button, Qt.MouseButton.LeftButton)
                self.assertEqual(resend.count(), attempt)
                self.assertEqual(self.view._confirmation_code.text(), 'a')
                self.assertEqual(self.view._confirmation_status.text(), 'Ready')
        self.assertEqual(entered.count(), 0)
        self.assertEqual(selected.count(), 0)

    def test_receiver_countdown_retries_and_stops_on_relay_transition_cancel_or_close(self) -> None:
        """Repeat only Receiver delivery and retire retries when its stage ends."""
        self.view.show_confirmation(from_receiver=True)
        countdown = self.view._receiver_delivery_countdown
        resend = QSignalSpy(self.view.resend_requested)
        with patch('src.gui.common.widgets.resend_countdown.QElapsedTimer.elapsed', return_value=5000):
            self.assertTrue(resend.wait(1000))
        self.assertEqual(resend.count(), 1)
        self.view.show_confirmation(from_receiver=False)
        self.assertFalse(countdown._timer.isActive())
        self.assertTrue(countdown.isHidden())
        self.assertTrue(self.view._resend_button.isVisible())
        self.view.show_confirmation(from_receiver=True)
        self.view.cancel_button.click()
        self.assertFalse(countdown._timer.isActive())
        self.view.show_confirmation(from_receiver=True)
        self.view.close()
        self.assertFalse(countdown._timer.isActive())

    def test_automatic_delivery_feedback_preserves_partially_typed_confirmation(self) -> None:
        """Update retry progress without selecting text or stealing focus from code entry."""
        self.view.show_confirmation(from_receiver=True)
        self.view._confirmation_code.setText('a')
        self.view._confirmation_code.deselect()
        self.view.set_status('Address change sent', focus_confirmation=False)
        self.assertEqual(self.view._confirmation_status.text(), 'Address change sent')
        self.assertEqual(self.view._confirmation_code.text(), 'a')
        self.assertEqual(self.view._confirmation_code.selectedText(), '')

    def test_cancel_and_help_callbacks_work_on_address_and_confirmation_pages(self) -> None:
        """Keep navigation callbacks independent of account or code submission."""
        selected = QSignalSpy(self.view.address_selected)
        entered  = QSignalSpy(self.view.confirmation_entered)
        for confirmation in (False, True):
            with self.subTest(confirmation=confirmation):
                if confirmation:
                    self.view.show_confirmation(from_receiver=True)
                QTest.mouseClick(self.view.cancel_button, Qt.MouseButton.LeftButton)
                QTest.mouseClick(self.view.help_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.actions, ['cancel', 'help', 'cancel', 'help'])
        self.assertEqual(selected.count(), 0)
        self.assertEqual(entered.count(), 0)

    def test_scroll_follows_native_entry_and_backspace_between_chunk_rows(self) -> None:
        """Keep the focused chunk visible as typing and deletion cross grid rows."""
        self.view.resize(560, 320)
        # Both end rows must not fit at once, so backspace must scroll upward.
        self.view._scroll.setFixedHeight(200)
        self.view.address_input.setFocus()
        self.app.processEvents()
        fields    = self.view.address_input._fields
        scrollbar = self.view._scroll.verticalScrollBar()
        for index in range(7):
            QTest.keyClicks(fields[index], 'aaaaaaa')
            self.app.processEvents()
            self.assertTrue(fields[index + 1].hasFocus())
            self.assert_in_view(fields[index + 1])
        forward_scroll = scrollbar.value()
        self.assertGreater(forward_scroll, 0)
        for _ in range(49):
            focus = self.app.focusWidget()
            self.assertIsNotNone(focus)
            QTest.keyClick(cast(QWidget, focus), Qt.Key.Key_Backspace)
            self.app.processEvents()
        self.assertTrue(fields[0].hasFocus())
        self.assert_in_view(fields[0])
        self.assertLess(scrollbar.value(), forward_scroll)
        self.assertEqual(self.view.address, '')
        self.assertFalse(self.view.ok_button.isEnabled())

    def test_accent_change_preserves_address_and_feedback_on_both_pages(self) -> None:
        """Apply the active help and scrollbar accent without altering input or stage."""
        self.view.address_input.set_address_text(self.replacement.onion_address)
        self.view.set_status('Retry transport')
        self.view.set_accent_color('#abcdef')
        self.assertEqual(self.view.help_button.objectName(), 'changeContactAddressHelpButton')
        self.assertIn('#abcdef', self.view.help_button.styleSheet())
        self.assertIn('#abcdef', self.view._scroll.styleSheet())
        self.assertIn(BG_0_CANVAS, self.view._scroll.styleSheet())
        self.assertEqual(self.view.address, self.replacement.onion_address)
        self.assertEqual(self.view._status.text(), 'Retry transport')
        self.assertEqual(self.view._pages.currentIndex(), 0)
        self.view.show_confirmation(from_receiver=True)
        QTest.keyClicks(self.view._confirmation_code, 'a')
        self.view.set_status('Receiver unavailable')
        self.view.set_accent_color('#fedcba')
        self.assertIn('#fedcba', self.view.help_button.styleSheet())
        self.assertIn('#fedcba', self.view._scroll.styleSheet())
        self.assertEqual(self.view._confirmation_code.text(), 'a')
        self.assertEqual(self.view._confirmation_status.text(), 'Receiver unavailable')
        self.assertEqual(self.view._pages.currentIndex(), 1)
        self.assertEqual(self.view.address, self.replacement.onion_address)
