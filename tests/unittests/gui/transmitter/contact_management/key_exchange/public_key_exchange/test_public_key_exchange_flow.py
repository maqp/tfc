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

from dataclasses import replace
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QWidget

from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.statics import CryptoVarLength, PublicKeyEncoding
from src.common.utils.encoding import decode_bound_public_key, encode_bound_public_key
from src.gui.common.theme.colors import BG_0_CANVAS, TEXT_CAUTION, TEXT_NEW, TEXT_NORMAL
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import (
    MLKEM1024X448KeyExchangeDialog,
    PublicKeyClearPopover,
)
from tests.factories import create_contact


class TestPublicKeyExchangeFlow(unittest.TestCase):
    """Exercise real account-bound key input and Receiver confirmation without protocol I/O."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for key grids, actual buttons and delayed feedback."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare distinct identity-bound keys and a backend with exact validation behavior."""
        self.owner = QWidget()
        self.owner.resize(1000, 800)
        self.owner.show()
        self.alice = create_contact().onion_address
        self.bob = create_contact('Bob').onion_address
        self.user = create_contact('Charlie').onion_address
        self.key = (bytes(range(256)) * 7)[:CryptoVarLength.HYBRID_PUBLIC_KEY]
        self.encoded = encode_bound_public_key(self.key, bytes(PublicKeyEncoding.BASE32), self.alice, self.user)
        self.bob_encoded = encode_bound_public_key(bytes(reversed(self.key)), bytes(PublicKeyEncoding.BASE32),
                                                  self.bob, self.user)
        self.display = MLKEM1024X448PublicKeyDisplay('Alice', self.user, self.alice, 'Own public key')
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.pending_contact_confirmation_required.return_value = False
        self.backend.validate_contact_mlkem1024x448_public_key.side_effect = self.validate_alice_key
        self.backend.complete_mlkem1024x448_contact_add.return_value = True
        self.dialog = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, self.backend), self.display)
        self.dialog.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy dialogs and their queued callbacks with the common owner."""
        self.app.processEvents()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def validate_alice_key(self, text: str, encoding: bytes) -> None:
        """Require Alice's ordered checksum binding at the backend boundary."""
        decoded = decode_bound_public_key(text, encoding, self.alice, self.user)
        self.assertEqual(decoded, self.key)

    def enter_key(self, text: str) -> None:
        """Use the grid's normal change notification to submit a full or partial edit."""
        self.dialog._contact_public_key.set_public_key_text(text, emit_changed=True)
        self.assertTrue(QSignalSpy(self.dialog._public_key_input_timer.timeout).wait(1000))
        self.app.processEvents()

    def receiver_step(self) -> None:
        """Accept one valid public key using the dialog's native OK button."""
        self.enter_key(self.encoded)
        QTest.mouseClick(self.dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
        self.assertIs(self.dialog._stack.currentWidget(), self.dialog._receiver_page)

    def pending_contact_dialog(self) -> MLKEM1024X448KeyExchangeDialog:
        """Open the initial delivery step before Receiver confirms contact creation."""
        self.backend.pending_contact_confirmation_required.return_value = True
        dialog = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, self.backend), self.display)
        dialog.show()
        self.app.processEvents()
        self.backend.reset_mock()
        return dialog

    def clear_popover(self) -> PublicKeyClearPopover:
        """Require the real destructive confirmation currently anchored to Clear."""
        popover = self.dialog._clear_public_key_popover.popover
        self.assertIsNotNone(popover)
        assert isinstance(popover, PublicKeyClearPopover)
        return popover

    def click_clear_action(self, text: str) -> None:
        """Activate the displayed intent in the destructive clear confirmation."""
        button = next(button for button in self.clear_popover().findChildren(QPushButton) if button.text() == text)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_restore_queues_cached_input_once_without_submission(self) -> None:
        """Initialization only reports the pending snapshot to Relay, with durable storage disabled."""
        self.assertIn('Alice', self.dialog.windowTitle())
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.assertEqual(self.dialog._public_key_ok_button.property('readyToSend'), 'false')
        self.backend.queue_partial_mlkem1024x448_public_key.assert_called_once_with(
            '', bytes(PublicKeyEncoding.BASE32), store=False, sync=True)
        self.backend.submit_contact_mlkem1024x448_public_key.assert_not_called()
        self.backend.queue_mlkem1024x448_contact_data.assert_not_called()
        self.assertEqual(self.dialog._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.dialog._receiver_status.textFormat(), Qt.TextFormat.PlainText)
        self.dialog.set_accent_color('#123456')
        self.assertIn('#123456', self.dialog._public_key_scroll.styleSheet())

    def test_restore_base58_preserves_key_and_contact_binding_without_encoding_signals(self) -> None:
        """A cached full Base58 key restores silently before the one queued validation pass."""
        encoded58 = encode_bound_public_key(self.key, bytes(PublicKeyEncoding.BASE58), self.alice, self.user)
        display = replace(self.display, contact_public_key=encoded58,
                          contact_public_key_encoding=bytes(PublicKeyEncoding.BASE58))
        backend = Mock(spec=TransmitterBackend)
        backend.pending_contact_confirmation_required.return_value = False
        restored = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, backend), display)
        restored.show()
        self.app.processEvents()
        self.assertEqual(restored._contact_public_key.encoding, bytes(PublicKeyEncoding.BASE58))
        self.assertEqual(restored._switch_encoding_button.text(), 'Switch to Base32')
        self.assertEqual(restored._contact_public_key.public_key_text(), encoded58)
        backend.queue_partial_mlkem1024x448_public_key.assert_called_once_with(
            encoded58, bytes(PublicKeyEncoding.BASE58), store=False, sync=True)
        backend.validate_contact_mlkem1024x448_public_key.assert_called_once_with(encoded58, bytes(PublicKeyEncoding.BASE58))
        backend.submit_contact_mlkem1024x448_public_key.assert_not_called()
        self.assertTrue(restored._public_key_ok_button.isEnabled())
        partial = replace(self.display, contact_public_key='abc    def', contact_public_key_is_partial=True)
        partial_backend = Mock(spec=TransmitterBackend)
        partial_backend.pending_contact_confirmation_required.return_value = False
        partial_dialog = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, partial_backend), partial)
        self.app.processEvents()
        partial_backend.queue_partial_mlkem1024x448_public_key.assert_called_once_with(
            'abc    def', bytes(PublicKeyEncoding.BASE32), store=False, sync=True)
        self.assertFalse(partial_dialog._public_key_ok_button.isEnabled())

    def test_typing_order_notice_scrolls_with_the_key_grid_only_when_contact_goes_first(self) -> None:
        """Show the backend's waiting notice in white on the key input's dark canvas."""
        self.assertIsNone(self.dialog.findChild(QLabel, 'contactFirstLabel'))
        display = replace(self.display, contact_types_key_first=True)
        waiting = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, self.backend), display)
        waiting.show()
        QApplication.processEvents()
        notice = waiting.findChild(QLabel, 'contactFirstLabel')
        assert isinstance(notice, QLabel)
        self.assertEqual(notice.text(), 'Contact types the public key first. This may take hours\n'
                                      'or days depending on their available time.')
        self.assertEqual(notice.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(notice.wordWrap())
        self.assertIn(f'background: {BG_0_CANVAS}', notice.styleSheet())
        self.assertIn(f'color: {TEXT_NORMAL}', notice.styleSheet())
        contents = waiting._public_key_scroll.widget()
        self.assertIs(notice.parentWidget(), contents)
        self.assertIs(waiting._contact_public_key.parentWidget(), contents)
        layout = cast(QWidget, contents).layout()
        assert layout is not None
        self.assertEqual(layout.spacing(), 0)
        notice_item = layout.itemAt(0)
        grid_item   = layout.itemAt(1)
        assert notice_item is not None
        assert grid_item is not None
        self.assertIs(notice_item.widget(), notice)
        self.assertIs(grid_item.widget(), waiting._contact_public_key)

    def test_status_follows_active_page_and_removes_stale_feedback(self) -> None:
        """Errors remain literal text on the current page with stale page feedback hidden."""
        self.dialog._set_status('<b>backend error</b>', caution=True)
        self.assertEqual(self.dialog._status.text(), '<b>backend error</b>')
        self.assertIn(TEXT_CAUTION, self.dialog._status.styleSheet())
        self.dialog._stack.setCurrentWidget(self.dialog._receiver_page)
        self.dialog._set_status('Receiver success', success=True)
        self.assertTrue(self.dialog._status.isHidden())
        self.assertEqual(self.dialog._status.styleSheet(), '')
        self.assertEqual(self.dialog._receiver_status.text(), 'Receiver success')
        self.assertIn(TEXT_NEW, self.dialog._receiver_status.styleSheet())
        self.dialog._set_status('')
        self.assertTrue(self.dialog._receiver_status.isHidden())

    def test_deleted_workflow_cannot_queue_its_pending_restore(self) -> None:
        """Retire initialization callbacks with the closed workflow before they reach its backend."""
        backend = Mock(spec=TransmitterBackend)
        backend.pending_contact_confirmation_required.return_value = False
        deleted = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, backend), self.display)
        deleted.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()
        backend.queue_partial_mlkem1024x448_public_key.assert_not_called()
        backend.submit_contact_mlkem1024x448_public_key.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_grid_clicks_select_relay_key_without_storing_input(self) -> None:
        """Send empty input for every click, including repeated clicks after encoding changes."""
        for encoding in (PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE58):
            with self.subTest(encoding=encoding):
                self.dialog._contact_public_key.set_encoding(bytes(encoding))
                self.backend.reset_mock()
                for index in (0, 0, 1):
                    QTest.mouseClick(self.dialog._contact_public_key._fields[index], Qt.MouseButton.LeftButton)
                self.assertEqual(self.backend.queue_partial_mlkem1024x448_public_key.call_args_list,
                                 [call('', bytes(encoding), store=False, sync=True)] * 3)
                self.backend.validate_mlkem1024x448_exchange.assert_called_with(self.alice, self.user)
                self.backend.submit_contact_mlkem1024x448_public_key.assert_not_called()
                self.assertFalse(self.dialog._public_key_ok_button.isEnabled())

    def test_grid_clicks_do_not_send_when_any_chunk_has_text_or_key_is_accepted(self) -> None:
        """Leave partial drafts and accepted exchanges untouched by selection clicks."""
        grid = self.dialog._contact_public_key
        grid._fields[1].setText('abc')
        self.backend.reset_mock()
        QTest.mouseClick(grid._fields[0], Qt.MouseButton.LeftButton)
        self.backend.queue_partial_mlkem1024x448_public_key.assert_not_called()
        self.assertEqual(grid.partial_public_key_text(), '       abc')

        grid.set_public_key_text('')
        self.dialog._public_key_accepted = True
        QTest.mouseClick(grid._fields[0], Qt.MouseButton.LeftButton)
        self.backend.queue_partial_mlkem1024x448_public_key.assert_not_called()

    def test_empty_grid_click_rejects_stale_exchange_and_displays_queue_errors(self) -> None:
        """Keep backend failures inside the click callback and show their reason."""
        self.backend.reset_mock()
        self.backend.validate_mlkem1024x448_exchange.side_effect = RuntimeError('Select the owning profile.')
        QTest.mouseClick(self.dialog._contact_public_key._fields[0], Qt.MouseButton.LeftButton)
        self.backend.queue_partial_mlkem1024x448_public_key.assert_not_called()
        self.assertEqual(self.dialog._status.text(), 'Select the owning profile.')

        self.backend.validate_mlkem1024x448_exchange.side_effect = None
        self.backend.queue_partial_mlkem1024x448_public_key.side_effect = RuntimeError('Traffic masking is enabled.')
        QTest.mouseClick(self.dialog._contact_public_key._fields[0], Qt.MouseButton.LeftButton)
        self.assertEqual(self.dialog._status.text(), 'Traffic masking is enabled.')

    def test_encoding_switch_keeps_same_ordered_address_key_and_updates_relay_once(self) -> None:
        """Convert the complete key through the menu without changing recipient identity."""
        self.enter_key(self.encoded)
        self.backend.queue_partial_mlkem1024x448_public_key.reset_mock()
        self.dialog._public_key_menu_button.click()
        QTest.mouseClick(self.dialog._switch_encoding_button, Qt.MouseButton.LeftButton)
        self.assertTrue(QSignalSpy(self.dialog._public_key_input_timer.timeout).wait(1000))
        converted = self.dialog._contact_public_key.public_key_text()
        self.assertEqual(decode_bound_public_key(converted, bytes(PublicKeyEncoding.BASE58), self.alice, self.user), self.key)
        self.backend.queue_partial_mlkem1024x448_public_key.assert_called_once_with(converted, bytes(PublicKeyEncoding.BASE58))
        self.dialog._public_key_menu_button.click()
        QTest.mouseClick(self.dialog._switch_encoding_button, Qt.MouseButton.LeftButton)
        self.assertTrue(QSignalSpy(self.dialog._public_key_input_timer.timeout).wait(1000))
        self.assertEqual(self.dialog._contact_public_key.public_key_text(), self.encoded)
        self.assertEqual(self.backend.queue_partial_mlkem1024x448_public_key.call_count, 2)
        self.assertEqual(self.backend.validate_contact_mlkem1024x448_public_key.call_count, 3)
        # Offscreen Qt does not restore the active window after a native popup closes.
        self.dialog.activateWindow()
        self.dialog._public_key_scroll.setFixedHeight(120)
        self.app.processEvents()
        # Retire old encoding fields before testing focus on their replacement grid.
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.LayoutRequest)
        self.app.processEvents()
        last_field = self.dialog._contact_public_key._fields[-1]
        last_field.setFocus()
        self.app.processEvents()
        self.assertTrue(last_field.hasFocus())
        self.assertGreater(self.dialog._public_key_scroll.verticalScrollBar().value(), 0)

    def test_clear_requires_confirmation_and_preserves_input_on_backend_failure(self) -> None:
        """Cancel and failed clear retain the key; confirmed backend clear disables acceptance."""
        self.enter_key(self.encoded)
        self.dialog._public_key_menu_button.click()
        QTest.mouseClick(self.dialog._clear_public_key_button, Qt.MouseButton.LeftButton)
        labels = [label.text() for label in self.clear_popover().findChildren(QLabel)]
        self.assertIn('Clear Public Key', labels)
        self.assertIn('Are you sure you want to clear all public key input fields?', labels)
        self.click_clear_action('Cancel')
        self.backend.clear_mlkem1024x448_public_key_input.assert_not_called()
        self.assertEqual(self.dialog._contact_public_key.public_key_text(), self.encoded)
        self.dialog._clear_public_key_button.click()
        self.dialog._clear_public_key_button.click()
        self.assertIsNone(self.dialog._clear_public_key_popover.popover)
        self.dialog._clear_public_key_button.click()
        self.backend.clear_mlkem1024x448_public_key_input.side_effect = OSError('Clear failed')
        self.click_clear_action('Clear')
        self.assertEqual(self.dialog._contact_public_key.public_key_text(), self.encoded)
        self.assertEqual(self.dialog._status.text(), 'Clear failed')
        self.backend.clear_mlkem1024x448_public_key_input.side_effect = None
        self.dialog._clear_public_key_button.click()
        self.click_clear_action('Clear')
        self.backend.clear_mlkem1024x448_public_key_input.assert_called_with(bytes(PublicKeyEncoding.BASE32))
        self.assertEqual(self.backend.clear_mlkem1024x448_public_key_input.call_count, 2)
        self.assertEqual(self.dialog._contact_public_key.public_key_text(), '')
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.assertEqual(self.dialog._status.text(), 'Public key input cleared')

    def test_resend_countdown_uses_owned_timer_and_failure_leaves_feedback(self) -> None:
        """Successful resend updates feedback twice; a failed resend does not start another countdown."""
        self.dialog._resend_timer.setInterval(10)
        timeout = QSignalSpy(self.dialog._resend_timer.timeout)
        self.dialog._public_key_menu_button.click()
        QTest.mouseClick(self.dialog._resend_button, Qt.MouseButton.LeftButton)
        self.backend.resend_mlkem1024x448_public_key.assert_called_once_with()
        self.assertEqual(self.dialog._resend_button.text(), 'Resent (2)')
        self.assertTrue(timeout.wait(1000))
        self.assertEqual(self.dialog._resend_button.text(), 'Resent (1)')
        self.assertTrue(timeout.wait(1000))
        self.assertEqual(self.dialog._resend_button.text(), 'Resend Public Key')
        self.assertFalse(self.dialog._resend_timer.isActive())
        self.backend.resend_mlkem1024x448_public_key.side_effect = OSError('Resend failed')
        self.dialog._resend_button.click()
        self.assertEqual(self.dialog._status.text(), 'Resend failed')
        self.assertFalse(self.dialog._resend_timer.isActive())

    def test_owner_connects_ok_and_both_buttons_hide_after_acceptance(self) -> None:
        """An embedded owner alone connects OK, preventing duplicate backend submission."""
        ok = QPushButton(self.owner)
        help_button = QPushButton('Help', self.owner)
        backend = Mock(spec=TransmitterBackend)
        backend.pending_contact_confirmation_required.return_value = False
        dialog = MLKEM1024X448KeyExchangeDialog(self.owner, cast(TransmitterBackend, backend), self.display,
                                              ok_button=ok, help_button=help_button)
        dialog.show()
        self.app.processEvents()
        dialog._contact_public_key.set_public_key_text(self.encoded, emit_changed=True)
        self.assertTrue(QSignalSpy(dialog._public_key_input_timer.timeout).wait(1000))
        self.assertTrue(ok.isEnabled())
        ok.click()
        backend.submit_contact_mlkem1024x448_public_key.assert_not_called()
        ok.clicked.connect(dialog.accept_contact_public_key)
        ok.click()
        backend.submit_contact_mlkem1024x448_public_key.assert_called_once_with(self.encoded, bytes(PublicKeyEncoding.BASE32))
        backend.queue_mlkem1024x448_contact_data.assert_called_once_with(TrustLevel.TOFU)
        self.assertTrue(ok.isHidden())
        self.assertTrue(help_button.isHidden())
        self.assertFalse(help_button.isEnabled())
        self.backend.submit_contact_mlkem1024x448_public_key.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_inactive_exchange_callbacks_preserve_draft_and_skip_backend_actions(self) -> None:
        """Ignore disabled workflows and report stale identity failures before acting."""
        self.enter_key('abc')
        callbacks = (self.dialog._resend_public_key,
                     self.dialog._clear_public_key_input,
                     self.dialog.accept_contact_public_key,
                     self.dialog._flush_public_key_input,
                     self.dialog._update_contact_public_key_state,
                     self.dialog._open_public_key_menu,
                     self.dialog._switch_public_key_encoding,
                     self.dialog._queue_current_partial_public_key,
                     self.dialog._resend_contact_data,
                     self.dialog._complete_contact_add)
        for disabled in (True, False):
            with self.subTest(disabled=disabled):
                self.dialog.setEnabled(not disabled)
                self.backend.reset_mock()
                self.backend.validate_mlkem1024x448_exchange.side_effect = OSError('Exchange changed')
                self.dialog._public_key_input_pending = True
                for callback in callbacks:
                    callback()
                if disabled:
                    self.assertEqual(self.backend.mock_calls, [])
                else:
                    self.assertEqual(self.backend.mock_calls,
                                     [call.validate_mlkem1024x448_exchange(self.alice, self.user)] * len(callbacks))
                    self.assertEqual(self.dialog._status.text(), 'Exchange changed')
                self.assertEqual(self.dialog._contact_public_key.public_key_text(), 'abc')
                self.assertEqual(self.dialog._contact_public_key.encoding, bytes(PublicKeyEncoding.BASE32))
                self.assertFalse(self.dialog._public_key_accepted)
                self.assertFalse(self.dialog._closing_after_confirm)
                self.assertFalse(self.dialog._public_key_menu.isVisible())
                self.assertFalse(self.dialog._resend_timer.isActive())

    def test_rejected_input_disables_acceptance_and_preserves_key_draft(self) -> None:
        """Report grid rejection without submitting or replacing the complete draft."""
        self.enter_key(self.encoded)
        self.backend.reset_mock()
        self.dialog._contact_public_key.input_rejected.emit()
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.assertEqual(self.dialog._contact_public_key.public_key_text(), self.encoded)
        self.assertEqual(self.dialog._status.text(),
                         'Check the length, characters, and checksum of the public key.')
        self.assertEqual(self.backend.mock_calls, [])

    def test_blocked_paste_preserves_a_complete_keys_acceptance(self) -> None:
        """Tell users how to paste again without invalidating the key already in the grid."""
        self.enter_key(self.encoded)
        self.backend.reset_mock()
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        clipboard.setText(self.encoded)

        self.dialog._contact_public_key._fields[-1].paste()

        self.assertTrue(self.dialog._public_key_ok_button.isEnabled())
        self.assertEqual(self.dialog._status.text(), 'Clear Public Key before pasting.')
        self.assertEqual(clipboard.text(), self.encoded)
        self.assertEqual(self.backend.mock_calls, [])

    def test_partial_input_and_queue_failures_cannot_claim_key_readiness(self) -> None:
        """Incomplete edits never validate; Relay queue failures expose status without submitting."""
        self.dialog._contact_public_key._fields[0].setFocus()
        QTest.keyClicks(self.dialog._contact_public_key._fields[0], 'abc')
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.backend.validate_contact_mlkem1024x448_public_key.assert_not_called()
        self.backend.queue_partial_mlkem1024x448_public_key.side_effect = OSError('Relay unavailable')
        self.enter_key('abcd')
        self.assertEqual(self.dialog._status.text(), 'Relay unavailable')
        self.dialog._queue_current_partial_public_key()
        self.assertEqual(self.dialog._status.text(), 'Relay unavailable')
        self.backend.submit_contact_mlkem1024x448_public_key.assert_not_called()

    def test_batched_edits_queue_latest_draft_once_and_save_after_idle(self) -> None:
        """Batch edits for Relay and persist the resulting draft after the save timer fires."""
        self.backend.reset_mock()
        self.dialog._draft_save_timer.setInterval(10)
        self.dialog._contact_public_key.set_public_key_text('abc', emit_changed=True)
        self.dialog._contact_public_key.set_public_key_text('abcdef', emit_changed=True)
        self.backend.queue_partial_mlkem1024x448_public_key.assert_not_called()
        self.assertTrue(self.dialog._public_key_input_timer.isActive())
        self.assertTrue(QSignalSpy(self.dialog._public_key_input_timer.timeout).wait(1000))
        self.backend.queue_partial_mlkem1024x448_public_key.assert_called_once_with(
            'abcdef', bytes(PublicKeyEncoding.BASE32))
        self.assertFalse(self.dialog._public_key_input_pending)
        self.assertTrue(self.dialog._public_key_input_dirty)
        self.assertTrue(QSignalSpy(self.dialog._draft_save_timer.timeout).wait(1000))
        self.backend.save_mlkem1024x448_public_key_input.assert_called_once_with()
        self.assertFalse(self.dialog._public_key_input_dirty)
        self.dialog._save_public_key_input()
        self.backend.save_mlkem1024x448_public_key_input.assert_called_once_with()

    def test_failed_draft_save_remains_dirty_until_sync_retries_and_sends_snapshot(self) -> None:
        """Retain unsaved input on storage failure and let Sync retry before its full snapshot."""
        self.enter_key('abc')
        self.backend.reset_mock()
        self.backend.save_mlkem1024x448_public_key_input.side_effect = OSError('Draft save failed')
        self.dialog._draft_save_timer.setInterval(10)
        self.dialog._draft_save_timer.start()
        self.assertTrue(QSignalSpy(self.dialog._draft_save_timer.timeout).wait(1000))
        self.assertEqual(self.dialog._status.text(), 'Draft save failed')
        self.assertIn(TEXT_CAUTION, self.dialog._status.styleSheet())
        self.assertTrue(self.dialog._public_key_input_dirty)
        self.assertFalse(self.dialog._draft_save_timer.isActive())
        self.backend.save_mlkem1024x448_public_key_input.side_effect = None
        self.backend.reset_mock()
        self.dialog._public_key_menu_button.click()
        sync = next(button for button in self.dialog._public_key_menu.findChildren(QPushButton)
                    if button.text() == 'Sync')
        sync.click()
        operations = [operation for operation in self.backend.mock_calls
                      if operation[0] != 'validate_mlkem1024x448_exchange']
        self.assertEqual(operations, [call.save_mlkem1024x448_public_key_input(),
                                      call.queue_partial_mlkem1024x448_public_key(
                                          'abc', bytes(PublicKeyEncoding.BASE32), store=False, sync=True)])
        self.assertFalse(self.dialog._public_key_input_dirty)

    def test_hiding_flushes_pending_edits_and_saves_before_timers_fire(self) -> None:
        """Leaving the screen delivers and persists the last edit without waiting for idle."""
        self.backend.reset_mock()
        self.dialog._contact_public_key.set_public_key_text('abc', emit_changed=True)
        self.dialog.hide()
        operations = [operation for operation in self.backend.mock_calls
                      if operation[0] != 'validate_mlkem1024x448_exchange']
        self.assertEqual(operations, [call.queue_partial_mlkem1024x448_public_key('abc', bytes(PublicKeyEncoding.BASE32)),
                                      call.save_mlkem1024x448_public_key_input()])
        self.assertFalse(self.dialog._public_key_input_pending)
        self.assertFalse(self.dialog._public_key_input_dirty)
        self.assertFalse(self.dialog._public_key_input_timer.isActive())
        self.assertFalse(self.dialog._draft_save_timer.isActive())

    def test_backend_validation_rejects_bobs_key_and_only_enables_alice(self) -> None:
        """A complete key bound to Bob must never become an accepted Alice key."""
        self.enter_key(self.bob_encoded)
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.assertIn(TEXT_CAUTION, self.dialog._status.styleSheet())
        self.backend.submit_contact_mlkem1024x448_public_key.assert_not_called()
        self.backend.validate_contact_mlkem1024x448_public_key.assert_called_once_with(
            self.bob_encoded, bytes(PublicKeyEncoding.BASE32))
        self.enter_key(self.encoded)
        self.assertTrue(self.dialog._public_key_ok_button.isEnabled())
        self.assertEqual(self.dialog._status.text(), 'Public key complete')
        self.assertIn(TEXT_NEW, self.dialog._status.styleSheet())
        self.enter_key('abc')
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.assertTrue(self.dialog._status.isHidden())

    def test_submit_or_delivery_failure_keeps_entry_open_without_claiming_delivery(self) -> None:
        """Backend failure at either operation leaves public-key entry available for a retry."""
        self.enter_key(self.encoded)
        self.backend.submit_contact_mlkem1024x448_public_key.side_effect = RuntimeError('Submission failed')
        self.dialog._public_key_ok_button.click()
        self.assertEqual(self.dialog._status.text(), 'Submission failed')
        self.backend.queue_mlkem1024x448_contact_data.assert_not_called()
        self.assertIs(self.dialog._stack.currentWidget(), self.dialog._public_key_page)
        self.assertFalse(self.dialog._public_key_accepted)
        self.backend.submit_contact_mlkem1024x448_public_key.side_effect = None
        self.backend.queue_mlkem1024x448_contact_data.side_effect = RuntimeError('Delivery failed')
        self.dialog._public_key_ok_button.click()
        self.assertEqual(self.dialog._status.text(), 'Delivery failed')
        self.assertFalse(self.dialog._public_key_accepted)
        self.backend.queue_mlkem1024x448_contact_data.assert_called_once_with(TrustLevel.TOFU)

    def test_successful_key_acceptance_orders_submission_before_delivery_and_runs_once(self) -> None:
        """Freeze entry only after the exact key is submitted and TOFU contact data is queued."""
        self.receiver_step()
        operations = [operation for operation in self.backend.mock_calls
                      if operation[0] in ('submit_contact_mlkem1024x448_public_key', 'queue_mlkem1024x448_contact_data')]
        self.assertEqual(operations, [call.submit_contact_mlkem1024x448_public_key(self.encoded, bytes(PublicKeyEncoding.BASE32)),
                                      call.queue_mlkem1024x448_contact_data(TrustLevel.TOFU)])
        self.dialog.accept_contact_public_key()
        self.backend.submit_contact_mlkem1024x448_public_key.assert_called_once_with(self.encoded, bytes(PublicKeyEncoding.BASE32))
        self.assertFalse(self.dialog._public_key_ok_button.isEnabled())
        self.assertTrue(self.dialog._resend_button.isHidden())
        self.assertEqual(self.dialog._receiver_status.text(), 'Contact data sent to Receiver; key trust level set to 0 (TOFU)')
        self.backend.complete_mlkem1024x448_contact_add.assert_not_called()

    def test_receiver_resend_failure_and_success_use_existing_pending_delivery(self) -> None:
        """Automatic key retries recover from delivery errors without changing TOFU policy."""
        self.receiver_step()
        countdown = self.dialog._receiver_delivery_countdown
        self.assertTrue(countdown.isVisible())
        self.assertTrue(countdown._timer.isActive())
        self.assertFalse(any(button.text() == 'Resend Contact Data'
                             for button in self.dialog._receiver_page.findChildren(QPushButton)))
        self.backend.resend_mlkem1024x448_contact_data.side_effect = OSError('Contact delivery failed')
        countdown.resend_requested.emit()
        self.assertEqual(self.dialog._receiver_status.text(), 'Contact delivery failed')
        self.assertTrue(countdown._timer.isActive())
        self.backend.resend_mlkem1024x448_contact_data.side_effect = None
        countdown.resend_requested.emit()
        self.assertEqual(self.dialog._receiver_status.text(), 'Contact data resent to Receiver')
        self.assertEqual(self.backend.resend_mlkem1024x448_contact_data.call_count, 2)
        self.assertEqual(self.backend.submit_contact_mlkem1024x448_public_key.call_count, 1)

    def test_receiver_confirmation_retries_failures_and_accepts_only_backend_success(self) -> None:
        """Incorrect or failed confirmation stays editable; backend success emits acceptance once."""
        self.receiver_step()
        code = self.dialog._receiver_confirmation_code
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog._complete_contact_add()
        self.assertEqual(self.dialog._receiver_status.text(), 'Enter the 2-character Receiver confirmation code')
        self.backend.complete_mlkem1024x448_contact_add.assert_not_called()
        self.backend.complete_mlkem1024x448_contact_add.return_value = False
        code.setText('af')
        self.assertTrue(self.dialog._receiver_delivery_countdown._timer.isActive())
        self.assertEqual(self.dialog._receiver_status.text(), 'Incorrect Receiver confirmation code')
        self.assertEqual(code.selectedText(), 'af')
        self.assertEqual(accepted.count(), 0)
        code.setText('a')
        self.assertTrue(self.dialog._receiver_status.isHidden())
        self.backend.complete_mlkem1024x448_contact_add.side_effect = OSError('Commit failed')
        code.setText('bf')
        self.assertEqual(self.dialog._receiver_status.text(), 'Commit failed')
        self.assertTrue(code.isEnabled())
        self.assertEqual(accepted.count(), 0)
        self.backend.complete_mlkem1024x448_contact_add.side_effect = None
        self.backend.complete_mlkem1024x448_contact_add.return_value = True
        code.setText('cf')
        self.assertFalse(self.dialog._receiver_delivery_countdown._timer.isActive())
        self.assertTrue(self.dialog._receiver_delivery_countdown.isHidden())
        self.assertEqual(accepted.count(), 1)
        self.assertFalse(code.isEnabled())
        self.assertTrue(self.dialog._closing_after_confirm)
        code.completed.emit('cf')
        self.assertEqual(accepted.count(), 1)
        self.assertEqual(self.backend.complete_mlkem1024x448_contact_add.call_args_list,
                         [call('af'), call('bf'), call('cf')])

    def test_pending_contact_retries_automatically_without_enabling_public_key_entry(self) -> None:
        """Wait for Receiver while the countdown repeats the existing profile/contact delivery."""
        dialog = self.pending_contact_dialog()
        countdown = dialog._receiver_delivery_countdown
        self.assertIs(dialog._stack.currentWidget(), dialog._receiver_page)
        self.assertEqual(dialog._receiver_title.text(), 'Pending Contact Delivery')
        self.assertFalse(dialog._contact_public_key.isEnabled())
        self.assertFalse(any(button.text() == 'Resend Contact Data'
                             for button in dialog._receiver_page.findChildren(QPushButton)))
        self.assertTrue(dialog._public_key_menu_button.isHidden())
        self.assertTrue(countdown.isVisible())
        self.assertEqual(countdown._label.text(), 'resending in 00:05')
        self.backend.resend_pending_contact.assert_not_called()
        self.backend.queue_partial_mlkem1024x448_public_key.assert_not_called()

        with patch.object(countdown, '_elapsed') as clock:
            clock.elapsed.return_value = 5000
            self.assertTrue(QSignalSpy(countdown.resend_requested).wait(1000))
            self.assertEqual(countdown._label.text(), 'Resending')
            self.backend.resend_pending_contact.assert_called_once_with()
            countdown._timer.timeout.emit()

        self.assertEqual(self.backend.resend_pending_contact.call_count, 2)
        self.backend.resend_mlkem1024x448_contact_data.assert_not_called()
        self.backend.submit_contact_mlkem1024x448_public_key.assert_not_called()
        self.assertFalse(dialog._contact_public_key.isEnabled())

    def test_pending_contact_delivery_failure_keeps_retrying_until_a_send_succeeds(self) -> None:
        """Display a failed delivery and keep the countdown available to recover automatically."""
        dialog = self.pending_contact_dialog()
        countdown = dialog._receiver_delivery_countdown
        self.backend.resend_pending_contact.side_effect = OSError('Receiver unavailable')
        countdown.resend_requested.emit()
        self.assertEqual(dialog._receiver_status.text(), 'Receiver unavailable')
        self.assertTrue(countdown._timer.isActive())
        self.assertTrue(countdown.isVisible())
        self.backend.resend_pending_contact.side_effect = None
        countdown.resend_requested.emit()
        self.assertEqual(dialog._receiver_status.text(), 'Contact data resent to Receiver')
        self.assertEqual(self.backend.resend_pending_contact.call_count, 2)

    def test_only_correct_pending_contact_confirmation_stops_retries_and_opens_key_entry(self) -> None:
        """Keep retries after rejection or errors, then open public-key entry on backend approval."""
        dialog = self.pending_contact_dialog()
        countdown = dialog._receiver_delivery_countdown
        code = dialog._receiver_confirmation_code
        self.backend.confirm_pending_contact.return_value = False
        code.setText('af')
        self.assertEqual(dialog._receiver_status.text(), 'Incorrect Receiver confirmation code')
        self.assertTrue(countdown._timer.isActive())
        self.assertFalse(dialog._contact_public_key.isEnabled())
        self.backend.confirm_pending_contact.side_effect = OSError('Confirmation failed')
        code.setText('bf')
        self.assertEqual(dialog._receiver_status.text(), 'Confirmation failed')
        self.assertTrue(countdown._timer.isActive())

        self.backend.confirm_pending_contact.side_effect = None
        self.backend.confirm_pending_contact.return_value = True
        code.setText('cf')
        self.assertFalse(countdown._timer.isActive())
        self.assertTrue(countdown.isHidden())
        self.assertIs(dialog._stack.currentWidget(), dialog._public_key_page)
        self.assertTrue(dialog._contact_public_key.isEnabled())
        self.assertFalse(dialog._public_key_menu_button.isHidden())
        self.assertEqual(code.text(), '')
        self.assertEqual(dialog._receiver_title.text(), 'Contact Key Delivery')
        self.backend.queue_partial_mlkem1024x448_public_key.assert_called_once_with(
            '', bytes(PublicKeyEncoding.BASE32), store=False, sync=True)
        self.assertEqual(self.backend.confirm_pending_contact.call_args_list, [call('af'), call('bf'), call('cf')])
        self.backend.complete_mlkem1024x448_contact_add.assert_not_called()

    def test_pending_contact_retries_cannot_send_from_disabled_or_stale_exchanges(self) -> None:
        """Require the original contact/profile binding on each automatic resend."""
        dialog = self.pending_contact_dialog()
        dialog.setEnabled(False)
        dialog._receiver_delivery_countdown.resend_requested.emit()
        self.assertEqual(self.backend.mock_calls, [])
        dialog.setEnabled(True)
        self.backend.validate_mlkem1024x448_exchange.side_effect = RuntimeError('Select the owning profile.')
        dialog._receiver_delivery_countdown.resend_requested.emit()
        self.backend.validate_mlkem1024x448_exchange.assert_called_once_with(self.alice, self.user)
        self.backend.resend_pending_contact.assert_not_called()
        self.assertEqual(dialog._receiver_status.text(), 'Select the owning profile.')

    def test_canceling_pending_contact_delivery_stops_automatic_resends(self) -> None:
        """Cancel the workflow without leaving its retry timer active."""
        dialog = self.pending_contact_dialog()
        dialog.reject()
        self.assertFalse(dialog._receiver_delivery_countdown._timer.isActive())
        self.assertTrue(dialog._receiver_delivery_countdown.isHidden())
        self.backend.resend_pending_contact.assert_not_called()

    def test_late_receiver_delivery_retry_cannot_resend_after_leaving_or_completing_delivery(self) -> None:
        """Ignore queued retry notifications during key entry or after key delivery completes."""
        dialog = self.pending_contact_dialog()
        for accepted in (False, True):
            with self.subTest(public_key_accepted=accepted):
                dialog._public_key_accepted = accepted
                dialog._closing_after_confirm = accepted
                dialog._stack.setCurrentWidget(dialog._receiver_page if accepted else dialog._public_key_page)
                dialog._receiver_delivery_countdown.start()
                dialog._receiver_delivery_countdown.resend_requested.emit()
                self.assertFalse(dialog._receiver_delivery_countdown._timer.isActive())
                self.backend.resend_pending_contact.assert_not_called()
                self.backend.resend_mlkem1024x448_contact_data.assert_not_called()

    def test_final_key_delivery_retries_on_timer_and_stops_when_canceled(self) -> None:
        """Repeat final contact keys automatically until the user cancels the exchange."""
        self.receiver_step()
        countdown = self.dialog._receiver_delivery_countdown
        with patch.object(countdown, '_elapsed') as clock:
            clock.elapsed.return_value = 5000
            self.assertTrue(QSignalSpy(countdown.resend_requested).wait(1000))
            self.backend.resend_mlkem1024x448_contact_data.assert_called_once_with()
            self.assertEqual(countdown._label.text(), 'Resending')
        self.backend.resend_pending_contact.assert_not_called()
        self.dialog.reject()
        self.assertFalse(countdown._timer.isActive())
        self.assertTrue(countdown.isHidden())


if __name__ == '__main__':
    unittest.main()
