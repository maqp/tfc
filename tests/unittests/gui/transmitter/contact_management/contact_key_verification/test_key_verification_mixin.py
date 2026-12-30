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
from typing import cast, ClassVar, Optional as O
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from shiboken6 import isValid

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import KexStatus
from src.database.db_settings import Settings
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_mixin import key_verification_popover_height
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_popovers import KeyVerificationPopover
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_import import (
    ContactPSKImportPopover,
    PSKImportCleanupWarningPopover,
)
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.trust_level_selector import TrustLevelSelector
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, GROUP_SELECTOR_PREFIX, SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestKeyVerificationMixin(unittest.TestCase):
    """Verify native key actions bind backend operations to the captured contact and current workflow."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real modeless verification and password controls."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create two distinct verified projections and a complete authenticated backend boundary."""
        self.window = TransmitterMainWindow()
        self.window.resize(1100, 900)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU))
        self.bob = contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING))
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, message_text_contrast=50,
                                     load_message_log_automatically=False, auth_contact_key_verification=True,
                                     auth_start_psk_import=False)
        self.backend.onion_address = create_contact('Local address').onion_address
        self.backend.list_profiles.return_value = []
        self.backend.list_contacts.return_value = [self.alice, self.bob]
        self.backend.list_groups.return_value = []
        self.window._backend = self.backend
        self.window.refresh_contacts(emit_selection=False)
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.setCurrentRow(0)
        self.window.set_selected_recipient(self.alice.address, ready=True)
        self.window.render_selected_contact(self.alice)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Release authorization and child surfaces before their page is destroyed."""
        if not isValid(self.window):
            return
        self.window.dismiss_action_authentication_for_owner(self.window)
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def verification(self) -> KeyVerificationPopover:
        """Open the actual selected-contact verification surface."""
        self.window.open_key_verification()
        self.app.processEvents()
        return cast(KeyVerificationPopover, self.window._key_verification_popover)

    def pending(self, contact: O[ContactDisplay] = None) -> ContactPSKImportPopover:
        """Start the real Receiver import workflow from the conversation header."""
        contact = contact or contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK))
        self.window.apply_contact_display(contact)
        self.window.set_selected_recipient(contact.address, ready=True)
        self.window.render_selected_contact(contact)
        self.assertTrue(self.window.start_contact_psk_import_from_header())
        self.app.processEvents()
        return cast(ContactPSKImportPopover, self.window._contact_psk_import_popover)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_geometry_accepts_small_page_overflow_without_clipping_large_popovers(self) -> None:
        """A small overflow can use remaining page room; larger or off-page content stays within the panel."""
        for inputs, expected in (((220, 100, 310, 360), 220), ((240, 100, 310, 360), 210),
                                 ((220, 100, 310, 325), 210), ((200, 100, 310, 360), 200)):
            with self.subTest(inputs=inputs):
                self.assertEqual(key_verification_popover_height(*inputs), expected)
        popover = self.verification()
        self.assertEqual(popover.width(), self.window.message_view.width())
        self.assertGreater(popover.height(), 0)
        self.window.set_key_verification_accent('#4f8cff')
        self.assertIn('#4f8cff', popover.styleSheet())
        self.window.close_key_verification_popover()
        self.window.position_key_verification_popover()
        self.window.set_key_verification_accent('#15ad99')

    def test_completed_psk_trust_popover_is_clamped_to_conversation_card(self) -> None:
        """Completed PSK trust uses its compact surface and the current backend-confirmed trust level."""
        contact = contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING))
        self.window.apply_contact_display(contact)
        popover = self.verification()
        self.assertTrue(popover.compact_psk_trust_level)
        self.assertEqual(popover.trust_level, TrustLevel.FACE_TO_FACE)
        self.assertFalse(self.window.start_contact_psk_import_from_header())
        self.assertLessEqual(popover.width(), popover.PSK_TRUST_POPOVER_WIDTH)
        self.assertTrue(self.window.chat_panel.rect().contains(
            self.window.chat_panel.mapFromGlobal(popover.mapToGlobal(popover.rect().bottomRight()))))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unselected_special_group_and_unavailable_fingerprints_do_not_open_verification(self) -> None:
        """A key action never interprets group or pseudo-contact identity as an ordinary contact."""
        group_address = GROUP_SELECTOR_PREFIX + GroupID(b'abcd').hr_value
        for address in (None, SYSTEM_LOG_ACCOUNT, ADD_CONTACT_PLACEHOLDER_ACCOUNT, group_address):
            with self.subTest(address=address):
                self.window.set_selected_recipient(address)
                self.window.open_key_verification()
                self.assertIsNone(self.window._key_verification_popover)
                self.assertFalse(self.window.start_contact_psk_import_from_header())
        self.window.set_selected_recipient(self.alice.address)
        self.window.apply_contact_display(contact_display_from_contact(create_contact()))
        self.window.open_key_verification()
        self.assertEqual(self.window.status_text, 'No fingerprints for this contact')
        self.assertFalse(self.window.start_contact_psk_import_from_header())
        self.assertIn('exchanged with', self.window.status_text)
        self.window._backend = None
        self.window.open_key_verification()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_reopening_closes_current_surface_and_stale_finished_does_not_clear_replacement(self) -> None:
        """Repeated key action toggles the current surface, preserving any newly owned replacement."""
        first = self.verification()
        self.window.open_key_verification()
        self.assertIsNone(self.window._key_verification_popover)
        second = self.verification()
        self.window._clear_key_verification_popover(first)
        self.window._position_key_verification_if_open(first)
        self.window._request_key_verification_save(self.alice, first)
        self.window._save_key_verification(self.alice.address, first)
        self.assertIs(self.window._key_verification_popover, second)
        self.backend.set_contact_trust_level.assert_not_called()

    def test_pending_psk_key_action_starts_import_and_repeated_header_action_toggles_it(self) -> None:
        """Pending PSK routes directly to Receiver import rather than displaying unconfirmed trust."""
        pending = contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK))
        self.window.apply_contact_display(pending)
        self.window.open_key_verification()
        popover = cast(ContactPSKImportPopover, self.window._contact_psk_import_popover)
        self.assertIsNone(self.window._key_verification_popover)
        self.backend.queue_receiver_psk_import.assert_called_once_with(self.alice.address)
        self.assertFalse(self.window.start_contact_psk_import_from_header())
        self.assertIsNone(self.window._contact_psk_import_popover)
        self.window._clear_contact_psk_import_popover(popover)
        self.window._focus_contact_psk_import_popover(popover)
        self.backend.settings.traffic_masking = True
        self.window.open_key_verification()
        self.assertEqual(self.window.status_text, 'Contact PSK import is disabled during Traffic Masking.')
        self.assertEqual(self.backend.queue_receiver_psk_import.call_count, 1)

    def test_hidden_anchors_close_import_and_warning_without_running_continuation(self) -> None:
        """Removing the header anchor cancels each transient workflow and its queued continuation."""
        popover = self.pending()
        self.window.verification_button.hide()
        self.window.position_contact_psk_import_popover()
        self.assertIsNone(self.window._contact_psk_import_popover)
        continuation = Mock()
        self.window._open_psk_import_cleanup_warning(continuation)
        self.assertIsNone(self.window._psk_import_cleanup_warning_popover)
        self.app.processEvents()
        continuation.assert_not_called()
        self.window._finish_contact_psk_import_success(popover)
        self.window.position_contact_psk_import_popover()
        self.window.position_psk_import_cleanup_warning_popover()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_export_routes_captured_alice_after_browsing_bob_and_reports_backend_failure(self) -> None:
        """An open editor's export binds its account, independently of the current selected row."""
        popover = self.verification()
        self.window.set_selected_recipient(self.bob.address)
        popover.export_requested.emit(self.alice.address)
        self.backend.export_contact_fingerprints_to_relay.assert_called_once_with(self.alice.address)
        self.assertEqual(self.window.status_text, 'Fingerprints exported to Relay')
        self.backend.export_contact_fingerprints_to_relay.side_effect = OSError('Relay unavailable')
        popover.export_requested.emit(self.alice.address)
        self.assertEqual(self.window.status_text, 'Relay unavailable')
        self.window._backend = None
        popover.export_requested.emit(self.alice.address)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')

    def test_changed_trust_authenticates_then_commits_captured_contact_before_closing(self) -> None:
        """Native password approval commits exactly Alice's requested level and renders the returned projection."""
        popover = self.verification()
        cast(TrustLevelSelector, popover._trust_selector)._slider.set_value(int(TrustLevel.FACE_TO_FACE))
        self.backend.set_contact_trust_level.return_value = replace(self.alice, trust_level=TrustLevel.FACE_TO_FACE,
                                                                  nick='Backend confirmed Alice')
        self.window.set_selected_recipient(self.bob.address)
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
        self.assertIsNotNone(auth)
        self.assertFalse(popover.isEnabled())
        self.assertEqual([label.text() for label in auth.change_names], ['Key verification level'])
        self.assertEqual(auth.ARROW_EDGE, 'bottom')
        self.assertEqual(auth.arrow_alignment, 'right')
        self.backend.set_contact_trust_level.assert_not_called()
        self.backend.authenticate_master_password.return_value = True
        auth.password_input.setText('correct')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.backend.set_contact_trust_level.assert_called_once_with(self.alice.address, TrustLevel.FACE_TO_FACE)
        self.assertIsNone(self.window._key_verification_popover)
        self.assertEqual(self.window.contacts_by_address[self.alice.address].nick, 'Backend confirmed Alice')
        self.assertEqual(self.window.selected_address, self.bob.address)

    def test_authentication_rejection_and_backend_write_failure_keep_trust_editor_available(self) -> None:
        """Rejected authorization queues no trust change; failed persistence retains the editor for retry."""
        popover = self.verification()
        cast(TrustLevelSelector, popover._trust_selector)._slider.set_value(int(TrustLevel.FACE_TO_FACE))
        popover.save_requested.emit()
        auth = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
        auth.reject()
        self.assertEqual(self.window.status_text, 'Authentication canceled.')
        self.backend.set_contact_trust_level.assert_not_called()
        self.backend.settings.auth_contact_key_verification = False
        self.backend.set_contact_trust_level.side_effect = OSError('Trust database unavailable')
        popover.save_requested.emit()
        self.assertIs(self.window._key_verification_popover, popover)
        self.assertTrue(popover.isVisible())
        self.assertEqual(self.window.status_text, 'Trust database unavailable')
        self.window._backend = None
        self.window._save_key_verification(self.alice.address, popover)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertTrue(self.window._trust_level_change_requires_authentication(True))

    def test_unchanged_trust_uses_no_password_but_still_renders_backend_result(self) -> None:
        """An unchanged level follows the backend save contract without opening an unnecessary password prompt."""
        popover = self.verification()
        self.backend.set_contact_trust_level.return_value = self.alice
        popover.save_requested.emit()
        self.backend.set_contact_trust_level.assert_called_once_with(self.alice.address, self.alice.trust_level)
        self.assertIsNone(self.window._action_authentication_popover)

    def test_import_queue_failures_do_not_replace_live_surface_or_publish_success(self) -> None:
        """Absent backend and rejected Receiver requests leave no new import confirmation surface."""
        self.window._backend = None
        self.assertFalse(self.window.start_contact_psk_import(self.alice.address, self.window.verification_button))
        self.window._backend = self.backend
        self.backend.queue_receiver_psk_import.side_effect = OSError('Receiver unavailable')
        self.assertFalse(self.window.start_contact_psk_import(self.alice.address, self.window.verification_button))
        self.assertIsNone(self.window._contact_psk_import_popover)
        self.assertEqual(self.window.status_text, 'Receiver unavailable')

    def test_resend_failure_and_success_keep_exact_import_address_after_browsing(self) -> None:
        """Resending refreshes the native code/status only after the same captured Receiver request is accepted."""
        popover = self.pending()
        self.window.set_selected_recipient(self.bob.address)
        self.backend.queue_receiver_psk_import.reset_mock()
        field = cast(ConfirmationCodeInput, popover._confirmation_code)
        field.setText('a')
        field.deselect()
        popover.resend_requested.emit(self.alice.address)
        self.assertEqual(field.text(), 'a')
        self.assertEqual(field.selectedText(), '')
        self.backend.queue_receiver_psk_import.assert_called_once_with(self.alice.address)
        self.backend.queue_receiver_psk_import.side_effect = OSError('Receiver unavailable')
        popover.resend_requested.emit(self.alice.address)
        self.assertEqual(popover._status.text(), 'Receiver unavailable')
        self.window._backend = None
        popover.resend_requested.emit(self.alice.address)
        self.assertEqual(popover._status.text(), 'Transmitter backend is not ready.')

    def test_wrong_import_confirmation_never_updates_security_projection(self) -> None:
        """A rejected code preserves the pending contact and enables explicit retry."""
        popover = self.pending()
        original = self.window.contacts_by_address[self.alice.address]
        self.backend.complete_receiver_psk_import.return_value = None
        popover.confirmation_code_entered.emit(self.alice.address, 'AF')
        self.assertEqual(popover._status.text(), 'Incorrect Receiver confirmation code.')
        self.assertIs(self.window.contacts_by_address[self.alice.address], original)
        self.backend.complete_receiver_psk_import.side_effect = ValueError('Wrong code')
        popover.confirmation_code_entered.emit(self.alice.address, 'BF')
        self.assertEqual(popover._status.text(), 'Incorrect Receiver confirmation code.')
        self.backend.complete_receiver_psk_import.side_effect = ValidationError('Invalid Receiver response')
        popover.confirmation_code_entered.emit(self.alice.address, 'CF')
        self.assertEqual(popover._status.text(), 'Invalid Receiver response')
        self.window._backend = None
        popover.confirmation_code_entered.emit(self.alice.address, 'DF')
        self.assertEqual(popover._status.text(), 'Transmitter backend is not ready.')

    def test_successful_import_waits_for_cleanup_warning_before_native_trust_selection(self) -> None:
        """Backend-confirmed security state updates before success, then warning dismissal opens trust selection."""
        popover = self.pending()
        updated = replace(self.window.contacts_by_address[self.alice.address], psk_available=True,
                          kex_status=KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP, trust_level=TrustLevel.LEVEL_1)
        self.backend.complete_receiver_psk_import.return_value = updated
        popover.confirmation_code_entered.emit(self.alice.address, 'af')
        self.backend.complete_receiver_psk_import.assert_called_once_with(self.alice.address, 'af')
        self.assertIs(self.window.contacts_by_address[self.alice.address], updated)
        self.assertFalse(popover.isVisible())
        warning = cast(PSKImportCleanupWarningPopover, self.window._psk_import_cleanup_warning_popover)
        self.assertIsNotNone(warning)
        self.assertIsNone(popover.trust_save_button)
        warning.close()
        self.app.processEvents()
        self.assertIsNotNone(popover.trust_save_button)
        self.assertTrue(popover.isVisible())
        self.assertEqual(cast(TrustLevelSelector, popover._trust_selector).trust_level, updated.trust_level)
        self.window._finish_contact_psk_import_success(popover)
        self.assertIsNone(self.window._contact_psk_import_popover)

    def test_import_completion_after_browsing_updates_only_captured_contact_and_stale_surface_cannot_act(self) -> None:
        """Bob remains selected while Alice's confirmed PSK changes; a replaced Alice surface is inert."""
        first = self.pending()
        self.window.start_contact_psk_import(self.alice.address, self.window.verification_button)
        current = cast(ContactPSKImportPopover, self.window._contact_psk_import_popover)
        self.window._queue_contact_psk_import_resend(
            self.backend.onion_service.profiles.active_profile_pub_key, first, self.alice.address)
        self.window._confirm_contact_psk_import_from_popover(first, self.alice.address, 'af')
        self.window._save_contact_psk_import_trust_level(first, self.alice.address, TrustLevel.FACE_TO_FACE)
        self.window._apply_contact_psk_import_trust_level(first, self.alice.address, TrustLevel.FACE_TO_FACE)
        self.window._show_psk_trust_level_after_import_warning(first, self.alice)
        self.backend.complete_receiver_psk_import.assert_not_called()
        self.backend.set_contact_trust_level.assert_not_called()
        self.window.set_selected_recipient(self.bob.address)
        updated = replace(self.window.contacts_by_address[self.alice.address], psk_available=True)
        self.backend.complete_receiver_psk_import.return_value = updated
        current.confirmation_code_entered.emit(self.alice.address, 'af')
        self.assertEqual(self.window.selected_address, self.bob.address)
        self.assertIs(self.window.contacts_by_address[self.alice.address], updated)

    def test_psk_trust_authentication_rejection_commit_failure_and_success_use_captured_address(self) -> None:
        """The import trust step preserves its own account through authorization, backend failure and retry."""
        popover = self.pending()
        confirmed = replace(self.window.contacts_by_address[self.alice.address], psk_available=True)
        self.window.apply_contact_display(confirmed)
        popover.show_psk_trust_level(confirmed)
        self.app.processEvents()
        self.window._save_contact_psk_import_trust_level(popover, self.alice.address, TrustLevel.FACE_TO_FACE)
        auth = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
        auth.reject()
        self.assertEqual(popover._status.text(), 'Authentication canceled.')
        self.backend.set_contact_trust_level.assert_not_called()
        self.backend.settings.auth_contact_key_verification = False
        self.backend.set_contact_trust_level.side_effect = OSError('Trust unavailable')
        self.window._save_contact_psk_import_trust_level(popover, self.alice.address, TrustLevel.FACE_TO_FACE)
        self.assertEqual(popover._status.text(), 'Trust unavailable')
        self.backend.set_contact_trust_level.side_effect = None
        self.backend.set_contact_trust_level.return_value = replace(confirmed, trust_level=TrustLevel.FACE_TO_FACE)
        popover.trust_level_saved.emit(self.alice.address, TrustLevel.FACE_TO_FACE)
        self.assertIsNone(self.window._contact_psk_import_popover)
        self.assertEqual(self.backend.set_contact_trust_level.call_count, 2)

    def test_psk_trust_save_without_backend_fails_closed_at_both_request_and_commit(self) -> None:
        """Losing startup state between requesting and committing a trust change cannot write another backend."""
        popover = self.pending()
        popover.show_psk_trust_level(replace(self.alice, uses_psk=True, psk_available=True))
        self.window._backend = None
        self.window._save_contact_psk_import_trust_level(popover, self.alice.address, TrustLevel.FACE_TO_FACE)
        self.assertEqual(popover._status.text(), 'Transmitter backend is not ready.')
        self.window._apply_contact_psk_import_trust_level(popover, self.alice.address, TrustLevel.FACE_TO_FACE)
        self.backend.set_contact_trust_level.assert_not_called()

    def test_key_verification_embedded_import_anchor_and_cleanup_continue_existing_trust_surface(self) -> None:
        """Import initiated from a pending verification surface restores that exact surface after the warning."""
        pending_contact = contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK))
        self.window.apply_contact_display(pending_contact)
        popover = KeyVerificationPopover(self.window, pending_contact, self.backend.onion_address)
        self.window._key_verification_popover = popover
        self.window.position_key_verification_popover()
        self.window._start_contact_psk_import_from_key_verification(popover, self.alice.address)
        import_popover = cast(ContactPSKImportPopover, self.window._contact_psk_import_popover)
        updated = replace(pending_contact, psk_available=True)
        self.window._show_psk_trust_level_after_import_warning(import_popover, updated)
        self.assertFalse(popover.psk_import_pending)
        self.window._start_contact_psk_import_from_key_verification(popover, self.alice.address)
        self.window._finish_contact_psk_import_success(import_popover)
        self.window.start_contact_psk_import_from_header()
        self.window.close_key_header_popovers()

    def test_cleanup_replacement_and_window_deletion_retire_late_continuations(self) -> None:
        """Replaced warnings cannot run their old continuation, and QObject deletion cancels posted work."""
        old_callback = Mock()
        new_callback = Mock()
        self.window._open_psk_import_cleanup_warning(old_callback)
        old = cast(PSKImportCleanupWarningPopover, self.window._psk_import_cleanup_warning_popover)
        self.window._open_psk_import_cleanup_warning(new_callback)
        replacement = cast(PSKImportCleanupWarningPopover, self.window._psk_import_cleanup_warning_popover)
        self.window._finish_psk_import_cleanup_warning(old)
        self.assertIs(self.window._psk_import_cleanup_warning_popover, replacement)
        replacement.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()
        old_callback.assert_not_called()
        new_callback.assert_not_called()

    def test_starting_psk_import_waits_for_password_and_notifies_only_after_queueing(self) -> None:
        """Keep caller input pending until approval queues the captured contact's import."""
        self.backend.settings.auth_start_psk_import = True
        completed = Mock()
        self.assertFalse(self.window.start_contact_psk_import(
            self.alice.address, self.window.verification_button, on_success=completed))
        self.backend.queue_receiver_psk_import.assert_not_called()
        completed.assert_not_called()
        auth = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
        auth.reject()
        self.assertEqual(self.window.status_text, 'PSK import canceled.')
        self.backend.queue_receiver_psk_import.assert_not_called()

        self.window.start_contact_psk_import(
            self.alice.address, self.window.verification_button, on_success=completed)
        self.window.set_selected_recipient(self.bob.address)
        auth = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
        self.backend.authenticate_master_password.return_value = True
        auth.password_input.setText('correct')
        auth.authenticate_button.click()
        self.backend.queue_receiver_psk_import.assert_called_once_with(self.alice.address)
        completed.assert_called_once_with()
        self.assertIsNotNone(self.window._contact_psk_import_popover)

    def test_delayed_import_approval_rejects_a_changed_profile_or_missing_backend(self) -> None:
        """Do not queue or notify success when the original backend identity is unavailable."""
        self.backend.settings.auth_start_psk_import = True
        completed = Mock()
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        for unavailable in ('backend', 'profile', 'queue'):
            with self.subTest(unavailable=unavailable), patch(
                    'src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                    'ActionAuthenticationMixin.open_action_authentication') as authenticate:
                self.window.start_contact_psk_import(
                    self.alice.address, self.window.verification_button, on_success=completed)
                if unavailable == 'backend':
                    self.window._backend = None
                elif unavailable == 'profile':
                    self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')
                else:
                    self.backend.queue_receiver_psk_import.side_effect = OSError('Receiver unavailable')
                authenticate.call_args.kwargs['on_authenticated']()
                self.assertIsNone(self.window._contact_psk_import_popover)
                completed.assert_not_called()
                if unavailable == 'backend':
                    self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
                elif unavailable == 'profile':
                    self.assertEqual(self.window.status_text, 'PSK import canceled: the active profile changed.')
                else:
                    self.assertEqual(self.window.status_text, 'Receiver unavailable')
                self.window._backend = self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = profile
        self.assertEqual(self.backend.queue_receiver_psk_import.call_count, 1)

    def test_import_without_password_notifies_caller_after_success(self) -> None:
        """Notify the direct caller only once its import command has been accepted."""
        completed = Mock()
        self.assertTrue(self.window.start_contact_psk_import(
            self.alice.address, self.window.verification_button, on_success=completed))
        self.backend.queue_receiver_psk_import.assert_called_once_with(self.alice.address)
        completed.assert_called_once_with()

    def test_automatic_psk_retries_reuse_initial_authorization_for_the_captured_contact(self) -> None:
        """Repeat an authorized import without further prompts when another contact is selected."""
        popover = self.pending()
        self.backend.queue_receiver_psk_import.reset_mock()
        self.backend.settings.auth_start_psk_import = True
        self.window.set_selected_recipient(self.bob.address)
        popover.resend_requested.emit(self.alice.address)
        self.assertIsNone(self.window._action_authentication_popover)
        self.backend.queue_receiver_psk_import.assert_called_once_with(self.alice.address)

    def test_delayed_resend_cannot_act_after_import_closes_or_profile_changes(self) -> None:
        """Ignore retry ticks whose captured import or profile is no longer current."""
        popover = self.pending()
        self.backend.queue_receiver_psk_import.reset_mock()
        self.backend.settings.auth_start_psk_import = True
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        for unavailable in ('backend', 'profile', 'popover'):
            with self.subTest(unavailable=unavailable), patch(
                    'src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                    'ActionAuthenticationMixin.open_action_authentication') as authenticate:
                if unavailable == 'backend':
                    self.window._backend = None
                elif unavailable == 'profile':
                    self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')
                else:
                    popover.close()
                popover.resend_requested.emit(self.alice.address)
                authenticate.assert_not_called()
                self.backend.queue_receiver_psk_import.assert_not_called()
                if unavailable == 'backend':
                    self.assertEqual(popover._status.text(), 'Transmitter backend is not ready.')
                elif unavailable == 'profile':
                    self.assertEqual(self.window.status_text, 'PSK import canceled: the active profile changed.')
                else:
                    self.assertIsNone(self.window._contact_psk_import_popover)
                self.window._backend = self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = profile
