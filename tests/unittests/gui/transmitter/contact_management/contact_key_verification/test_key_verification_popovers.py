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
from typing import cast
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QFont
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QBoxLayout, QHBoxLayout, QLabel, QPushButton, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.statics import KexStatus
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_popovers import (
    KeyVerificationPopover,
    PrintedFingerprintReminderPopover,
)
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.trust_level_selector import TrustLevelSelector
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_FINGERPRINTS_PAGE
from tests.factories import create_contact


MODULE = 'src.gui.transmitter.contact_management.contact_key_verification.key_verification_popovers'


class TestKeyVerificationPopovers(unittest.TestCase):
    """Verify captured fingerprints, trust controls, print reminders and responsive native surfaces."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real popover signals and document-free fingerprint labels."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build a parent with distinct user and contact fingerprints from the backend."""
        self.parent = QWidget()
        self.parent.resize(1000, 900)
        self.parent.show()
        self.contact = contact_display_from_contact(create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU))
        self.user_address = create_contact('Local address').onion_address
        self.popover = self.create(self.contact)

    def tearDown(self) -> None:
        """Delete all native surfaces after their current geometry work settles."""
        self.app.processEvents()
        self.parent.close()
        self.parent.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def create(self, contact: ContactDisplay) -> KeyVerificationPopover:
        """Construct and show the actual captured-contact popover."""
        popover = KeyVerificationPopover(self.parent, contact, self.user_address)
        popover.setGeometry(20, 20, 900, 700)
        popover.show()
        self.app.processEvents()
        return popover

    @staticmethod
    def button(parent: QWidget, text: str) -> QPushButton:
        """Find an actual action by its user-visible label."""
        return next(button for button in parent.findChildren(QPushButton) if button.text() == text)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_public_key_labels_preserve_distinct_fingerprints_as_plain_text(self) -> None:
        """The two selectable fingerprint columns cannot be interchanged or interpreted as markup."""
        user = cast(QLabel, self.popover._user_fingerprint)
        contact = cast(QLabel, self.popover._contact_fingerprint)
        self.assertEqual(user.text(), self.contact.user_fingerprint)
        self.assertEqual(contact.text(), self.contact.contact_fingerprint)
        self.assertNotEqual(user.text(), contact.text())
        self.assertEqual(user.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(user.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
        self.assertEqual(self.popover.windowTitle(), 'Fingerprint verification')
        self.assertTrue(self.button(self.popover, 'Export To Relay').isVisible())
        self.assertTrue(self.button(self.popover, 'Print').isVisible())
        self.assertEqual(self.popover.trust_level, TrustLevel.TOFU)
        self.assertGreater(self.popover.preferred_height(), 0)
        hidden = self.create(contact_display_from_contact(create_contact('Bob')))
        self.assertIsNone(hidden._user_fingerprint)
        self.assertIsNone(hidden._export_button)
        self.assertFalse(hidden.compact_psk_trust_level)

    def test_psk_pending_and_completed_views_show_only_applicable_actions(self) -> None:
        """Pending PSK import exposes no trust save, and completed PSK trust has no public fingerprints."""
        pending = self.create(contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK)))
        pending.set_accent_color('#4f8cff')
        self.assertEqual(pending.windowTitle(), 'Contact PSK Import')
        self.assertTrue(pending.psk_import_pending)
        self.assertTrue(pending._header.isHidden())
        self.assertFalse(pending.save_button.isVisible())
        self.assertEqual(pending.trust_level, TrustLevel.COMPROMISED)
        self.assertIs(pending.psk_import_anchor_button(), pending._start_psk_import_button)
        completed = self.create(contact_display_from_contact(
            create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING)))
        self.assertTrue(completed.compact_psk_trust_level)
        self.assertFalse(completed.psk_import_pending)
        self.assertEqual(completed.windowTitle(), 'PSK Trust Level')
        self.assertIsNone(completed.psk_import_anchor_button())
        self.assertTrue(completed.save_button.isVisible())
        self.assertFalse(completed._close_button.isVisible())
        self.assertEqual(completed.trust_level, TrustLevel.FACE_TO_FACE)
        self.assertIsNone(completed._user_fingerprint)

    def test_narrow_geometry_keeps_full_fingerprints_trust_slider_and_actions_inside(self) -> None:
        """Responsive columns stack, then widen without clipping the slider handle or footer controls."""
        font = QFont(self.parent.font())
        font.setPointSize(12)
        self.parent.setFont(font)
        apply_dark_theme(self.parent)
        popover = self.popover
        popover.resize(400, 650)
        self.app.processEvents()
        popover._sync_responsive_widths()
        self.assertEqual(cast(QBoxLayout, popover._fingerprints_layout).direction(), QBoxLayout.Direction.TopToBottom)
        self.assertLessEqual(popover._body.width(), popover._scroll.viewport().width())
        selector = cast(TrustLevelSelector, popover._trust_selector)
        selector._slider.set_value(selector._slider.maximum())
        handle = selector._slider.handle_rect()
        self.assertGreaterEqual(handle.left(), selector._slider.HANDLE_EDGE_GAP)
        self.assertLessEqual(handle.right(), selector._slider.width() - selector._slider.HANDLE_EDGE_GAP)
        self.assertEqual(selector.trust_level, TrustLevel.FACE_TO_FACE)
        self.assertLessEqual(popover.save_button.mapTo(popover._footer, QPoint(popover.save_button.width(), 0)).x(),
                             popover._footer.width())
        popover.resize(980, 750)
        self.app.processEvents()
        self.assertEqual(cast(QBoxLayout, popover._fingerprints_layout).direction(), QBoxLayout.Direction.LeftToRight)
        self.assertEqual(cast(QLabel, popover._user_fingerprint).text(), self.contact.user_fingerprint)
        pixel_font = QFont()
        pixel_font.setPixelSize(16)
        popover.setFont(pixel_font)
        popover._sync_responsive_widths()
        self.assertEqual(cast(QLabel, popover._user_fingerprint).text(), self.contact.user_fingerprint)

    def test_trust_tooltip_is_contained_child_overlay_and_accent_updates_live_reminder(self) -> None:
        """Trust explanations stay inside their verification owner; active child controls receive new accent."""
        selector = cast(TrustLevelSelector, self.popover._trust_selector)
        self.assertFalse(selector._tooltip.isWindow())
        self.assertIs(selector._tooltip.parentWidget(), self.popover)
        selector._show_trust_tooltip(selector._label)
        self.assertTrue(self.popover.rect().contains(selector._tooltip.geometry()))
        self.popover._export_to_relay()
        self.popover._save_clicked()
        reminder = cast(PrintedFingerprintReminderPopover, self.popover._printed_fingerprint_reminder_popover)
        self.popover.set_accent_color('#4f8cff')
        self.assertIn('#4f8cff', reminder.styleSheet())
        self.assertIn('#4f8cff', self.popover.styleSheet())
        self.popover.resize(500, 650)
        self.app.processEvents()
        self.assertTrue(self.popover.rect().contains(reminder.geometry()))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_export_help_and_psk_requests_emit_captured_identity_once(self) -> None:
        """Native action clicks retain the account captured at construction."""
        export = QSignalSpy(self.popover.export_requested)
        help_request = QSignalSpy(self.popover.help_requested)
        QTest.mouseClick(self.button(self.popover, 'Export To Relay'), Qt.MouseButton.LeftButton)
        QTest.mouseClick(self.popover._help_button, Qt.MouseButton.LeftButton)
        self.assertEqual(export.count(), 1)
        self.assertEqual(export.at(0), [self.contact.address])
        self.assertEqual(help_request.at(0), [TRANSMITTER_HELP_FINGERPRINTS_PAGE])
        self.assertTrue(self.popover.prompt_verification_of_printed_fps)
        pending = self.create(contact_display_from_contact(create_contact('Bob', kex_status=KexStatus.PSK_NO_RX_PSK)))
        request = QSignalSpy(pending.psk_import_requested)
        QTest.mouseClick(self.button(pending, 'Start Contact PSK Import'), Qt.MouseButton.LeftButton)
        self.assertEqual(request.count(), 1)
        self.assertEqual(request.at(0), [create_contact('Bob').onion_address])
        pending._save_clicked()
        self.assertIsNone(pending._printed_fingerprint_reminder_popover)

    def test_masking_restrictions_disable_export_and_import_without_disabling_local_print(self) -> None:
        """Externally queued actions become unavailable, while local paper comparison remains usable."""
        self.popover.set_traffic_masking_restricted(False)
        self.popover.set_traffic_masking_restricted(True)
        self.assertFalse(cast(QPushButton, self.popover._export_button).isEnabled())
        self.assertTrue(cast(QPushButton, self.popover._print_button).isEnabled())
        self.assertEqual(cast(QPushButton, self.popover._export_button).toolTip(), 'Disabled during Traffic Masking')
        pending = self.create(contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK)))
        pending.set_traffic_masking_restricted(True)
        self.assertFalse(cast(QPushButton, pending._start_psk_import_button).isEnabled())

    def test_completed_psk_projection_replaces_pending_content_without_duplicate_footer_stretch(self) -> None:
        """Backend-confirmed PSK completion shows its trust level and removes the import action."""
        pending_contact = contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK))
        pending = self.create(pending_contact)
        confirmed = replace(pending_contact, psk_available=True, trust_level=TrustLevel.FACE_TO_FACE)
        pending.show_psk_trust_level(confirmed)
        self.app.processEvents()
        self.assertFalse(pending.psk_import_pending)
        self.assertTrue(pending.compact_psk_trust_level)
        self.assertEqual(pending.trust_level, TrustLevel.FACE_TO_FACE)
        self.assertTrue(pending.save_button.isVisible())
        self.assertFalse(cast(QPushButton, pending._start_psk_import_button).isVisible())
        count = cast(QHBoxLayout, pending._buttons.layout()).count()
        pending.show_psk_trust_level(confirmed)
        self.assertEqual(cast(QHBoxLayout, pending._buttons.layout()).count(), count)
        completed = self.create(confirmed)
        completed.show_psk_trust_level(confirmed)
        self.popover.show_psk_trust_level(confirmed)
        self.assertFalse(self.popover.compact_psk_trust_level)

    def test_save_without_print_reminder_emits_once_without_accepting(self) -> None:
        """A trust save is a backend request; the owning window still decides whether to close."""
        save = QSignalSpy(self.popover.save_requested)
        finished = QSignalSpy(self.popover.finished)
        QTest.mouseClick(self.popover.save_button, Qt.MouseButton.LeftButton)
        self.assertEqual(save.count(), 1)
        self.assertEqual(finished.count(), 0)
        self.popover.request_reject()
        self.assertEqual(finished.count(), 1)

    def test_reminder_forget_keeps_pending_and_confirmation_runs_original_save_once(self) -> None:
        """Forgetting blocks save, while explicit paper comparison resumes precisely the captured action."""
        save = QSignalSpy(self.popover.save_requested)
        self.popover._export_to_relay()
        self.popover._save_clicked()
        reminder = cast(PrintedFingerprintReminderPopover, self.popover._printed_fingerprint_reminder_popover)
        QTest.mouseClick(self.button(reminder, 'I forgot'), Qt.MouseButton.LeftButton)
        self.assertTrue(self.popover.prompt_verification_of_printed_fps)
        self.assertEqual(save.count(), 0)
        self.popover._save_clicked()
        replacement = cast(PrintedFingerprintReminderPopover, self.popover._printed_fingerprint_reminder_popover)
        self.popover._dismiss_printed_fingerprint_reminder(reminder)
        self.popover._confirm_printed_fingerprint_reminder(reminder, self.popover.save_requested.emit)
        self.popover._clear_printed_fingerprint_reminder(reminder)
        self.assertIs(self.popover._printed_fingerprint_reminder_popover, replacement)
        self.assertEqual(save.count(), 0)
        QTest.mouseClick(self.button(replacement, 'Already done!'), Qt.MouseButton.LeftButton)
        self.assertEqual(save.count(), 1)
        self.assertFalse(self.popover.prompt_verification_of_printed_fps)
        self.assertIsNone(self.popover._printed_fingerprint_reminder_popover)

    def test_close_replaces_old_reminder_and_owner_close_releases_current_overlay(self) -> None:
        """Repeated close requests replace reminders without letting old completion dismiss the owner."""
        self.popover._export_to_relay()
        self.popover.request_reject()
        first = self.popover._printed_fingerprint_reminder_popover
        self.popover.request_reject()
        self.assertIsNot(first, self.popover._printed_fingerprint_reminder_popover)
        self.popover.close()
        self.assertIsNone(self.popover._printed_fingerprint_reminder_popover)
        self.assertIsNone(self.popover._printed_fingerprint_reminder_anchor)
        self.popover._position_printed_fingerprint_reminder()

    def test_deletion_retires_queued_responsive_layout(self) -> None:
        """Closing before the initial posted resize cannot operate on deleted child controls."""
        popover = KeyVerificationPopover(self.parent, self.contact, self.user_address)
        destroyed = QSignalSpy(popover.destroyed)
        popover.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(destroyed.count(), 1)
        self.app.processEvents()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_print_orders_exact_fingerprint_entries_without_paper_reminder(self) -> None:
        """Local printing preserves fingerprint order and identity without requiring paper verification."""
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                contact = replace(self.contact, user_fingerprint_value=9 if reverse else 1,
                                  contact_fingerprint_value=1 if reverse else 9)
                popover = self.create(contact)
                with patch(MODULE + '.write_temporary_fingerprint_pdf', return_value='/tmp/fingerprints.pdf') as write, \
                        patch(MODULE + '.QDesktopServices.openUrl', return_value=True) as open_url:
                    QTest.mouseClick(self.button(popover, 'Print'), Qt.MouseButton.LeftButton)
                    entries = write.call_args.args[0]
                    expected = [('Contact', contact.address, contact.contact_fingerprint),
                                ('You', self.user_address, contact.user_fingerprint)] if reverse else [
                                    ('You', self.user_address, contact.user_fingerprint),
                                    ('Contact', contact.address, contact.contact_fingerprint)]
                    self.assertEqual([(row.role, row.address, row.fingerprint) for row in entries], expected)
                    self.assertEqual(write.call_count, 1)
                    self.assertEqual(open_url.call_args.args[0].toLocalFile(), '/tmp/fingerprints.pdf')
                    self.assertFalse(popover.prompt_verification_of_printed_fps)

    def test_print_failure_and_missing_desktop_handler_report_without_false_success(self) -> None:
        """Failed PDF creation does not arm a reminder; an existing PDF remains reported if opening fails."""
        with patch(MODULE + '.write_temporary_fingerprint_pdf', side_effect=OSError('PDF unavailable')), \
                patch(MODULE + '.QMessageBox.warning') as warning, patch(MODULE + '.QDesktopServices.openUrl') as open_url:
            self.popover._print_fingerprints()
            warning.assert_called_once_with(self.popover, 'Fingerprint PDF export failed', 'PDF unavailable')
            open_url.assert_not_called()
            self.assertFalse(self.popover.prompt_verification_of_printed_fps)
        with patch(MODULE + '.write_temporary_fingerprint_pdf', return_value='/tmp/fingerprints.pdf'), \
                patch(MODULE + '.QDesktopServices.openUrl', return_value=False), \
                patch(MODULE + '.QMessageBox.information') as information:
            self.popover._print_fingerprints()
            information.assert_called_once_with(self.popover, 'Fingerprint PDF created',
                                                'Fingerprint PDF was written to /tmp/fingerprints.pdf')
            self.assertFalse(self.popover.prompt_verification_of_printed_fps)
