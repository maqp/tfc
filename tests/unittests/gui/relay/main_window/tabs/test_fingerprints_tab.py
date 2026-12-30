"""Test account-free Relay fingerprint exports and card actions."""

import os
import unittest

from dataclasses import replace
from datetime import datetime

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QPushButton

from src.backend.relay.entities import RelayFingerprintExport
from src.common.statics import CryptoVarLength
from src.gui.relay.main_window.tabs.fingerprints_tab import (
    fingerprint_export_key,
    FingerprintExportCard,
    ordered_fingerprint_entries,
)


class TestFingerprintExports(unittest.TestCase):
    """Keep fingerprint roles attached to their values across sorting."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_numeric_order_preserves_roles_and_full_storage_identity(self) -> None:
        """Reversing fingerprint values changes row order without changing their owner labels."""
        low = b'c' * CryptoVarLength.FINGERPRINT
        high = b'\xff' * CryptoVarLength.FINGERPRINT
        for user, contact, roles in ((low, high, ['You', 'Contact']), (high, low, ['Contact', 'You'])):
            with self.subTest(roles=roles):
                export = RelayFingerprintExport(datetime(2026, 10, 2, 12, 34, 56), user, contact)
                entries = ordered_fingerprint_entries(export)
                self.assertEqual([entry.role for entry in entries], roles)
                self.assertTrue(all(entry.address == 'Short Addr: _________' for entry in entries))
                self.assertEqual(fingerprint_export_key(export), (user + contact).hex())
                self.assertEqual(fingerprint_export_key(replace(export, timestamp=datetime(2020, 1, 1))),
                                 fingerprint_export_key(export))
                self.assertEqual(len(entries[0].fingerprint.split()), 15)
                self.assertEqual(len(entries[0].fingerprint.splitlines()), 3)
                self.assertTrue(all(len(chunk) == 5 for chunk in entries[0].fingerprint.split()))
                self.assertNotEqual(entries[0].fingerprint, entries[1].fingerprint)
                for entry in entries:
                    expected = user if entry.role == 'You' else contact
                    self.assertEqual(''.join(entry.fingerprint.split()), str(int.from_bytes(expected))[:75])
        first = RelayFingerprintExport(datetime(2026, 1, 1), low, high)
        second = replace(first, user_fingerprint=high, contact_fingerprint=low)
        self.assertNotEqual(fingerprint_export_key(first), fingerprint_export_key(second))

    def test_equal_fingerprints_keep_stable_role_order(self) -> None:
        """Equal numeric fingerprints retain the original You/Contact association."""
        export = RelayFingerprintExport(datetime(2026, 1, 1), bytes(CryptoVarLength.FINGERPRINT),
                                        bytes(CryptoVarLength.FINGERPRINT))
        entries = ordered_fingerprint_entries(export)
        self.assertEqual([entry.role for entry in entries], ['You', 'Contact'])
        self.assertEqual(entries[0].fingerprint, entries[1].fingerprint)


class TestFingerprintExportCard(unittest.TestCase):
    """Expose generic summaries and exactly one signal per explicit card action."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive while testing real card controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare one export with deliberately distinct fingerprint bytes."""
        self.export = RelayFingerprintExport(datetime(2026, 10, 2, 12, 34, 56),
                                             b'u' * CryptoVarLength.FINGERPRINT,
                                             b'c' * CryptoVarLength.FINGERPRINT)
        self.card = FingerprintExportCard(self.export)

    def tearDown(self) -> None:
        """Delete the card and its children without leaving deferred Qt objects."""
        self.card.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_summary_contains_only_timestamp_and_generic_pair_description(self) -> None:
        """Neither fingerprint values nor account identifiers belong on the Relay card."""
        self.assertIn('2026-10-02 12:34:56', self.card._summary_label.text())
        self.assertIn('Exported fingerprint pair', self.card._summary_label.text())
        self.assertEqual(self.card._summary_label.toolTip(), '')
        for entry in ordered_fingerprint_entries(self.export):
            self.assertNotIn(entry.fingerprint, self.card._summary_label.text())
        self.card.set_export(replace(self.export, timestamp=datetime(2026, 10, 3, 1, 2, 3)))
        self.assertIn('2026-10-03 01:02:03', self.card._summary_label.text())
        self.assertNotIn('2026-10-02', self.card._summary_label.text())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_print_and_delete_each_emit_their_own_signal_once(self) -> None:
        """Construction and updates cannot print or delete an export implicitly."""
        printed, deleted = QSignalSpy(self.card.print_requested), QSignalSpy(self.card.delete_requested)
        self.card.set_export(self.export)
        self.assertEqual(printed.count(), 0)
        self.assertEqual(deleted.count(), 0)
        next(button for button in self.card.findChildren(QPushButton) if button.text() == 'Print').click()
        self.assertEqual(printed.count(), 1)
        self.assertEqual(deleted.count(), 0)
        next(button for button in self.card.findChildren(QPushButton) if button.text() == 'X').click()
        self.assertEqual(printed.count(), 1)
        self.assertEqual(deleted.count(), 1)
