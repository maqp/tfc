"""Test Relay setup parsing, profile summaries and confirmation/reconnect presentation.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget

from src.backend.relay.entities import RelayProfile
from src.backend.relay.gui_events import ONION_SERVICE_RUNNING, ONION_SERVICES_RUNNING
from src.gui.relay.main_window.onion_service_status import (
    OnionServiceStatusDialog,
    popover_onion_service_status,
    setup_status_parts,
    setup_status_percent,
)


class TestOnionServiceStatusParsing(unittest.TestCase):
    """Keep shared setup status separate from profile-specific status."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_status_parts_preserve_backend_description_and_parse_explicit_percentages(self) -> None:
        """Empty/plain statuses, already-running state and malformed progress text have explicit results."""
        for message, expected in (('', (0, 'Waiting for Onion Service status')),
                                  ('Restarting Tor...', (0, 'Restarting Tor...')),
                                  ('Tor is ALREADY RUNNING', (100, 'Tor is ALREADY RUNNING')),
                                  ('Setup   0% - Restarting Tor...', (0, 'Restarting Tor...')),
                                  ('Setup  75% - Launching Onion Service...', (75, 'Launching Onion Service...')),
                                  ('Setup 100% - Onion Services are now running.', (100, 'Onion Services are now running.')),
                                  ('Setup ???% - Failed status', (0, 'Failed status')),
                                  ('% - Missing number', (0, 'Missing number')),
                                  ('Setup  40%', (40, 'Setup  40%')),
                                  ('Setup  20% - Waiting at 50% of a later stage', (20, 'Waiting at 50% of a later stage'))):
            with self.subTest(message=message):
                self.assertEqual(setup_status_parts(message), expected)

    def test_optional_percentage_distinguishes_plain_status_from_explicit_zero(self) -> None:
        """The shell must not open a progress popover for an ordinary profile-status line."""
        for status, expected in (('', None), ('Profile U:aaaaa is online.', None),
                                 ('Setup 0% - Starting', 0), ('Setup invalid% - Error', 0),
                                 ('Setup 75% - Launching', 75), ('Tor already running', 100)):
            with self.subTest(status=status):
                self.assertEqual(setup_status_percent(status), expected)

    def test_fully_online_profiles_use_singular_or_plural_shared_completion(self) -> None:
        """The shared summary describes all profiles rather than projecting Alice's status onto Bob."""
        alice = RelayProfile('a' * 56, 'ab', True)
        bob = RelayProfile('b' * 56, 'cd', True)
        self.assertEqual(popover_onion_service_status('Profile U:aaaaa is online.', (alice,)), ONION_SERVICE_RUNNING)
        self.assertEqual(popover_onion_service_status('PROFILE U:BBBBB IS ONLINE.', (alice, bob)), ONION_SERVICES_RUNNING)
        self.assertEqual(popover_onion_service_status('Profile U:aaaaa is online.', (bob, alice)), ONION_SERVICES_RUNNING)

    def test_incomplete_offline_and_nonprofile_statuses_are_not_replaced_with_success(self) -> None:
        """An online Alice line cannot report shared completion when Bob is offline or the snapshot is absent."""
        alice = RelayProfile('a' * 56, 'ab', True)
        bob = RelayProfile('b' * 56, 'cd', False)
        for status, profiles in (('Profile U:aaaaa is online.', (alice, bob)),
                                 ('Profile U:aaaaa is online.', ()),
                                 ('Profile U:bbbbb is offline.', (alice,)),
                                 ('Profile U:aaaaa is being published.', (alice,)),
                                 ('Tor is online.', (alice,)), ('Setup 75% - Launching...', (alice, bob))):
            with self.subTest(status=status, profiles=profiles):
                self.assertEqual(popover_onion_service_status(status, profiles), status)


class TestOnionServiceStatusDialog(unittest.TestCase):
    """Use the real status/code widgets and actions, leaving runtime reconnection to the shell."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for real popover ownership and click delivery."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Display a status popover owned by one Relay surface."""
        self.parent = QWidget()
        self.parent.resize(1000, 700)
        self.parent.show()
        self.dialog = OnionServiceStatusDialog(self.parent)
        self.dialog.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dispose of the owner and all status widgets, including dismissed popovers."""
        self.parent.close()
        self.parent.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_setup_is_incomplete_and_does_not_show_a_confirmation_code(self) -> None:
        """Waiting state cannot be mistaken for a completed Relay setup."""
        self.assertEqual(self.dialog._progress.value(), 0)
        self.assertEqual(self.dialog._progress.maximum(), 100)
        self.assertEqual(self.dialog._status_label.text(), 'Waiting for Onion Service status')
        self.assertTrue(self.dialog._code_title.isHidden())
        self.assertTrue(self.dialog._confirmation_code.isHidden())
        self.assertEqual(self.dialog._confirmation_code.text(), '')
        self.assertEqual(self.dialog._reconnect_button.text(), 'Reconnect')
        self.assertIs(self.dialog.parent(), self.parent)

    def test_accent_changes_preserve_status_and_confirmation_identity(self) -> None:
        """Theme refresh cannot replace the backend-issued code or the completed setup state."""
        self.dialog.update_status(ONION_SERVICES_RUNNING, 'ab')
        self.dialog.set_accent_color('#123456')
        self.assertIn('#123456', self.dialog.styleSheet())
        self.assertNotIn('__ONION_ACCENT', self.dialog.styleSheet())
        self.assertEqual(self.dialog._confirmation_code.text(), 'ab')
        self.assertEqual(self.dialog._progress.value(), 100)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_reconnect_blast_radius_is_explicit_and_emits_once_without_closing(self) -> None:
        """Reconnect All describes shared Tor impact and delivers one zero-argument request per click."""
        requested = QSignalSpy(self.dialog.reconnect_requested)
        finished = QSignalSpy(self.dialog.finished)
        self.dialog.set_reconnect_all(True)
        self.assertEqual(self.dialog._reconnect_button.text(), 'Reconnect All')
        self.assertIn('every online profile', self.dialog._reconnect_button.toolTip())
        QTest.mouseClick(self.dialog._reconnect_button, Qt.MouseButton.LeftButton)
        self.assertEqual(requested.count(), 1)
        self.assertEqual(requested.at(0), [])
        self.assertEqual(finished.count(), 0)
        self.assertTrue(self.dialog.isVisible())
        self.dialog.set_reconnect_all(False)
        self.assertEqual(self.dialog._reconnect_button.text(), 'Reconnect')
        self.assertEqual(self.dialog._reconnect_button.toolTip(), '')
        self.dialog._reconnect_button.click()
        self.assertEqual(requested.count(), 2)

    def test_close_rejects_only_the_status_surface_without_requesting_reconnection(self) -> None:
        """Closing the popover cannot restart Tor as an accidental second action."""
        requested = QSignalSpy(self.dialog.reconnect_requested)
        finished = QSignalSpy(self.dialog.finished)
        rejected = QSignalSpy(self.dialog.rejected)
        close = next(button for button in self.dialog.findChildren(QPushButton) if button.text() == 'Close')
        close.click()
        self.assertEqual(requested.count(), 0)
        self.assertEqual(finished.count(), 1)
        self.assertEqual(rejected.count(), 1)
        self.assertTrue(self.dialog.isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_progress_updates_without_code_do_not_invent_confirmation_or_change_layout(self) -> None:
        """Status completion alone may show 100%, but must not manufacture a confirmation code."""
        for status, percent, text in (('Setup 25% - Connecting', 25, 'Connecting'),
                                     ('Setup 100% - Complete', 100, 'All Onion Services are now running'),
                                     ('Profile U:bbbbb is offline.', 0, 'Profile U:bbbbb is offline.')):
            with self.subTest(status=status):
                self.assertFalse(self.dialog.update_status(status, ''))
                self.assertEqual(self.dialog._progress.value(), percent)
                self.assertEqual(self.dialog._status_label.text(), text)
                self.assertTrue(self.dialog._confirmation_code.isHidden())
                self.assertEqual(self.dialog._confirmation_code.text(), '')

    def test_code_visibility_tracks_latest_backend_value_and_invalidates_layout_only_on_presence_change(self) -> None:
        """Codes from successive activated snapshots replace one another, and clearing removes all stale code text."""
        self.assertTrue(self.dialog.update_status(ONION_SERVICE_RUNNING, '7f'))
        self.assertEqual(self.dialog._progress.value(), 100)
        self.assertFalse(self.dialog._code_title.isHidden())
        self.assertFalse(self.dialog._confirmation_code.isHidden())
        self.assertEqual(self.dialog._confirmation_code.text(), '7f')
        self.assertFalse(self.dialog.update_status(ONION_SERVICES_RUNNING, 'cd'))
        self.assertEqual(self.dialog._confirmation_code.text(), 'cd')
        self.assertNotIn('7f', self.dialog._confirmation_code.text())
        self.assertTrue(self.dialog.update_status('Setup 0% - Restarting Tor', ''))
        self.assertTrue(self.dialog._confirmation_code.isHidden())
        self.assertTrue(self.dialog._code_title.isHidden())
        self.assertEqual(self.dialog._confirmation_code.text(), '')
        self.assertEqual(self.dialog._progress.value(), 0)
        self.assertFalse(self.dialog.update_status('', ''))

    def test_backend_status_and_code_are_literal_text_without_markup_interpretation(self) -> None:
        """Tor descriptions cannot masquerade as rendered markup; code text retains the supplied value."""
        status = '<b>Connecting</b> & waiting'
        self.dialog.update_status(status, '')
        self.assertEqual(self.dialog._status_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.dialog._status_label.text(), status)
        self.dialog.update_status(status, 'ab')
        self.assertEqual(self.dialog._confirmation_code.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.dialog._confirmation_code.text(), 'ab')
