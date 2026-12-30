"""Test Relay header action routing and backend-controlled packet warnings.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication

from src.gui.common.packet_tracking.page import RELAY_PACKETS_TITLE
from src.gui.relay.main_window.header_bar import HeaderBar


class TestRelayHeaderBar(unittest.TestCase):
    """Deliver real clicks to each independently wired global action."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for owned controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Display a header before backend activation."""
        self.header = HeaderBar()
        self.header.resize(650, 60)
        self.header.show()
        self.app.processEvents()
        self.about = QSignalSpy(self.header.about_requested)
        self.onion = QSignalSpy(self.header.onion_status_requested)
        self.connection = QSignalSpy(self.header.connection_requested)

    def tearDown(self) -> None:
        """Dispose of every control with its owner."""
        self.header.close()
        self.header.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_identity_and_actions_describe_relay_without_enabling_packet_tracking(self) -> None:
        """Program identity, icons and available actions describe the Relay runtime."""
        self.assertEqual(self.header.about_relay.title_label.text(), 'Relay')
        self.assertIs(self.header.logo_label, self.header.about_relay.logo_label)
        self.assertEqual(self.header.logo_label.toolTip(), 'About Tinfoil Chat')
        self.assertEqual(self.header.onion_status_button.toolTip(), 'Onion Service')
        self.assertEqual(self.header.connection_button.toolTip(), RELAY_PACKETS_TITLE)
        self.assertTrue(self.header.onion_status_button.isEnabled())
        self.assertFalse(self.header.connection_button.isEnabled())
        self.assertFalse(self.header.onion_status_button.icon().isNull())
        self.assertFalse(self.header.connection_button.icon().isNull())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_each_click_emits_only_its_exact_action_once(self) -> None:
        """Logo/title request About; Onion Service and packet tracking cannot cross-wire."""
        self.header.enable_packet_tracking()
        for control, expected in ((self.header.logo_label, (1, 0, 0)),
                                  (self.header.about_relay.title_label, (2, 0, 0)),
                                  (self.header.onion_status_button, (2, 1, 0)),
                                  (self.header.connection_button, (2, 1, 1))):
            with self.subTest(control=control):
                QTest.mouseClick(control, Qt.MouseButton.LeftButton)
                self.assertEqual(tuple(spy.count() for spy in (self.about, self.onion, self.connection)), expected)
        self.assertEqual(self.connection.at(0), [])
        self.assertEqual(self.onion.at(0), [])
        self.assertEqual(self.about.at(0), [])

    def test_warning_cannot_enable_launcher_and_backend_activation_does_not_emit_requests(self) -> None:
        """A caution blink is presentation state and cannot bypass backend readiness."""
        self.header.set_packet_warning(True, True)
        QTest.mouseClick(self.header.connection_button, Qt.MouseButton.LeftButton)
        self.assertFalse(self.header.connection_button.isEnabled())
        self.assertEqual(self.connection.count(), 0)
        self.header.enable_packet_tracking()
        self.header.enable_packet_tracking()
        self.assertEqual(self.connection.count(), 0)
        self.assertEqual(self.header.connection_button.property('packetWarning'), 'true')
        QTest.mouseClick(self.header.connection_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.connection.count(), 1)

    def test_warning_and_blink_flags_clear_together_without_changing_enabled_state(self) -> None:
        """Clearing caution must remove even a supplied blink flag without affecting launcher readiness."""
        for enabled in (False, True):
            self.header.connection_button.setEnabled(enabled)
            for active, blink in ((True, False), (True, True), (False, True), (False, False)):
                with self.subTest(enabled=enabled, active=active, blink=blink):
                    self.header.set_packet_warning(active, blink)
                    self.assertEqual(self.header.connection_button.property('packetWarning'), 'true' if active else 'false')
                    self.assertEqual(self.header.connection_button.property('packetWarningBlink'), 'true' if active and blink else 'false')
                    self.assertEqual(self.header.connection_button.isEnabled(), enabled)
        self.assertEqual(tuple(spy.count() for spy in (self.about, self.onion, self.connection)), (0, 0, 0))
