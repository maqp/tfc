"""Test Receiver header action routing and backend-controlled packet warnings.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication

from src.gui.common.packet_tracking.page import RECEIVER_PACKETS_TITLE
from src.gui.receiver.main_window.header_bar import HeaderBar


class TestHeaderBar(unittest.TestCase):
    """Deliver real clicks to independently wired global actions."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for header controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Show a header before its backend enables packet tracking."""
        self.header = HeaderBar()
        self.header.resize(650, 60)
        self.header.show()
        self.app.processEvents()
        self.about = QSignalSpy(self.header.about_requested)
        self.lock = QSignalSpy(self.header.lock_requested)
        self.connection = QSignalSpy(self.header.connection_requested)
        self.menu = QSignalSpy(self.header.menu_requested)

    def tearDown(self) -> None:
        """Destroy all controls with their owning header."""
        self.header.close()
        self.header.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_header_identifies_receiver_and_keeps_packet_tracking_unavailable(self) -> None:
        """Program identity and tooltips describe the actual exposed actions."""
        self.assertEqual(self.header.about_receiver.title_label.text(), 'Receiver')
        self.assertIs(self.header.logo_label, self.header.about_receiver.logo_label)
        self.assertEqual(self.header.logo_label.toolTip(), 'About Tinfoil Chat')
        self.assertEqual(self.header.lock_button.toolTip(), 'Lock')
        self.assertEqual(self.header.connection_button.toolTip(), RECEIVER_PACKETS_TITLE)
        self.assertEqual(self.header.menu_button.toolTip(), 'Receiver menu')
        self.assertTrue(self.header.lock_button.isEnabled())
        self.assertTrue(self.header.menu_button.isEnabled())
        self.assertFalse(self.header.connection_button.isEnabled())
        self.assertFalse(self.header.lock_button.icon().isNull())
        self.assertFalse(self.header.connection_button.icon().isNull())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_each_action_emits_only_its_request_once_per_click(self) -> None:
        """Logo/title request About while Lock, packet tracking and Menu never cross-wire."""
        self.header.connection_button.enable_packet_tracking()
        self.assertEqual([spy.count() for spy in (self.about, self.lock, self.connection, self.menu)], [0, 0, 0, 0])
        for widget, expected in ((self.header.logo_label, [1, 0, 0, 0]),
                                 (self.header.about_receiver.title_label, [2, 0, 0, 0]),
                                 (self.header.lock_button, [2, 1, 0, 0]),
                                 (self.header.connection_button, [2, 1, 1, 0]),
                                 (self.header.menu_button, [2, 1, 1, 1])):
            with self.subTest(action=widget.toolTip()):
                QTest.mouseClick(widget, Qt.MouseButton.LeftButton, pos=widget.rect().center())
                self.assertEqual([spy.count() for spy in (self.about, self.lock, self.connection, self.menu)], expected)
        self.assertEqual(self.about.at(0), [])
        self.assertEqual(self.lock.at(0), [])
        self.assertEqual(self.connection.at(0), [])
        self.assertEqual(self.menu.at(0), [])

    def test_packet_tracking_cannot_open_until_enabled_and_repeated_enable_does_not_duplicate_requests(self) -> None:
        """Backend readiness alone enables the launcher without opening it during initialization."""
        button = self.header.connection_button
        QTest.mouseClick(button, Qt.MouseButton.LeftButton, pos=button.rect().center())
        self.assertEqual(self.connection.count(), 0)
        button.enable_packet_tracking()
        button.enable_packet_tracking()
        self.assertTrue(button.isEnabled())
        self.assertEqual(self.connection.count(), 0)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton, pos=button.rect().center())
        self.assertEqual(self.connection.count(), 1)
        self.assertEqual([self.about.count(), self.lock.count(), self.menu.count()], [0, 0, 0])

    def test_packet_warning_clears_stale_blink_without_enabling_tracking_or_emitting_actions(self) -> None:
        """Blink is permitted only while a warning is active, independently of backend readiness."""
        button = self.header.connection_button
        for enabled in (False, True):
            if enabled:
                button.enable_packet_tracking()
            for active, blink, expected in ((True, True, ('true', 'true')),
                                            (True, False, ('true', 'false')),
                                            (False, True, ('false', 'false')),
                                            (False, False, ('false', 'false'))):
                with self.subTest(enabled=enabled, active=active, blink=blink):
                    button.set_packet_warning(active, blink)
                    self.assertEqual((button.property('packetWarning'), button.property('packetWarningBlink')), expected)
                    self.assertEqual(button.isEnabled(), enabled)
        button.set_packet_warning(True)
        self.assertEqual(button.property('packetWarning'), 'true')
        self.assertEqual(button.property('packetWarningBlink'), 'false')
        self.assertEqual([spy.count() for spy in (self.about, self.lock, self.connection, self.menu)], [0, 0, 0, 0])

    def test_other_receiver_header_does_not_receive_this_pages_actions_or_warning_state(self) -> None:
        """Multiple Receiver windows keep request routing and blocked-packet presentation separate."""
        other = HeaderBar()
        try:
            other_lock = QSignalSpy(other.lock_requested)
            self.header.lock_button.click()
            self.header.connection_button.set_packet_warning(True, True)
            self.assertEqual(self.lock.count(), 1)
            self.assertEqual(other_lock.count(), 0)
            self.assertIsNone(other.connection_button.property('packetWarning'))
            self.assertFalse(other.connection_button.isEnabled())
        finally:
            other.deleteLater()


if __name__ == '__main__':
    unittest.main()
