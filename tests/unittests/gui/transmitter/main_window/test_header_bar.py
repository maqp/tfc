"""Test Transmitter global action identity and signal routing."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication

from src.gui.common.packet_tracking.page import TRANSMITTER_PACKETS_TITLE
from src.gui.transmitter.main_window.header_bar import HeaderBar


class TestHeaderBar(unittest.TestCase):
    """Keep real title and action controls bound to their distinct owner requests."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real header clicks."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Show a header and record each action signal separately."""
        self.header = HeaderBar()
        self.spies = [QSignalSpy(signal) for signal in (self.header.about_requested, self.header.lock_requested,
                                                       self.header.connection_requested, self.header.menu_requested)]
        self.header.resize(800, 70)
        self.header.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy header controls together."""
        self.header.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_header_identifies_transmitter_and_exposes_enabled_global_actions(self) -> None:
        """The page identifies its own program and names each real action including packet tracking."""
        self.assertEqual(self.header.about_transmitter.title_label.text(), 'Transmitter')
        self.assertIs(self.header.logo_label, self.header.about_transmitter.logo_label)
        self.assertEqual(self.header.logo_label.toolTip(), 'About Tinfoil Chat')
        self.assertEqual(self.header.lock_button.toolTip(), 'Lock')
        self.assertEqual(self.header.connection_button.toolTip(), TRANSMITTER_PACKETS_TITLE)
        self.assertEqual(self.header.menu_button.toolTip(), 'Transmitter menu')
        for button in (self.header.lock_button, self.header.connection_button, self.header.menu_button):
            self.assertTrue(button.isEnabled())
        self.assertFalse(self.header.lock_button.icon().isNull())
        self.assertFalse(self.header.connection_button.icon().isNull())
        self.assertEqual([spy.count() for spy in self.spies], [0, 0, 0, 0])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_each_click_emits_only_its_zero_argument_request_once(self) -> None:
        """Logo/title request About; Lock, packet tracking and Menu cannot invoke one another's action."""
        for widget, expected in ((self.header.logo_label, [1, 0, 0, 0]),
                                 (self.header.about_transmitter.title_label, [2, 0, 0, 0]),
                                 (self.header.lock_button, [2, 1, 0, 0]),
                                 (self.header.connection_button, [2, 1, 1, 0]),
                                 (self.header.menu_button, [2, 1, 1, 1])):
            with self.subTest(action=widget.toolTip()):
                QTest.mouseClick(widget, Qt.MouseButton.LeftButton, pos=widget.rect().center())
                self.assertEqual([spy.count() for spy in self.spies], expected)
        for spy in self.spies:
            self.assertEqual(spy.at(0), [])

    def test_separate_headers_do_not_share_action_requests(self) -> None:
        """A second window's header cannot receive requests from the first."""
        other = HeaderBar()
        self.addCleanup(other.deleteLater)
        other_spies = [QSignalSpy(signal) for signal in (other.about_requested, other.lock_requested,
                                                        other.connection_requested, other.menu_requested)]
        self.header.lock_button.click()
        self.assertEqual([spy.count() for spy in self.spies], [0, 1, 0, 0])
        self.assertEqual([spy.count() for spy in other_spies], [0, 0, 0, 0])
