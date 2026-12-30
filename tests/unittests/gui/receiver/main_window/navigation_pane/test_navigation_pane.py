"""Test Receiver navigation layout and independent passive child controls.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList, ReceiverProfileList
from src.gui.receiver.main_window.navigation_pane.navigation_pane import ReceiverNavigationPane
from src.gui.receiver.main_window.navigation_pane.system_windows import SystemLogIndicator


class TestReceiverNavigationPane(unittest.TestCase):
    """Use real layouts and the exposed widget graph shared with ReceiverMainWindow."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for layout and owned controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Display a navigation pane with no authenticated rows."""
        self.pane = ReceiverNavigationPane()
        self.pane.resize(900, 600)
        self.pane.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Release all controls with their owning pane."""
        self.pane.close()
        self.pane.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_navigation_exposes_passive_controls_with_unselected_empty_initial_state(self) -> None:
        """The main page receives distinct profile, conversation and System Log controls without selecting a row."""
        self.assertIsInstance(self.pane.system_log_indicator, SystemLogIndicator)
        self.assertIsInstance(self.pane.profile_list, ReceiverProfileList)
        self.assertIsInstance(self.pane.conversation_list, ReceiverConversationList)
        self.assertFalse(hasattr(self.pane, 'file_transfers_indicator'))
        self.assertEqual(self.pane.property('role'), 'panel')
        self.assertFalse(self.pane.system_log_indicator.isChecked())
        for widget in (self.pane.profile_list, self.pane.conversation_list):
            self.assertEqual(widget.count(), 0)
            self.assertEqual(widget.currentRow(), -1)
        self.assertEqual(self.pane.profile_label.text(), 'Profiles')
        self.assertEqual(self.pane.contact_label.text(), 'Conversations')
        self.assertEqual(self.pane.profile_label.property('role'), 'navigationSectionLabel')
        self.assertEqual(self.pane.contact_label.property('role'), 'navigationSectionLabel')

    def test_profiles_and_conversations_are_adjacent_and_resize_to_matching_heights(self) -> None:
        """Profile and contact identities stay in separately labeled columns while the wider conversation column grows."""
        profile_box = self.pane.profile_list.parentWidget()
        contact_box = self.pane.conversation_list.parentWidget()
        self.assertIsInstance(profile_box, QWidget)
        self.assertIsInstance(contact_box, QWidget)
        self.assertIs(profile_box.parentWidget(), contact_box.parentWidget())
        self.assertIs(self.pane.profile_label.parentWidget(), profile_box)
        self.assertIs(self.pane.contact_label.parentWidget(), contact_box)
        self.assertEqual(profile_box.property('role'), 'profileListOuterBox')
        self.assertEqual(contact_box.property('role'), 'contactListOuterBox')
        self.assertLess(self.pane.profile_list.maximumWidth(), self.pane.minimumWidth())
        for width, height in ((390, 400), (900, 650)):
            with self.subTest(size=(width, height)):
                self.pane.resize(width, height)
                self.app.processEvents()
                self.assertEqual(self.pane.profile_list.height(), self.pane.conversation_list.height())
                self.assertLess(profile_box.geometry().right(), contact_box.geometry().left())
                self.assertGreaterEqual(contact_box.width(), profile_box.width())

    def test_separate_panes_do_not_share_selection_or_widget_instances(self) -> None:
        """A second Receiver graph starts without another page's contacts or Source-controlled System Log state."""
        other = ReceiverNavigationPane()
        self.addCleanup(other.deleteLater)
        selected = QSignalSpy(other.system_log_indicator.toggled)
        self.pane.profile_list.addItem('Work')
        self.pane.conversation_list.addItem('Alice')
        self.pane.system_log_indicator.setChecked(True)
        self.assertEqual(other.profile_list.count(), 0)
        self.assertEqual(other.conversation_list.count(), 0)
        self.assertFalse(other.system_log_indicator.isChecked())
        self.assertEqual(selected.count(), 0)
        self.assertIsNot(self.pane.profile_list, other.profile_list)
        self.assertIsNot(self.pane.conversation_list, other.conversation_list)
        self.assertIsNot(self.pane.system_log_indicator, other.system_log_indicator)


if __name__ == '__main__':
    unittest.main()
