"""Test Transmitter navigation composition and independent owner-facing controls."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.transmitter.main_window.navigation_pane.contact_list import ContactList, ProfileListWidget
from src.gui.transmitter.main_window.navigation_pane.navigation_pane import NavigationPane
from src.gui.transmitter.main_window.navigation_pane.system_windows import SystemLog


class TestNavigationPane(unittest.TestCase):
    """Keep profile identities, conversations and creation controls in separate owned surfaces."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for actual layout and navigation input."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Show an empty navigation graph at a usable size."""
        self.pane = NavigationPane(lambda: '#4f8cff')
        self.pane.resize(900, 600)
        self.pane.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy each graph through its owning pane."""
        self.pane.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_pane_exposes_distinct_system_profile_conversation_and_add_controls(self) -> None:
        """Constructing the pane must not choose a recipient or introduce obsolete file-transfer navigation."""
        self.assertIsInstance(self.pane.system_log_button, SystemLog)
        self.assertIsInstance(self.pane.profiles, ProfileListWidget)
        self.assertIsInstance(self.pane.contacts, ContactList)
        self.assertIsNot(self.pane.profiles, self.pane.contacts)
        self.assertEqual(self.pane.property('role'), 'panel')
        self.assertEqual(self.pane.profile_label.text(), 'Profiles')
        self.assertEqual(self.pane.contact_label.text(), 'Conversations')
        self.assertEqual(self.pane.profile_label.property('role'), 'navigationSectionLabel')
        self.assertEqual(self.pane.contact_label.property('role'), 'navigationSectionLabel')
        self.assertEqual(self.pane.add_button.text(), '+')
        self.assertEqual(self.pane.add_button.toolTip(), 'Add')
        self.assertEqual(self.pane.add_button.property('contactHeaderAction'), 'true')
        self.assertFalse(self.pane.system_log_button.isChecked())
        self.assertFalse(hasattr(self.pane, 'file_transfers_button'))
        for widget in (self.pane.profiles, self.pane.contacts):
            self.assertEqual(widget.count(), 0)
            self.assertEqual(widget.currentRow(), -1)
            self.assertTrue(self.pane.isAncestorOf(widget))

    def test_profile_column_stays_left_of_equal_height_conversations_on_resize(self) -> None:
        """Separately labeled columns share available height while conversations receive the wider area."""
        profile_box = self.pane.profiles.parentWidget()
        contact_box = self.pane.contacts.parentWidget()
        if not isinstance(profile_box, QWidget) or not isinstance(contact_box, QWidget):
            self.fail('Expected parent widgets for both navigation columns')

        self.assertIs(profile_box.parentWidget(), contact_box.parentWidget())
        self.assertIs(self.pane.profile_label.parentWidget(), profile_box)
        self.assertIs(self.pane.contact_label.parentWidget(), contact_box)
        self.assertEqual(profile_box.property('role'), 'profileListOuterBox')
        self.assertEqual(contact_box.property('role'), 'contactListOuterBox')
        self.assertLess(self.pane.profiles.maximumWidth(), self.pane.minimumWidth())
        for width, height in ((390, 400), (900, 650)):
            with self.subTest(size=(width, height)):
                self.pane.resize(width, height)
                self.app.processEvents()
                self.assertEqual(self.pane.profiles.height(), self.pane.contacts.height())
                self.assertLess(profile_box.geometry().right(), contact_box.geometry().left())
                self.assertGreaterEqual(contact_box.width(), profile_box.width())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_selecting_profile_does_not_select_conversation_or_another_panes_rows(self) -> None:
        """The owner receives independent controls; a profile action cannot locally cross-wire a recipient or page."""
        other = NavigationPane(lambda: '#e53b56')
        self.addCleanup(other.deleteLater)
        self.pane.profiles.addItems(['Work', 'Friends'])
        self.pane.contacts.addItems(['Alice', 'Bob'])
        self.pane.contacts.setCurrentRow(0)
        self.pane.profiles.setCurrentRow(0)
        self.app.processEvents()
        profile_changed = QSignalSpy(self.pane.profiles.currentRowChanged)
        conversation_changed = QSignalSpy(self.pane.contacts.currentRowChanged)
        QTest.keyClick(self.pane.profiles, Qt.Key.Key_Down)
        self.assertEqual(self.pane.profiles.currentRow(), 1)
        self.assertEqual(profile_changed.count(), 1)
        self.assertEqual(self.pane.contacts.currentRow(), 0)
        self.assertEqual(conversation_changed.count(), 0)
        self.assertEqual(other.profiles.count(), 0)
        self.assertEqual(other.contacts.count(), 0)
        self.assertFalse(other.system_log_button.isChecked())
        self.assertIsNot(other.add_button, self.pane.add_button)

    def test_add_and_system_log_emit_separate_actions_without_changing_list_selection(self) -> None:
        """Each header action reports one click, leaving recipient switching to the owning window."""
        self.pane.profiles.addItem('Work')
        self.pane.contacts.addItem('Bob')
        self.pane.profiles.setCurrentRow(0)
        self.pane.contacts.setCurrentRow(0)
        add_clicked = QSignalSpy(self.pane.add_button.clicked)
        log_clicked = QSignalSpy(self.pane.system_log_button.clicked)
        self.pane.add_button.click()
        self.assertEqual(add_clicked.count(), 1)
        self.assertEqual(log_clicked.count(), 0)
        self.pane.system_log_button.click()
        self.assertEqual(add_clicked.count(), 1)
        self.assertEqual(log_clicked.count(), 1)
        self.assertTrue(self.pane.system_log_button.isChecked())
        self.assertEqual(self.pane.profiles.currentRow(), 0)
        self.assertEqual(self.pane.contacts.currentRow(), 0)
