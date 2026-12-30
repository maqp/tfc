"""Test help navigation through the table of contents."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QTreeWidgetItem

from src.gui.transmitter.help.help_files import HelpFiles, HelpPage, HelpSection
from src.gui.transmitter.help.table_of_contents import ToCPane


class TestTableOfContents(unittest.TestCase):
    """Keep nested display titles attached to their exact relative article paths."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for tree selection tests."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Populate nested entries with deliberately ambiguous visible titles."""
        class TestFiles(HelpFiles):
            toc = (HelpSection('Setup', (HelpPage('Same', 'help/alice.md'),
                                         HelpSection('Nested', (HelpPage('Same', 'nested/bob.md'),)))),
                   HelpPage('Legal', 'legal.md'))

        self.tree = ToCPane(TestFiles)
        self.tree.resize(350, 500)
        self.tree.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete the tree and flush deferred Qt objects."""
        self.tree.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_nested_sections_and_leaf_paths_match_the_declaration(self) -> None:
        """Sections expand without acquiring a document path; leaves retain the exact path."""
        self.assertTrue(self.tree.isHeaderHidden())
        self.assertEqual(self.tree.topLevelItemCount(), 2)
        setup = self.tree.topLevelItem(0)
        self.assertIsInstance(setup, QTreeWidgetItem)
        self.assertEqual(setup.text(0), 'Setup')
        self.assertEqual(setup.data(0, Qt.ItemDataRole.UserRole), '')
        self.assertTrue(setup.isExpanded())
        self.assertEqual(setup.childCount(), 2)
        alice = setup.child(0)
        nested = setup.child(1)
        self.assertIsInstance(alice, QTreeWidgetItem)
        self.assertIsInstance(nested, QTreeWidgetItem)
        bob = nested.child(0)
        self.assertIsInstance(bob, QTreeWidgetItem)
        self.assertEqual(alice.data(0, Qt.ItemDataRole.UserRole), 'alice.md')
        self.assertEqual(bob.data(0, Qt.ItemDataRole.UserRole), 'nested/bob.md')
        self.assertEqual(self.tree.page_title('help/alice.md'), 'Same')
        self.assertEqual(self.tree.page_title('nested/bob.md'), 'Same')
        self.assertEqual(self.tree.page_title('missing.md'), 'Help')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_programmatic_navigation_suppresses_signals_and_preserves_outer_block(self) -> None:
        """Synchronizing the visible article cannot recursively reopen it."""
        selected, current = QSignalSpy(self.tree.page_selected), QSignalSpy(self.tree.currentItemChanged)
        self.tree.select_page('help/alice.md')
        alice = self.tree.currentItem()
        self.assertIsInstance(alice, QTreeWidgetItem)
        self.assertEqual(alice.data(0, Qt.ItemDataRole.UserRole), 'alice.md')
        with QSignalBlocker(self.tree):
            self.tree.select_page('nested/bob.md')
            self.assertTrue(self.tree.signalsBlocked())
            bob = self.tree.currentItem()
            self.assertIsInstance(bob, QTreeWidgetItem)
            self.assertEqual(bob.data(0, Qt.ItemDataRole.UserRole), 'nested/bob.md')
        self.assertFalse(self.tree.signalsBlocked())
        self.assertEqual(selected.count(), 0)
        self.assertEqual(current.count(), 0)
        self.tree.select_page('missing.md')
        self.assertEqual(self.tree.selectedItems(), [])
        self.assertEqual(selected.count(), 0)

    def test_click_and_activation_emit_the_exact_page_once_and_sections_emit_nothing(self) -> None:
        """Identical titles cannot cause Alice's page to be emitted for Bob's leaf."""
        selected = QSignalSpy(self.tree.page_selected)
        setup = self.tree.topLevelItem(0)
        self.assertIsInstance(setup, QTreeWidgetItem)
        alice = setup.child(0)
        nested = setup.child(1)
        self.assertIsInstance(alice, QTreeWidgetItem)
        self.assertIsInstance(nested, QTreeWidgetItem)
        bob = nested.child(0)
        self.assertIsInstance(bob, QTreeWidgetItem)
        self.tree.itemClicked.emit(setup, 0)
        self.tree.itemActivated.emit(nested, 0)
        self.assertEqual(selected.count(), 0)
        self.tree.itemClicked.emit(alice, 0)
        self.assertEqual(selected.count(), 1)
        self.assertEqual(selected.at(0), ['alice.md'])
        self.tree.itemActivated.emit(bob, 0)
        self.assertEqual(selected.count(), 2)
        self.assertEqual(selected.at(1), ['nested/bob.md'])
