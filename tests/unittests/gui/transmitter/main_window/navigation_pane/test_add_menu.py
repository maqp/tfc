"""Test distinct creation actions and their anchored Add menu."""

import os
import unittest

from typing import cast
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget, QWidgetAction

from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu


class TestAddContactProfileOrGroupMenu(unittest.TestCase):
    """Keep each menu action bound to its own callback and flash target."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for native popup and button events."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create nested anchor controls and distinct callbacks at the owner boundary."""
        self.owner = QWidget()
        self.owner.resize(800, 600)
        self.owner.move(100, 100)
        self.anchor = QPushButton('+', self.owner)
        self.anchor.setGeometry(40, 20, 50, 30)
        self.callbacks = [Mock() for _ in range(4)]
        self.menu = AddContactProfileOrGroupMenu(self.owner, *self.callbacks)
        self.owner.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Close the popup and destroy its owner graph."""
        self.menu.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_ordered_actions_keep_profile_and_group_creation_distinct(self) -> None:
        """Contact/Profile precede a separator and independent Create/Join Group actions."""
        buttons = (self.menu.add_contact_button, self.menu.create_profile_button,
                   self.menu.create_group_button, self.menu.join_group_button)
        actions = self.menu.actions()
        self.assertEqual(len(actions), 5)
        self.assertTrue(actions[2].isSeparator())
        for index, button, title in zip((0, 1, 3, 4), buttons,
                                        ('Add New Contact', 'Create Profile', 'Create New Group', 'Join Existing Group')):
            self.assertIsInstance(actions[index], QWidgetAction)
            self.assertIs(cast(QWidgetAction, actions[index]).defaultWidget(), button)
            self.assertEqual(button.text(), title)
            self.assertEqual(button.property('role'), 'menuAction')
            self.assertEqual(button.property('clickFlash'), 'false')
            self.assertEqual(button.minimumWidth(), 180)
        for callback in self.callbacks:
            callback.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_popup_uses_anchor_global_bottom_left(self) -> None:
        """Placement must include the nested anchor's owner offset."""
        self.menu.popup_from(self.anchor)
        self.app.processEvents()
        self.assertTrue(self.menu.isVisible())
        self.assertEqual(self.menu.pos(), self.anchor.mapToGlobal(QPoint(0, self.anchor.height())))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_each_click_calls_only_its_callback_once_with_correct_flash_button(self) -> None:
        """Profile creation closes immediately; embedded workflows retain their exact row for click feedback."""
        buttons = (self.menu.add_contact_button, self.menu.create_profile_button,
                   self.menu.create_group_button, self.menu.join_group_button)
        for index, button in enumerate(buttons):
            with self.subTest(action=button.text()):
                for callback in self.callbacks:
                    callback.reset_mock()
                self.menu.popup_from(self.anchor)
                self.app.processEvents()
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                if index == 1:
                    self.callbacks[index].assert_called_once_with()
                    self.assertFalse(self.menu.isVisible())
                else:
                    self.callbacks[index].assert_called_once_with(button)
                    self.assertTrue(self.menu.isVisible())
                for other_index, callback in enumerate(self.callbacks):
                    if other_index != index:
                        callback.assert_not_called()
