"""Test Receiver password-menu action ownership and header anchoring.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMenu, QWidget, QWidgetAction

from src.gui.common.widgets.buttons import MenuActionButton
from src.gui.receiver.main_window.main_menu import ReceiverHamburgerMenu


class TestReceiverHamburgerMenu(unittest.TestCase):
    """Click the real menu buttons and check which page callbacks they call."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for native popup widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create independently observable password and dismissal callbacks."""
        self.owner = QWidget()
        self.owner.resize(800, 500)
        self.owner.move(100, 100)
        self.owner.show()
        self.change_password = Mock()
        self.clear = Mock()
        self.wipe = Mock()
        self.menu = ReceiverHamburgerMenu(self.owner, self.change_password, self.clear, self.wipe)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dispose of the menu with its owning Receiver page."""
        self.menu.close()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_menu_contains_labeled_actions_and_construction_runs_no_workflow(self) -> None:
        """Keep the password action first and the destructive wipe action last."""
        self.assertIs(self.menu.parentWidget(), self.owner)
        self.assertEqual(len(self.menu.actions()), 2)
        action = self.menu.actions()[0]
        self.assertIsInstance(action, QWidgetAction)
        button = action.defaultWidget()
        self.assertIsInstance(button, MenuActionButton)
        self.assertEqual(button.text(), 'Change Master Password')
        self.assertFalse(button.icon().isNull())
        self.assertTrue(button.isEnabled())
        self.change_password.assert_not_called()
        self.clear.assert_not_called()
        self.assertEqual(self.menu.wipe_item.text(), 'Wipe TFC Data')
        self.assertFalse(self.menu.wipe_item.icon().isNull())
        self.wipe.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_popup_position_uses_nested_header_buttons_global_right_edge(self) -> None:
        """Map from the actual nested button rather than confusing its local coordinates with page coordinates."""
        header = QWidget(self.owner)
        header.move(160, 70)
        button = QWidget(header)
        button.setGeometry(230, 10, 40, 30)
        expected = button.mapToGlobal(QPoint(button.width() - self.menu.sizeHint().width(), button.height()))
        with patch.object(QMenu, 'popup') as popup:
            self.menu.popup_below_right(button)
            popup.assert_called_once_with(expected)
        self.change_password.assert_not_called()
        self.clear.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_click_closes_and_clears_menu_before_requesting_password_change_once(self) -> None:
        """Password UI opens only after the native menu is closed and its owning reference cleared."""
        observations = []
        self.change_password.side_effect = lambda: observations.append((self.menu.isVisible(), self.clear.call_count))
        self.menu.show()
        self.app.processEvents()
        button = self.menu.findChild(MenuActionButton)
        self.assertIsInstance(button, MenuActionButton)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton, pos=button.rect().center())
        self.assertFalse(self.menu.isVisible())
        self.clear.assert_called_once_with()
        self.change_password.assert_called_once_with()
        self.assertEqual(observations, [(False, 1)])

    def test_dismissal_clears_only_the_owning_menu_without_requesting_password_change(self) -> None:
        """Closing one Receiver's popup cannot dispatch another Receiver's callbacks."""
        other_change, other_clear = Mock(), Mock()
        other = ReceiverHamburgerMenu(self.owner, other_change, other_clear, Mock())
        self.menu.show()
        self.app.processEvents()
        self.menu.close()
        self.clear.assert_called_once_with()
        self.change_password.assert_not_called()
        other_change.assert_not_called()
        other_clear.assert_not_called()
        other.deleteLater()


if __name__ == '__main__':
    unittest.main()
