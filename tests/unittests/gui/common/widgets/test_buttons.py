"""Test action-button presentation and exact menu callback routing.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPixmap, QResizeEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMenu, QWidget, QWidgetAction

from src.gui.common.widgets.buttons import (
    ActionButton,
    add_menu_button_action,
    ButtonStyle,
    DEFAULT_BUTTON_ICON_SIZE,
    IconButton,
    MenuActionButton,
    PrimaryButton,
    RoundedMenu,
)
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddMenuActionButton


class TestButtons(unittest.TestCase):
    """Use real buttons and menus while observing the workflow callback boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one QApplication alive for the button and popup tests."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own test controls and construct two visibly distinct icon fixtures."""
        self.owner = QWidget()
        self.addCleanup(self.cleanup_widgets)
        pixmap = QPixmap(24, 24)
        pixmap.fill(QColor('red'))
        self.icon = QIcon(pixmap)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.icon_path = Path(directory.name) / 'blue.png'
        pixmap.fill(QColor('blue'))
        self.assertTrue(pixmap.save(str(self.icon_path)))

    def cleanup_widgets(self) -> None:
        """Close child menus and flush deterministic widget destruction."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_action_buttons_distinguish_standard_and_destructive_operations(self) -> None:
        """Destructive actions must keep a different stylesheet role from ordinary actions."""
        for style, role in ((ButtonStyle.STANDARD, 'neutralAction'), (ButtonStyle.DESTRUCTIVE, 'danger')):
            with self.subTest(style=style):
                button = ActionButton('Confirm', style, self.owner)
                self.assertEqual(button.text(), 'Confirm')
                self.assertEqual(button.property('role'), role)
                self.assertIsNone(button.property('variant'))
                self.assertEqual(button.cursor().shape(), Qt.CursorShape.PointingHandCursor)
                self.assertIs(button.parentWidget(), self.owner)

    def test_primary_button_uses_primary_role(self) -> None:
        """Mark the primary action independently from neutral and destructive actions."""
        button = PrimaryButton('Continue')
        button.setParent(self.owner)
        self.assertEqual(button.text(), 'Continue')
        self.assertEqual(button.property('role'), 'primary')
        self.assertEqual(button.cursor().shape(), Qt.CursorShape.PointingHandCursor)

    def test_menu_rows_preserve_optional_icons_and_destructive_variant(self) -> None:
        """Menu actions share their role while only destructive rows get the danger variant."""
        ordinary = MenuActionButton('Settings', parent=self.owner)
        destructive = MenuActionButton('Delete', icon=self.icon, style=ButtonStyle.DESTRUCTIVE, parent=self.owner)
        self.assertEqual(ordinary.property('role'), 'menuAction')
        self.assertIsNone(ordinary.property('variant'))
        self.assertTrue(ordinary.icon().isNull())
        self.assertEqual(destructive.property('role'), 'menuAction')
        self.assertEqual(destructive.property('variant'), 'danger')
        self.assertEqual(destructive.iconSize(), DEFAULT_BUTTON_ICON_SIZE)
        self.assertEqual(destructive.icon().pixmap(22, 22).toImage().pixelColor(11, 11), QColor('red'))

    def test_menu_button_helper_preserves_class_defaults_and_explicit_width(self) -> None:
        """A caller's minimum width overrides the concrete Add-menu class default."""
        menu = QMenu(self.owner)
        callback = Mock()
        default = add_menu_button_action(menu, 'Create', callback, button_class=AddMenuActionButton)
        custom = add_menu_button_action(menu, 'Delete', callback, button_class=AddMenuActionButton,
                                        minimum_width=210, icon=self.icon, style=ButtonStyle.DESTRUCTIVE)
        self.assertIsInstance(default, AddMenuActionButton)
        self.assertEqual(default.minimumWidth(), 180)
        self.assertEqual(default.property('clickFlash'), 'false')
        self.assertEqual(custom.minimumWidth(), 210)
        self.assertEqual(custom.property('variant'), 'danger')
        self.assertEqual(custom.iconSize(), DEFAULT_BUTTON_ICON_SIZE)
        self.assertEqual(len(menu.actions()), 2)
        for action, button in zip(menu.actions(), (default, custom)):
            self.assertIsInstance(action, QWidgetAction)
            self.assertIs(action.defaultWidget(), button)
            self.assertIs(button.parentWidget(), menu)
        callback.assert_not_called()

    def test_icon_buttons_prefer_supplied_icon_to_path(self) -> None:
        """An explicit icon must not be replaced by another asset at the fallback path."""
        cases = (({}, None), ({'icon_path': self.icon_path}, QColor('blue')),
                 ({'icon': self.icon}, QColor('red')),
                 ({'icon': self.icon, 'icon_path': self.icon_path}, QColor('red')))
        for options, expected_color in cases:
            with self.subTest(options=tuple(options)):
                button = IconButton('Lock', 'Lock this window', **options)
                button.setParent(self.owner)
                self.assertEqual(button.text(), 'Lock')
                self.assertEqual(button.toolTip(), 'Lock this window')
                self.assertEqual(button.property('role'), 'icon')
                self.assertEqual(button.cursor().shape(), Qt.CursorShape.PointingHandCursor)
                if expected_color is None:
                    self.assertTrue(button.icon().isNull())
                else:
                    self.assertEqual(button.iconSize(), DEFAULT_BUTTON_ICON_SIZE)
                    self.assertEqual(button.icon().pixmap(22, 22).toImage().pixelColor(11, 11), expected_color)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rounded_menu_mask_tracks_shown_and_resized_geometry(self) -> None:
        """Clip popup corners without clipping its center after a layout resize."""
        menu = RoundedMenu(self.owner)
        menu.addAction('First')
        menu.addAction('Second')
        self.assertEqual(menu.property('role'), 'roundedPopup')
        self.assertTrue(menu.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground))
        menu.show()
        self.app.processEvents()
        for size in (QSize(200, 80), QSize(240, 100)):
            # noinspection PyUnresolvedReferences
            with self.subTest(size=size):
                menu.resize(size)
                self.app.processEvents()
                self.assertFalse(menu.mask().isEmpty())
                self.assertTrue(menu.mask().contains(menu.rect().center()))
                self.assertFalse(menu.mask().contains(QPoint(0, 0)))
                self.assertFalse(menu.mask().contains(QPoint(menu.width() - 1, menu.height() - 1)))
                self.assertEqual(menu.mask().boundingRect(), menu.rect())
        menu.close()

    def test_zero_sized_menu_does_not_build_a_mask(self) -> None:
        """An empty popup geometry must not produce invalid clipping during a resize event."""
        menu = RoundedMenu(self.owner)
        menu.resize(0, 0)
        self.assertEqual(menu.size(), QSize(0, 0))
        # Hidden widgets defer resize delivery until show, so deliver the same Qt event explicitly.
        QApplication.sendEvent(menu, QResizeEvent(QSize(0, 0), QSize(100, 100)))
        self.assertTrue(menu.mask().isEmpty())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_menu_closes_before_callback_and_routes_only_clicked_action(self) -> None:
        """Bob's action must close its menu before running, without invoking Alice's action."""
        menu = QMenu(self.owner)
        alice = Mock()
        visibility = []
        bob = Mock(side_effect=lambda: visibility.append(menu.isVisible()))
        add_menu_button_action(menu, 'Alice', alice)
        bob_button = add_menu_button_action(menu, 'Bob', bob)
        alice.assert_not_called()
        bob.assert_not_called()
        menu.show()
        self.app.processEvents()
        QTest.mouseClick(bob_button, Qt.MouseButton.LeftButton)
        bob.assert_called_once_with()
        alice.assert_not_called()
        self.assertEqual(visibility, [False])
        self.assertFalse(menu.isVisible())

    def test_keep_open_menu_action_runs_once_without_closing(self) -> None:
        """Anchored workflows can retain the menu while opening their next surface."""
        menu = QMenu(self.owner)
        callback = Mock()
        button = add_menu_button_action(menu, 'Add contact', callback, close_parent_menu=False)
        menu.show()
        self.app.processEvents()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        callback.assert_called_once_with()
        self.assertTrue(menu.isVisible())
        menu.close()

    def test_non_menu_parent_remains_open_after_callback(self) -> None:
        """The menu-closing option must not close an ordinary owning window."""
        callback = Mock()
        button = MenuActionButton('Action', callback, parent=self.owner)
        self.owner.show()
        self.app.processEvents()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        callback.assert_called_once_with()
        self.assertTrue(self.owner.isVisible())

    def test_menu_row_without_callback_does_not_close_menu(self) -> None:
        """A presentation-only row must not trigger the callback slot or hide its menu."""
        menu = QMenu(self.owner)
        button = MenuActionButton('No action', parent=menu)
        action = QWidgetAction(menu)
        action.setDefaultWidget(button)
        menu.addAction(action)
        menu.show()
        self.app.processEvents()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.assertTrue(menu.isVisible())
        menu.close()

    def test_disabled_destructive_action_never_invokes_callback(self) -> None:
        """A disabled wipe-style action must not reach its backend operation."""
        callback = Mock()
        menu = QMenu(self.owner)
        button = add_menu_button_action(menu, 'Wipe', callback, style=ButtonStyle.DESTRUCTIVE)
        button.setEnabled(False)
        menu.show()
        self.app.processEvents()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        callback.assert_not_called()
        self.assertTrue(menu.isVisible())
        menu.close()


if __name__ == '__main__':
    unittest.main()
