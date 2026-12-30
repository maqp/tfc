"""Test accent substitution and scoped application of the shared dark theme.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import re
import unittest

from typing import cast, ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget

from src.gui.common.theme.colors import DOCS_HIGHLIGHT_COLOR, USE_DOCS_HIGHLIGHT
from src.gui.common.theme.dark_theme import APP_STYLESHEET, apply_dark_theme, build_dark_stylesheet
# noinspection PyProtectedMember
from src.gui.common.theme.dark_theme import _KeyboardFocus


def rule(stylesheet: str, selector: str) -> dict[str, str]:
    """Read one generated rule's declarations without depending on whitespace layout."""
    for match in re.finditer(r'(?P<selectors>[^{}]+)\{(?P<body>[^{}]*)}', stylesheet):
        if selector in (target.strip() for target in match.group('selectors').split(',')):
            return dict((name.strip(), value.strip()) for name, value in
                        (part.split(':', 1) for part in match.group('body').split(';') if part.strip()))
    raise LookupError(selector)


class TestDarkTheme(unittest.TestCase):
    """Check template substitution and real widget colors without changing later tests' application theme."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt alive while real application and widget styles are installed."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Restore the application style and destroy owned controls after each test."""
        old_stylesheet = self.app.styleSheet()
        # Remove the stylesheet wrapper to read the underlying native style's name.
        self.app.setStyleSheet('')
        old_style = self.app.style().objectName()
        self.addCleanup(self.app.setStyleSheet, old_stylesheet)
        # Qt accepts the style-name overload; PyCharm sees only the QStyle overload here.
        # noinspection PyTypeChecker
        self.addCleanup(self.app.setStyle, old_style)
        self.owner = QWidget()
        self.addCleanup(QCoreApplication.sendPostedEvents, None, QEvent.Type.DeferredDelete)
        if self.app.findChild(_KeyboardFocus) is None:
            self.addCleanup(self.remove_focus_watcher)
        self.addCleanup(self.owner.deleteLater)

    def remove_focus_watcher(self) -> None:
        """Remove the application focus watcher if the test installed one."""
        watcher = self.app.findChild(_KeyboardFocus)
        if watcher is not None:
            watcher.deleteLater()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_default_and_invalid_accents_keep_shared_template(self) -> None:
        """Absent or malformed customization must preserve the standard theme."""
        self.assertEqual(build_dark_stylesheet(), APP_STYLESHEET)
        self.assertEqual(build_dark_stylesheet('#15AD99'), APP_STYLESHEET)
        self.assertEqual(build_dark_stylesheet('red; background: transparent'), APP_STYLESHEET)

    def test_custom_accents_keep_base_highlight_and_muted_roles_distinct(self) -> None:
        """A derived color equal to an old template color must not be substituted a second time."""
        for accent, highlight, muted in (('#102030', '#868d94', '#0c1723'),
                                         ('#1df0d5', '#8ceade', '#15ad99')):
            with self.subTest(accent=accent):
                stylesheet = build_dark_stylesheet(accent)
                self.assertEqual(rule(stylesheet, 'QPushButton[role="primary"]')['background'], accent)
                self.assertEqual(rule(stylesheet, 'QPushButton[role="icon"]:pressed')['background'], highlight)
                self.assertEqual(rule(stylesheet, 'QMenu::item:selected')['background'], muted)
                self.assertEqual(rule(stylesheet, 'QPushButton[role="icon"]:hover')['background'], accent)
                self.assertNotIn('connectionSecurity', stylesheet)
        self.assertEqual(build_dark_stylesheet(), APP_STYLESHEET)

    def test_accent_does_not_replace_warning_destructive_or_disabled_state_colors(self) -> None:
        """Security feedback remains recognizable independently of ordinary action customization."""
        stylesheet = build_dark_stylesheet('#102030')
        self.assertEqual(rule(stylesheet, 'QPushButton[role="danger"]')['background'], '#be2323')
        self.assertEqual(rule(stylesheet, 'QPushButton[role="danger"]:pressed')['background'], '#961919')
        self.assertEqual(rule(stylesheet, 'QPushButton[role="icon"][packetWarning="true"]:hover')['background'], '#ff8540')
        self.assertEqual(rule(stylesheet, 'QPushButton[role="send"][readyToSend="false"]')['background'], '#555555')
        self.assertEqual(rule(stylesheet, 'QPushButton[role="menuAction"][variant="positive"]:hover')['background'], '#16853f')

    def test_widget_theme_is_local_and_keeps_destructive_button_color(self) -> None:
        """The widget path themes its descendants without modifying another window or the application."""
        other = QWidget()
        other.setParent(self.owner)
        themed = QWidget(self.owner)
        themed.resize(240, 80)
        primary = QPushButton('', themed)
        primary.setProperty('role', 'primary')
        primary.setGeometry(0, 0, 100, 60)
        danger = QPushButton('', themed)
        danger.setProperty('role', 'danger')
        danger.setGeometry(120, 0, 100, 60)
        app_stylesheet = self.app.styleSheet()
        with patch('src.gui.common.theme.dark_theme.register_application_fonts', return_value=True) as fonts:
            apply_dark_theme(themed, '#102030')
        fonts.assert_called_once_with()
        self.assertEqual(themed.styleSheet(), build_dark_stylesheet('#102030'))
        self.assertEqual(other.styleSheet(), '')
        self.assertEqual(self.app.styleSheet(), app_stylesheet)
        self.owner.show()
        themed.show()
        self.app.processEvents()
        self.assertEqual(primary.grab().toImage().pixelColor(20, 20), QColor('#102030'))
        self.assertEqual(danger.grab().toImage().pixelColor(20, 20), QColor('#be2323'))

    def test_application_theme_uses_fusion_and_registers_fonts_once(self) -> None:
        """The application path installs its native style and complete stylesheet."""
        with patch('src.gui.common.theme.dark_theme.register_application_fonts', return_value=True) as fonts, \
                patch.object(self.app, 'setStyle', wraps=self.app.setStyle) as native_style:
            apply_dark_theme(self.app, '#102030')
        fonts.assert_called_once_with()
        # Stylesheets wrap Fusion in a QStyleSheetStyle whose objectName is empty.
        native_style.assert_called_once_with('Fusion')
        self.assertEqual(self.app.styleSheet(), build_dark_stylesheet('#102030'))

    def test_tabbing_draws_a_single_themed_outline_until_focus_leaves(self) -> None:
        """Draw the configured keyboard focus color and keep the outline fitted to the button."""
        accent        = '#102030'
        outline_color = QColor(DOCS_HIGHLIGHT_COLOR if USE_DOCS_HIGHLIGHT else accent)
        with patch('src.gui.common.theme.dark_theme.register_application_fonts'):
            apply_dark_theme(self.app)
            apply_dark_theme(self.app, accent)

        self.owner.resize(240, 120)
        first  = QPushButton('', self.owner)
        second = QPushButton('', self.owner)
        first.setGeometry(10, 10, 80, 40)
        second.setGeometry(110, 10, 80, 40)
        self.owner.show()
        self.owner.activateWindow()
        self.assertTrue(QTest.qWaitForWindowActive(self.owner))

        QTest.mouseClick(first, Qt.MouseButton.LeftButton)
        self.assertTrue(first.hasFocus())
        self.assertIsNone(first.findChild(QWidget, 'keyboardFocusOutline'))

        QTest.keyClick(first, Qt.Key.Key_Tab)
        self.assertTrue(second.hasFocus())
        outlines = second.findChildren(QWidget, 'keyboardFocusOutline')
        self.assertEqual(len(outlines), 1)
        outline = outlines[0]
        self.assertEqual(outline.property('outlineColor'), outline_color)
        self.assertEqual(outline.geometry(), second.rect())

        second.resize(90, 50)
        self.assertEqual(outline.geometry(), second.rect())
        image = second.grab().toImage()
        self.assertIn(outline_color, [image.pixelColor(x, 1) for x in range(image.width())])

        QTest.mouseClick(first, Qt.MouseButton.LeftButton)
        self.assertTrue(first.hasFocus())
        self.assertFalse(outline.isVisible())
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertIsNone(second.findChild(QWidget, 'keyboardFocusOutline'))


if __name__ == '__main__':
    unittest.main()
