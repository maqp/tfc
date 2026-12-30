"""Test shared page chrome, logo presentation, and header callback identity.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QColor, QHelpEvent, QImage
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLayout, QLayoutItem, QWidget

from src.gui.common.widgets.chrome import ClickableLabel, logo_label, Page, PageHeader, Panel, ProgramTitleHeader, row, show_clipped_title_tooltip, truncate_name


class TestChrome(unittest.TestCase):
    """Use real widgets with deterministic image fixtures and callback boundaries."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one QApplication alive for the header widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own test widgets and create a non-square logo fixture."""
        self.owner = QWidget()
        self.addCleanup(self.cleanup_widgets)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.logo_path = Path(directory.name) / 'logo.png'
        image = QImage(8, 4, QImage.Format.Format_ARGB32)
        image.fill(QColor('#aa0000'))
        self.assertTrue(image.save(str(self.logo_path)))

    def cleanup_widgets(self) -> None:
        """Delete owned surfaces and flush deferred widget destruction."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_logo_preserves_aspect_ratio_and_original_color(self) -> None:
        """Fit a logo into a centered square without stretching its content."""
        with patch('src.gui.common.widgets.chrome.TFC_LOGO_PATH', self.logo_path):
            label = logo_label(32)
        label.setParent(self.owner)
        self.assertNotIsInstance(label, ClickableLabel)
        self.assertEqual(label.size().toTuple(), (32, 32))
        self.assertEqual(label.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertEqual(label.pixmap().size().toTuple(), (32, 16))
        self.assertEqual(label.pixmap().toImage().pixelColor(16, 8), QColor('#aa0000'))

    def test_clickable_tinted_logo_keeps_other_logo_unchanged(self) -> None:
        """Independent headers must not share a modified source pixmap."""
        with patch('src.gui.common.widgets.chrome.TFC_LOGO_PATH', self.logo_path):
            first = logo_label(32)
            second = logo_label(32, clickable=True, tint_color='#123456')
        first.setParent(self.owner)
        second.setParent(self.owner)
        self.assertIsInstance(second, ClickableLabel)
        self.assertEqual(second.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        self.assertEqual(second.pixmap().toImage().pixelColor(16, 8), QColor('#123456'))
        self.assertEqual(first.pixmap().toImage().pixelColor(16, 8), QColor('#aa0000'))

    def test_missing_logo_keeps_header_geometry_without_an_image(self) -> None:
        """An unavailable logo asset must not prevent the header from being constructed."""
        with patch('src.gui.common.widgets.chrome.TFC_LOGO_PATH', self.logo_path.with_name('missing.png')):
            label = logo_label(28)
        label.setParent(self.owner)
        self.assertEqual(label.size().toTuple(), (28, 28))
        self.assertTrue(label.pixmap().isNull())

    def test_panel_and_page_use_shared_style_and_spacing(self) -> None:
        """Apply the project's framed-panel role and page layout dimensions."""
        panel = Panel()
        panel.setParent(self.owner)
        page = Page()
        page.setParent(self.owner)
        self.assertEqual(panel.property('role'), 'panel')
        layout = cast(QLayout, page.layout())
        self.assertEqual(layout.getContentsMargins(), (32, 28, 32, 28))
        self.assertEqual(layout.spacing(), 18)

    def test_page_header_shows_only_supplied_title_and_subtitle(self) -> None:
        """Omit the subtitle row entirely when the caller supplies no subtitle."""
        for subtitle in ('', 'Verify the displayed fingerprint.'):
            with self.subTest(subtitle=subtitle):
                header = PageHeader('Contact keys', subtitle)
                header.setParent(self.owner)
                labels = header.findChildren(QLabel)
                self.assertEqual(labels[0].text(), 'Contact keys')
                self.assertEqual(labels[0].objectName(), 'pageTitle')
                layout = cast(QLayout, header.layout())
                self.assertEqual(layout.spacing(), 4)
                self.assertEqual(layout.getContentsMargins(), (0, 0, 0, 0))
                self.assertEqual(len(labels), 2 if subtitle else 1)
                if subtitle:
                    self.assertEqual(labels[1].text(), subtitle)
                    self.assertEqual(labels[1].objectName(), 'pageSubtitle')
                    self.assertTrue(labels[1].wordWrap())

    def test_row_preserves_supplied_widget_order_and_ownership(self) -> None:
        """Actions must not appear under another row's caption or in reversed order."""
        first = QLabel('Alice')
        second = QLabel('Bob')
        container = row(first, second)
        container.setParent(self.owner)
        layout = cast(QLayout, container.layout())
        self.assertEqual(layout.getContentsMargins(), (0, 0, 0, 0))
        self.assertEqual(layout.spacing(), 10)
        self.assertIs(cast(QLayoutItem, layout.itemAt(0)).widget(), first)
        self.assertIs(cast(QLayoutItem, layout.itemAt(1)).widget(), second)
        self.assertIs(first.parentWidget(), container)
        self.assertIs(second.parentWidget(), container)
        empty = row()
        empty.setParent(self.owner)
        self.assertEqual(cast(QLayout, empty.layout()).count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_clickable_label_emits_only_on_left_release(self) -> None:
        """A press alone or a right-button click must not invoke the label action."""
        label = ClickableLabel('About')
        label.setParent(self.owner)
        clicked = QSignalSpy(label.clicked)
        QTest.mousePress(label, Qt.MouseButton.LeftButton)
        self.assertEqual(clicked.count(), 0)
        QTest.mouseRelease(label, Qt.MouseButton.LeftButton)
        self.assertEqual(clicked.count(), 1)
        QTest.mouseClick(label, Qt.MouseButton.RightButton)
        self.assertEqual(clicked.count(), 1)

    def test_title_tooltip_ignores_other_events_and_titles_that_fit(self) -> None:
        """Leave ordinary events and unclipped titles to Qt's default handling."""
        label = QLabel('Alice', self.owner)
        label.setFixedWidth(label.fontMetrics().horizontalAdvance(label.text()))
        events = (QEvent(QEvent.Type.Enter),
                  QEvent(QEvent.Type.ToolTip),
                  QHelpEvent(QEvent.Type.ToolTip, QPoint(1, 2), QPoint(11, 12)))
        with patch('src.gui.common.widgets.chrome.QToolTip.showText') as show:
            for event in events:
                with self.subTest(event=event):
                    event.ignore()
                    self.assertFalse(show_clipped_title_tooltip(label, event))
                    self.assertFalse(event.isAccepted())
            show.assert_not_called()

    def test_truncate_name_preserves_names_up_to_fifty_characters(self) -> None:
        """Add an ellipsis only when a name exceeds the display limit."""
        for name, expected in (('', ''), ('A' * 49, 'A' * 49), ('A' * 50, 'A' * 50),
                               ('A' * 51, 'A' * 50 + '…')):
            with self.subTest(name=name):
                self.assertEqual(truncate_name(name), expected)

    def test_truncated_title_tooltip_shows_full_name_even_when_label_fits(self) -> None:
        """Restore a truncated nickname without substituting unrelated tooltip text."""
        full_title = 'A' * 50 + '<Bob & Carol>'
        label = QLabel(truncate_name(full_title), self.owner)
        label.setFixedWidth(label.fontMetrics().horizontalAdvance(label.text()) + 20)
        event = QHelpEvent(QEvent.Type.ToolTip, QPoint(1, 2), QPoint(11, 12))
        for tooltip, expected in ((full_title, True), ('Unrelated tooltip ' * 4, False)):
            with self.subTest(tooltip=tooltip):
                label.setToolTip(tooltip)
                event.ignore()
                with patch('src.gui.common.widgets.chrome.QToolTip.showText') as show:
                    self.assertEqual(show_clipped_title_tooltip(label, event), expected)
                if expected:
                    show.assert_called_once_with(QPoint(11, 12),
                                                 '<qt><pre>' + 'A' * 50 + '\n&lt;Bob &amp; Carol&gt;</pre></qt>',
                                                 label)
                else:
                    show.assert_not_called()
                self.assertEqual(event.isAccepted(), expected)

    def test_clipped_title_tooltip_preserves_escaped_text_and_wraps_long_names(self) -> None:
        """Escape nickname markup and retain spaces and characters while wrapping at 50 columns."""
        cases = (('Alice & Bob <admin> "keys"', 'Alice &amp; Bob &lt;admin&gt; &quot;keys&quot;'),
                 ('A' * 51, 'A' * 50 + '\nA'),
                 ('Alice ' * 9, 'Alice ' * 8 + '\nAlice '))
        for title, expected in cases:
            with self.subTest(title=title):
                label = QLabel(title, self.owner)
                label.setMargin(5)
                label.setFixedWidth(label.fontMetrics().horizontalAdvance(title) + 9)
                event = QHelpEvent(QEvent.Type.ToolTip, QPoint(1, 2), QPoint(11, 12))
                event.ignore()
                with patch('src.gui.common.widgets.chrome.QToolTip.showText') as show:
                    self.assertTrue(show_clipped_title_tooltip(label, event))
                show.assert_called_once_with(QPoint(11, 12), f'<qt><pre>{expected}</pre></qt>', label)
                self.assertTrue(event.isAccepted())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_header_logo_and_title_invoke_only_their_own_about_callback(self) -> None:
        """Source's About controls must not invoke the Receiver's About action."""
        source_about = Mock()
        receiver_about = Mock()
        source = ProgramTitleHeader('Source', source_about, logo_size=36, tooltip='About Source')
        receiver = ProgramTitleHeader('Destination', receiver_about)
        source.setParent(self.owner)
        receiver.setParent(self.owner)
        source_about.assert_not_called()
        receiver_about.assert_not_called()
        self.assertEqual(source.logo_label.size().toTuple(), (36, 36))
        self.assertEqual(source.title_label.text(), 'Source')
        self.assertEqual(source.title_label.objectName(), 'pageTitle')
        self.assertEqual(source.title_label.property('role'), 'programTitle')
        for label in (source.logo_label, source.title_label):
            self.assertEqual(label.toolTip(), 'About Source')
            source_about.reset_mock()
            QTest.mouseClick(label, Qt.MouseButton.LeftButton)
            source_about.assert_called_once_with()
            receiver_about.assert_not_called()
        QTest.mouseClick(receiver.title_label, Qt.MouseButton.LeftButton)
        receiver_about.assert_called_once_with()
        source_about.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
