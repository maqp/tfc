"""Test settings color selection, scrolling and owned popover dismissal."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QObject, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QScrollArea, QVBoxLayout, QWidget

from src.gui.transmitter.settings.accent_color_selector.accent_color_picker import AccentColorPickerPopover
from src.gui.transmitter.settings.accent_color_selector.accent_color_selector import AccentColorSelector


class TestAccentColorSelector(unittest.TestCase):
    """Keep live color state and picker ownership local to the intended selector."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for scrolling and event delivery."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Build a real scrollable settings surface with another clickable control."""
        self.owner = QWidget()
        self.owner.resize(900, 700)
        self.scroll = QScrollArea(self.owner)
        self.scroll.setWidgetResizable(True)
        QVBoxLayout(self.owner).addWidget(self.scroll)
        self.content = QWidget()
        self.layout = QVBoxLayout(self.content)
        self.selector = AccentColorSelector(self.owner, self.scroll, '#123456')
        self.layout.addWidget(self.selector)
        self.outside = QPushButton('Other setting')
        self.layout.addWidget(self.outside)
        self.layout.addStretch()
        self.content.setMinimumHeight(1400)
        self.scroll.setWidget(self.content)
        self.scroll.verticalScrollBar().valueChanged.connect(self.selector.position_popover)
        self.owner.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Remove event filters and owned surfaces before deleting settings."""
        self.selector.close_popover()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def open_picker(self) -> AccentColorPickerPopover:
        """Use the real button connection to open the picker."""
        self.selector._button.click()
        picker = self.selector._popover
        self.assertIsInstance(picker, AccentColorPickerPopover)
        return picker

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_selection_and_anchored_geometry(self) -> None:
        """The bubble uses its owner's coordinates and the selector's current color."""
        self.assertEqual(self.selector.color(), '#123456')
        self.assertIsNone(self.selector._popover)
        self.selector.position_popover()
        self.selector.close_popover()
        picker = self.open_picker()
        self.assertIs(picker.parentWidget(), self.owner)
        self.assertEqual(picker._hex.text(), '123456')
        self.assertTrue(picker.isVisible())
        anchor = self.selector._button.mapTo(self.owner, QPoint(0, self.selector._button.height()))
        self.assertEqual(picker.y(), anchor.y())
        self.assertGreaterEqual(picker.x(), 8)
        self.assertLessEqual(picker.x() + picker.width(), self.owner.width() - 8)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_selected_color_survives_toggle_and_reopening(self) -> None:
        """Edits update the intended button and reopening uses its latest value."""
        picker = self.open_picker()
        picker._hex.setText('ABCDEF')
        picker._hex.editingFinished.emit()
        self.assertEqual(self.selector.color(), '#abcdef')
        self.assertEqual(self.selector._button.text(), '#abcdef')
        self.selector._button.click()
        self.assertIsNone(self.selector._popover)
        self.assertEqual(self.selector._filtered_widgets, [])
        reopened = self.open_picker()
        self.assertIsNot(reopened, picker)
        self.assertEqual(reopened._hex.text(), 'abcdef')
        self.selector._clear_popover(picker)
        self.assertIs(self.selector._popover, reopened)
        self.assertTrue(self.selector._filtered_widgets)

    def test_picker_edits_do_not_change_another_selector(self) -> None:
        """Multiple settings surfaces keep their button/color bindings independent."""
        other = AccentColorSelector(self.owner, self.scroll, '#445566')
        self.layout.insertWidget(1, other)
        picker = self.open_picker()
        picker._hex.setText('ABCDEF')
        picker._hex.editingFinished.emit()
        self.assertEqual(self.selector.color(), '#abcdef')
        self.assertEqual(other.color(), '#445566')
        self.assertIsNone(other._popover)

    def test_clicks_inside_picker_or_selector_stay_open_and_outside_click_dismisses(self) -> None:
        """An unrelated settings control closes the bubble; its own editors remain usable."""
        picker = self.open_picker()
        self.assertFalse(self.selector._should_close_popover(picker))
        self.assertFalse(self.selector._should_close_popover(picker._red))
        self.assertFalse(self.selector._should_close_popover(self.selector._button))
        child = QWidget(self.selector._button)
        self.assertFalse(self.selector._should_close_popover(child))
        QTest.mouseClick(picker._red, Qt.MouseButton.LeftButton)
        self.assertIs(self.selector._popover, picker)
        QTest.mouseClick(self.outside, Qt.MouseButton.LeftButton)
        self.assertIsNone(self.selector._popover)
        self.assertEqual(self.selector._filtered_widgets, [])
        self.assertFalse(self.selector._should_close_popover(self.outside))

    def test_unrelated_events_do_not_close_the_picker(self) -> None:
        """Non-click events and non-widget sources cannot dismiss an owned picker."""
        picker = self.open_picker()
        self.selector.eventFilter(self.outside, QEvent(QEvent.Type.Enter))
        self.selector.eventFilter(QObject(), QEvent(QEvent.Type.MouseButtonPress))
        self.assertIs(self.selector._popover, picker)

    def test_scrolling_hides_offscreen_anchor_and_restores_the_same_picker(self) -> None:
        """Scrolling cannot leave a visible picker attached to an invisible settings row."""
        picker = self.open_picker()
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())
        self.assertTrue(picker.isHidden())
        self.assertIs(self.selector._popover, picker)
        bar.setValue(0)
        self.assertTrue(picker.isVisible())
        self.assertIs(self.selector._popover, picker)

    def test_opening_low_row_scrolls_enough_to_show_picker_without_exceeding_scroll_limit(self) -> None:
        """A picker near the viewport bottom moves the settings scroll position forward."""
        self.layout.insertSpacing(0, 1050)
        self.app.processEvents()
        self.scroll.ensureWidgetVisible(self.selector._button)
        before = self.scroll.verticalScrollBar().value()
        picker = self.open_picker()
        after = self.scroll.verticalScrollBar().value()
        self.assertGreater(after, before)
        self.assertLessEqual(after, self.scroll.verticalScrollBar().maximum())
        self.assertTrue(picker.isVisible())
        self.assertLessEqual(picker.y() + picker.height(), self.owner.height())
