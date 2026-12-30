"""Test synchronized color editors and real graphical color selection."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.settings.accent_color_selector.accent_color_picker import AccentColorPickerPopover, HuePicker, SaturationValuePicker


class TestAccentColorPicker(unittest.TestCase):
    """Keep color state synchronized without implicit or duplicated change notifications."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for input and painting."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a real picker owned by a window."""
        self.owner = QWidget()
        self.picker = AccentColorPickerPopover(self.owner, '#123456')

    def tearDown(self) -> None:
        """Release the picker and its owned editors."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def assert_color(self, expected: str) -> None:
        """Check that the RGB, hex, and visual pickers show the same color."""
        color = QColor(expected)
        self.assertEqual(self.picker._color.name(), expected)
        self.assertEqual(self.picker._hex.text(), expected[1:])
        self.assertEqual([field.text() for field in (self.picker._red, self.picker._green, self.picker._blue)],
                         [str(color.red()), str(color.green()), str(color.blue())])
        self.assertEqual(self.picker._sv_picker.color().name(), expected)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_controls_and_invalid_initial_color_are_synchronized(self) -> None:
        """Invalid saved input falls back to a valid accent before any user edits."""
        self.assert_color('#123456')
        invalid = AccentColorPickerPopover(self.owner, 'invalid')
        self.assertEqual(invalid._color.name(), ACCENT)
        self.assertEqual(invalid._hex.text(), ACCENT[1:])
        self.assertEqual(self.picker._hex.maxLength(), 6)
        self.assertEqual(self.picker._red.maxLength(), 3)
        self.picker._red.selectAll()
        QTest.keyClicks(self.picker._red, 'invalid')
        self.assertEqual(self.picker._red.text(), '18')

    def test_painted_sv_square_and_hue_strip_show_their_actual_color_axes(self) -> None:
        """Graphical selection regions reflect the selected hue and complete hue cycle."""
        sv = SaturationValuePicker('#ff0000')
        hue = HuePicker('#00ff00')
        self.addCleanup(sv.deleteLater)
        self.addCleanup(hue.deleteLater)
        sv_image, hue_image = sv.grab().toImage(), hue.grab().toImage()
        upper = sv_image.pixelColor(160, 10)
        lower = sv_image.pixelColor(160, 165)
        self.assertGreater(upper.red(), 220)
        self.assertLess(upper.green(), 40)
        self.assertLess(lower.red(), 30)
        blue = hue_image.pixelColor(11, 60)
        self.assertGreater(blue.blue(), 240)
        self.assertLess(blue.red(), 20)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_hex_and_rgb_edits_emit_once_and_repeating_an_edit_emits_nothing(self) -> None:
        """All text editors converge on one value without feeding changes back into themselves."""
        changed = QSignalSpy(self.picker.colorChanged)
        self.picker._hex.setText('ABCDEF')
        self.picker._hex.editingFinished.emit()
        self.assert_color('#abcdef')
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), ['#abcdef'])
        self.picker._hex.editingFinished.emit()
        self.assertEqual(changed.count(), 1)
        self.picker._hex.setText('ab')
        self.picker._hex.editingFinished.emit()
        self.assert_color('#abcdef')
        self.assertEqual(changed.count(), 1)
        for field, text in ((self.picker._red, '999'), (self.picker._green, ''), (self.picker._blue, '17')):
            field.setText(text)
        self.picker._blue.editingFinished.emit()
        self.assert_color('#ff0011')
        self.assertEqual(changed.count(), 2)
        self.picker._red.editingFinished.emit()
        self.assertEqual(changed.count(), 2)

    def test_hue_and_sv_changes_update_all_editors_once_and_silent_updates_emit_nothing(self) -> None:
        """Visual selection sends the resulting color rather than stale RGB/hex fields."""
        changed = QSignalSpy(self.picker.colorChanged)
        self.picker._sv_picker.set_color(QColor('#ff0000'))
        self.assert_color('#ff0000')
        self.assertEqual(changed.count(), 1)
        self.picker._hue_picker.set_hue(1 / 3)
        self.assert_color('#00ff00')
        self.assertEqual(changed.count(), 2)
        self.picker._hue_picker.set_hue(1)
        self.assert_color('#ff0000')
        self.assertEqual(changed.count(), 3)
        self.picker._hue_picker.set_hue(1)
        self.assertEqual(changed.count(), 3)
        self.picker._set_color(QColor('#123456'), emit=False)
        self.assert_color('#123456')
        self.assertEqual(changed.count(), 3)

    def test_gray_colors_retain_hue_and_hue_updates_clamp_without_duplicate_emission(self) -> None:
        """Achromatic colors leave the hue selector at its last meaningful hue."""
        hue = HuePicker('#123456')
        self.addCleanup(hue.deleteLater)
        hue.set_hue(0.4, emit=False)
        changed = QSignalSpy(hue.hueChanged)
        hue.set_color(QColor('#888888'))
        hue.set_hue(0.4)
        self.assertEqual(changed.count(), 0)
        hue.set_hue(2)
        self.assertEqual(changed.at(0), [1.0])
        self.assertEqual(changed.count(), 1)
        hue.set_hue(2)
        self.assertEqual(changed.count(), 1)
        hue.set_hue(-1, emit=False)
        hue.set_hue(0.0)
        self.assertEqual(changed.count(), 1)
        self.picker._sv_picker.set_color(QColor('#888888'), emit=False)
        self.assertEqual(self.picker._sv_picker.color().name(), '#888888')
        self.picker._sv_picker.set_hue(-1)
        self.assertEqual(self.picker._sv_picker.color().name(), '#888888')

    def test_mouse_selection_and_drag_preserve_coordinates_and_suppress_unchanged_sv(self) -> None:
        """Pointer positions select real HSV values, including clamped SV edges."""
        sv, hue = SaturationValuePicker('#123456'), HuePicker('#123456')
        self.addCleanup(sv.deleteLater)
        self.addCleanup(hue.deleteLater)
        sv.set_hue(0)
        changes = QSignalSpy(sv.colorChanged)
        QTest.mousePress(sv, Qt.MouseButton.LeftButton, pos=QPoint(179, 90))
        self.assertEqual(changes.count(), 1)
        self.assertLess(sv.color().red(), 130)
        self.assertEqual(sv.color().green(), 0)
        QTest.mousePress(sv, Qt.MouseButton.LeftButton, pos=QPoint(179, 90))
        self.assertEqual(changes.count(), 1)
        QTest.mouseMove(sv, QPoint(90, 40))
        self.assertEqual(changes.count(), 2)
        QTest.mouseRelease(sv, Qt.MouseButton.LeftButton, pos=QPoint(90, 40))
        hue_changes = QSignalSpy(hue.hueChanged)
        QTest.mousePress(hue, Qt.MouseButton.LeftButton, pos=QPoint(11, 60))
        self.assertEqual(hue_changes.count(), 1)
        self.assertAlmostEqual(hue_changes.at(0)[0], 1 - 60 / 179)
        QTest.mouseMove(hue, QPoint(11, 90))
        self.assertEqual(hue_changes.count(), 2)
        self.assertAlmostEqual(hue_changes.at(1)[0], 1 - 90 / 179)
        QTest.mouseRelease(hue, Qt.MouseButton.LeftButton, pos=QPoint(11, 90))

    def test_close_notifies_owner_once_without_changing_color(self) -> None:
        """Closing the picker releases ownership without applying a second color change."""
        closed, changed = QSignalSpy(self.picker.closed), QSignalSpy(self.picker.colorChanged)
        self.picker.close()
        self.assertEqual(closed.count(), 1)
        self.assertEqual(changed.count(), 0)
