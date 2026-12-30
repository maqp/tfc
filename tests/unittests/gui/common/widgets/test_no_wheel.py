"""Test that scrolling does not silently edit GUI settings controls.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QPoint, QPointF, Qt
from PySide6.QtGui import QWheelEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.widgets.no_wheel import NoWheelComboBox, NoWheelDoubleSpinBox, NoWheelSlider, NoWheelSpinBox


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class TestNoWheelControls(unittest.TestCase):
    """Ignore wheel edits while preserving deliberate keyboard edits."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one GUI application alive for the controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create real controls with values away from their limits."""
        self.owner = QWidget()
        self.addCleanup(self.owner.close)
        self.combo = NoWheelComboBox(self.owner)
        self.combo.addItems(['Hidden', 'Contact list', 'Both'])
        self.combo.setCurrentIndex(1)
        self.spin = NoWheelSpinBox(self.owner)
        self.spin.setRange(0, 10)
        self.spin.setValue(5)
        self.double_spin = NoWheelDoubleSpinBox(self.owner)
        self.double_spin.setRange(0.0, 10.0)
        self.double_spin.setSingleStep(0.25)
        self.double_spin.setValue(1.5)
        self.slider = NoWheelSlider(Qt.Orientation.Horizontal, self.owner)
        self.slider.setRange(0, 100)
        self.slider.setValue(50)

    def test_wheel_input_preserves_all_values_without_change_signals(self) -> None:
        """Neither scroll direction may trigger a setting edit, focused or unfocused."""
        cases = ((self.combo, self.combo.currentIndex, self.combo.currentIndexChanged),
                 (self.spin, self.spin.value, self.spin.valueChanged),
                 (self.double_spin, self.double_spin.value, self.double_spin.valueChanged),
                 (self.slider, self.slider.value, self.slider.valueChanged))
        self.owner.show()
        self.owner.activateWindow()
        self.assertTrue(QTest.qWaitForWindowActive(self.owner))
        for control, current_value, changed in cases:
            original = current_value()
            spy = QSignalSpy(changed)
            for focused in (False, True):
                if focused:
                    control.setFocus()
                else:
                    control.clearFocus()
                self.assertEqual(control.hasFocus(), focused)
                for delta in (-120, 120):
                    with self.subTest(control=type(control).__name__, focused=focused, delta=delta):
                        event = QWheelEvent(QPointF(5, 5), QPointF(control.mapToGlobal(QPoint(5, 5))),
                                            QPoint(), QPoint(0, delta), Qt.MouseButton.NoButton,
                                            Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
                        event.accept()
                        QApplication.sendEvent(control, event)
                        self.assertFalse(event.isAccepted())
                        self.assertEqual(current_value(), original)
                        self.assertEqual(spy.count(), 0)

    def test_keyboard_input_can_still_edit_all_controls(self) -> None:
        """Disabling wheel edits must preserve each control's deliberate key edits."""
        cases = ((self.combo, Qt.Key.Key_Down, self.combo.currentIndex, 2, self.combo.currentIndexChanged),
                 (self.spin, Qt.Key.Key_Up, self.spin.value, 6, self.spin.valueChanged),
                 (self.double_spin, Qt.Key.Key_Up, self.double_spin.value, 1.75, self.double_spin.valueChanged),
                 (self.slider, Qt.Key.Key_Right, self.slider.value, 51, self.slider.valueChanged))
        for control, key, current_value, expected, changed in cases:
            with self.subTest(control=type(control).__name__):
                spy = QSignalSpy(changed)
                QTest.keyClick(control, key)
                self.assertEqual(current_value(), expected)
                self.assertEqual(spy.count(), 1)


if __name__ == '__main__':
    unittest.main()
