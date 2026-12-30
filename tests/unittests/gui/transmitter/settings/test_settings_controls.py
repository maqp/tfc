"""Test settings controls' painted state, full hit area and live contrast preview."""

import os
import unittest

from typing import cast, ClassVar

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, Qt
from PySide6.QtGui import QColor, QWheelEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.common.statics import FileReceptionMode
from src.gui.common.theme.colors import BUTTON_CANVAS, BUTTON_CARD, grayscale_contrast_color, TEXT_CAUTION, WHITE
from src.gui.transmitter.settings.settings_controls import (
    AccessControlInfoPopover,
    file_reception_combo,
    MessageTextContrastSlider,
    SettingsToggleSwitch,
)
from src.gui.transmitter.statics import MESSAGE_TEXT_BACKGROUND_GRAY


class TestSettingsControls(unittest.TestCase):
    """Keep visible preferences consistent with real mouse and keyboard interaction."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real input and widget painting."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own independently editable settings controls."""
        self.owner = QWidget()
        self.switch = SettingsToggleSwitch('#123456')
        self.switch.setParent(self.owner)
        self.contrast = MessageTextContrastSlider(0, 50, 20)
        self.contrast.setParent(self.owner)
        self.contrast.move(0, 60)
        self.owner.resize(300, 160)
        self.owner.show()
        self.switch.show()
        self.contrast.show()

    def tearDown(self) -> None:
        """Release painted widgets before the next test's application events."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_file_reception_combo_shows_and_selects_each_policy(self) -> None:
        """Match every file reception label to its stored mode and select the requested mode."""
        choices = [('Accept automatically', int(FileReceptionMode.ACCEPT_AUTOMATICALLY)),
                   ('Accept manually',      int(FileReceptionMode.ACCEPT_MANUALLY)),
                   ('Reject automatically', int(FileReceptionMode.REJECT_AUTOMATICALLY))]
        for mode in FileReceptionMode:
            with self.subTest(mode=mode):
                control = file_reception_combo(mode)
                control.setParent(self.owner)
                self.assertEqual([(control.itemText(index), control.itemData(index)) for index in range(control.count())],
                                 choices)
                self.assertEqual(control.currentData(), int(mode))

    def test_toggle_paint_distinguishes_checked_state_and_accent_without_changing_the_value(self) -> None:
        """The track and knob visibly distinguish Off and On, including a later accent update."""
        self.assertEqual(self.switch.size(), self.switch.sizeHint())
        self.assertEqual(self.switch.sizeHint().width(), 54)
        self.assertEqual(self.switch.sizeHint().height(), 28)
        self.assertFalse(self.switch.isChecked())
        for checked, accent, track_color, knob_color, knob_x in (
                (False, '#123456', BUTTON_CARD, BUTTON_CANVAS, 14),
                (True, '#123456', '#123456', WHITE, 40),
                (True, '#abcdef', '#abcdef', WHITE, 40)):
            with self.subTest(checked=checked, accent=accent):
                self.switch.setChecked(checked)
                changed = QSignalSpy(self.switch.toggled)
                self.switch.set_accent_color(accent)
                image = self.switch.grab().toImage()
                scale = image.devicePixelRatio()
                self.assertEqual(image.pixelColor(round(27 * scale), round(14 * scale)), QColor(track_color))
                self.assertEqual(image.pixelColor(round(knob_x * scale), round(14 * scale)), QColor(knob_color))
                self.assertEqual(self.switch.isChecked(), checked)
                self.assertEqual(changed.count(), 0)

    def test_initial_contrast_preview_uses_the_actual_bounded_slider_value(self) -> None:
        """Preview text and color start from the slider's value, including a caller's out-of-range value."""
        self.assertEqual(self.contrast.value(), 20)
        self.assertEqual(self.contrast._value_label.text(), '20')
        self.assertIn(grayscale_contrast_color(20, MESSAGE_TEXT_BACKGROUND_GRAY),
                      self.contrast._value_label.styleSheet())
        bounded = MessageTextContrastSlider(0, 50, 100)
        bounded.setParent(self.owner)
        self.assertEqual(bounded.value(), 50)
        self.assertEqual(bounded._value_label.text(), '50')
        self.assertIn(grayscale_contrast_color(50, MESSAGE_TEXT_BACKGROUND_GRAY), bounded._value_label.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_access_control_help_wraps_the_risk_and_dismisses_on_click(self) -> None:
        """Fit the risk description inside Settings and close it without confirming anything."""
        description = 'Anyone with physical access can send files when the password requirement is off.'
        popover     = AccessControlInfoPopover(self.owner, 'Send file', description, TEXT_CAUTION)
        popover.show()

        title, message = popover.findChildren(QLabel)
        self.assertEqual(title.text(), 'Send file')
        self.assertEqual(message.text(), description)
        self.assertTrue(message.wordWrap())
        self.assertIn(TEXT_CAUTION, message.styleSheet())
        self.assertEqual(popover.width(), self.owner.width() - 16)
        self.assertTrue(popover.isVisible())

        finished = QSignalSpy(popover.finished)
        accepted = QSignalSpy(popover.accepted)
        rejected = QSignalSpy(popover.rejected)
        QTest.mousePress(popover, Qt.MouseButton.LeftButton)
        self.assertFalse(popover.isVisible())
        self.assertEqual(finished.count(), 1)
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(rejected.count(), 0)

    def test_entire_toggle_track_is_clickable_and_disabled_switch_cannot_change(self) -> None:
        """Both edges of the custom switch act on its own preference, once per click."""
        changed = QSignalSpy(self.switch.toggled)
        self.assertTrue(self.switch.hitButton(QPoint(1, 14)))
        self.assertTrue(self.switch.hitButton(QPoint(52, 14)))
        self.assertFalse(self.switch.hitButton(QPoint(-1, 14)))
        QTest.mouseClick(self.switch, Qt.MouseButton.LeftButton, pos=QPoint(1, 14))
        self.assertTrue(self.switch.isChecked())
        self.assertEqual(changed.at(0), [True])
        QTest.mouseClick(self.switch, Qt.MouseButton.LeftButton, pos=QPoint(52, 14))
        self.assertFalse(self.switch.isChecked())
        self.assertEqual(changed.at(1), [False])
        self.switch.setEnabled(False)
        QTest.mouseClick(self.switch, Qt.MouseButton.LeftButton, pos=QPoint(27, 14))
        self.assertFalse(self.switch.isChecked())
        self.assertEqual(changed.count(), 2)

    def test_keyboard_toggle_does_not_change_a_second_switch(self) -> None:
        """Keyboard edits affect only the focused preference and preserve another control's state."""
        other = SettingsToggleSwitch('#abcdef')
        other.setParent(self.owner)
        other.setChecked(True)
        other_changed = QSignalSpy(other.toggled)
        changed = QSignalSpy(self.switch.toggled)
        self.switch.setFocus()
        QTest.keyClick(self.switch, Qt.Key.Key_Space)
        self.assertTrue(self.switch.isChecked())
        self.assertEqual(changed.count(), 1)
        self.assertTrue(other.isChecked())
        self.assertEqual(other_changed.count(), 0)

    def test_contrast_keyboard_updates_preview_and_wheel_cannot_edit_the_value(self) -> None:
        """Scrolling the settings page cannot change contrast, while a deliberate keyboard edit updates its sample."""
        slider = self.contrast._slider
        changed = QSignalSpy(slider.valueChanged)
        event = QWheelEvent(QPointF(slider.rect().center()), QPointF(slider.mapToGlobal(slider.rect().center())),
                            QPoint(), QPoint(0, 120), Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                            Qt.ScrollPhase.NoScrollPhase, False)
        QApplication.sendEvent(slider, event)
        self.assertFalse(event.isAccepted())
        self.assertEqual(self.contrast.value(), 20)
        self.assertEqual(changed.count(), 0)
        slider.setFocus()
        QTest.keyClick(slider, Qt.Key.Key_Right)
        self.assertEqual(self.contrast.value(), 21)
        self.assertEqual(changed.count(), 1)
        self.assertEqual(self.contrast._value_label.text(), '21')
        self.assertIn(grayscale_contrast_color(21, MESSAGE_TEXT_BACKGROUND_GRAY),
                      self.contrast._value_label.styleSheet())
