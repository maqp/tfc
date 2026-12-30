#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

import unittest

from typing import cast, ClassVar, Optional as O
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import (
    QApplication, QLineEdit, QPlainTextEdit, QPushButton, QStyle, QStyleOptionSlider, QTextEdit,
    QToolTip, QVBoxLayout, QWidget,
)

from src.common.statics import TFCSettingKey
from src.gui.common.theme.colors import BUTTON_CANVAS, contrast_color, hex_to_rgb
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.on_screen_keyboard import OnScreenKeyboard


class TestOnScreenKeyboard(unittest.TestCase):
    """Exercise keyboard controls, editable field boundaries, and window visibility."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real key events and focused widgets."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show an editable field in the keyboard's owning window."""
        self.window = QWidget()
        self.field  = QLineEdit(self.window)
        layout = QVBoxLayout(self.window)
        layout.addWidget(self.field)
        self.keyboard = OnScreenKeyboard(self.window)
        self.window.show()
        self.window.activateWindow()
        self.field.setFocus()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete the keyboard together with its owner and drain deferred events."""
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def button(self, text: str) -> QPushButton:
        """Return the real keyboard button with the requested visible label."""
        for button in self.keyboard.findChildren(QPushButton):
            if button.text() == text:
                return button
        self.fail(f'No keyboard button labelled {text!r}')

    def key_order(self) -> list[QPushButton]:
        """Read character buttons in their displayed grid order."""
        grid    = self.keyboard._key_grid
        columns = grid.columnCount()
        buttons = []
        for index in range(grid.count()):
            row, column = divmod(index, columns)
            item        = grid.itemAtPosition(row, column)
            assert item is not None
            buttons.append(cast(QPushButton, item.widget()))
        return buttons

    def keyboard_with_saved_settings(self) -> tuple[OnScreenKeyboard, Mock]:
        """Open a keyboard with known saved settings and a mock backend for writes."""
        backend = Mock(spec=TransmitterBackend)
        backend.settings = Mock(osk_randomize=False, osk_animate=True)
        backend.settings.get_setting_value.side_effect = {
            TFCSettingKey.OSK_SHADE_OSK       : 36,
            TFCSettingKey.OSK_SHADE_KEYS      : 60,
            TFCSettingKey.OSK_SHADE_CURSOR    : 28,
            TFCSettingKey.OSK_CONTRAST_KEYS   : 9,
            TFCSettingKey.OSK_CONTRAST_CURSOR : 19,
            TFCSettingKey.OSK_FONT_SIZE       : 20,
            TFCSettingKey.OSK_ANIMATE         : True,
        }.__getitem__
        keyboard = OnScreenKeyboard(self.window, backend)
        keyboard.show()
        return keyboard, backend

    def test_character_shift_and_control_keys_type_into_focused_field(self) -> None:
        """Type literal punctuation and shifted letters without changing focus."""
        self.assertIs(self.app.focusWidget(), self.field)
        self.button('a').click()
        self.button('Shift').click()
        self.assertEqual(self.button('A').text(), 'A')
        self.button('A').click()
        self.button('&&').click()
        self.button('Space').click()
        self.assertEqual(self.field.text(), 'aA& ')
        self.button('Backspace').click()
        self.assertEqual(self.field.text(), 'aA&')
        self.button('Shift').click()
        self.button('a').click()
        self.assertEqual(self.field.text(), 'aA&a')
        submitted = QSignalSpy(self.field.returnPressed)
        self.button('Enter').click()
        self.assertEqual(submitted.count(), 1)
        self.assertIs(self.app.focusWidget(), self.field)
        for button in self.keyboard.findChildren(QPushButton):
            self.assertEqual(button.focusPolicy(), Qt.FocusPolicy.NoFocus)

    def test_all_characters_are_present_with_literal_ampersand(self) -> None:
        """Expose every supported character once and preserve the original key order."""
        expected_rows = ('~!@#$%^&*()_+{',
                         '`1234567890-=}',
                         'qwertyuiop[]\\|',
                         'asdfghjkl;:\'"€',
                         'zxcvbnm,.<>/?£')

        grid = self.keyboard._key_grid
        self.assertEqual(grid.rowCount(), len(expected_rows))
        self.assertEqual(grid.columnCount(), 14)

        expected = [character.replace('&', '&&') for character in ''.join(expected_rows)]
        labels   = [button.text() for button in self.key_order()]
        self.assertEqual(labels, expected)
        self.assertTrue(self.keyboard.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating))
        self.assertTrue(self.keyboard.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus)

    def test_randomization_runs_after_character_and_control_presses_and_restores_order(self) -> None:
        """Shuffle a copy of the keys on each press and restore the original order when disabled."""
        original = self.key_order()
        with patch('src.gui.transmitter.main_window.on_screen_keyboard.SystemRandom') as random:
            random.return_value.shuffle.side_effect = lambda buttons: buttons.reverse()
            self.keyboard._randomize.setChecked(True)
            self.assertEqual(self.key_order(), list(reversed(original)))
            self.button('a').click()
            self.assertEqual(random.return_value.shuffle.call_count, 2)
            self.button('Space').click()
            self.assertEqual(random.return_value.shuffle.call_count, 3)
            self.assertEqual(self.field.text(), 'a ')
            self.keyboard._randomize.setChecked(False)
            self.assertEqual(self.key_order(), original)
            self.assertEqual(self.keyboard._character_buttons, original)

    def test_sliders_and_animation_toggle_change_every_key_style(self) -> None:
        """Apply selected contrast and font size consistently to characters and controls."""
        self.keyboard._background.setValue(hex_to_rgb(BUTTON_CANVAS)[0])
        self.keyboard._contrast.setValue(25)
        self.keyboard._font_size.setValue(24)
        normal = contrast_color(25, BUTTON_CANVAS)
        for button in self.keyboard.findChildren(QPushButton):
            self.assertIn(f'color: {normal}', button.styleSheet())
            self.assertIn('24pt', button.styleSheet())
            self.assertIn('QPushButton:hover', button.styleSheet())
            self.assertGreaterEqual(button.minimumHeight(), 40)
        self.keyboard._animate.setChecked(False)
        for button in self.keyboard.findChildren(QPushButton):
            self.assertIn(f'background: {BUTTON_CANVAS}; color: {normal}', button.styleSheet())
        self.keyboard._animate.setChecked(True)
        self.assertNotIn(f'background: {BUTTON_CANVAS}', self.button('a').styleSheet())

    def test_animated_keys_use_darker_feedback_on_bright_backgrounds(self) -> None:
        """Keep hover and press feedback visible even on nearly white keys."""
        self.keyboard._background.setValue(250)
        style = self.button('a').styleSheet()
        self.assertIn('background-color: #fafafa', style)
        self.assertIn('QPushButton:hover { background: #e6e6e6;', style)
        self.assertIn('QPushButton:pressed { background: #dcdcdc;', style)

    def test_clicking_the_slider_groove_previews_a_setting_without_a_backend(self) -> None:
        """Keep a local shade change after the groove click releases without a backend."""
        self.keyboard.show()
        slider   = self.keyboard._background
        previous = slider.value()
        released = QSignalSpy(slider.sliderReleased)

        QTest.mouseClick(slider, Qt.MouseButton.LeftButton, pos=slider.rect().center())
        self.assertGreater(slider.value(), previous)
        self.assertEqual(released.count(), 1)

    def test_slider_saves_only_a_changed_value_and_only_after_release(self) -> None:
        """Preview while dragging and save the final shade once when the handle is released."""
        keyboard, backend = self.keyboard_with_saved_settings()
        slider = keyboard._background
        option = QStyleOptionSlider()
        slider.initStyleOption(option)
        style = slider.style()
        handle = style.subControlRect(QStyle.ComplexControl.CC_Slider, option,
                                      QStyle.SubControl.SC_SliderHandle, slider).center()
        target = slider.rect().center()

        self.assertEqual(slider.value(), 60)
        QTest.mouseClick(slider, Qt.MouseButton.LeftButton, pos=handle)
        backend.change_system_setting.assert_not_called()

        QTest.mousePress(slider, Qt.MouseButton.LeftButton, pos=handle)
        self.assertTrue(slider.isSliderDown())
        QTest.mouseMove(slider, target)
        preview = slider.value()
        self.assertGreater(preview, 60)
        backend.change_system_setting.assert_not_called()
        QTest.mouseRelease(slider, Qt.MouseButton.LeftButton, pos=target)
        backend.change_system_setting.assert_called_once_with(TFCSettingKey.OSK_SHADE_KEYS, str(preview))
        self.assertEqual(slider.value(), preview)

    def test_failed_saves_restore_the_slider_and_animation_toggle(self) -> None:
        """Restore each control's last saved value and display the write error beside it."""
        keyboard, backend = self.keyboard_with_saved_settings()
        backend.change_system_setting.side_effect = OSError('Disk full')
        slider = keyboard._background
        toggle = keyboard._animate
        point  = slider.rect().center()

        with patch.object(QToolTip, 'showText') as tooltip:
            QTest.mousePress(slider, Qt.MouseButton.LeftButton, pos=point)
            preview = slider.value()
            self.assertGreater(preview, 60)
            QTest.mouseRelease(slider, Qt.MouseButton.LeftButton, pos=point)
            self.assertEqual(slider.value(), 60)
            backend.change_system_setting.assert_called_once_with(TFCSettingKey.OSK_SHADE_KEYS, str(preview))
            tooltip.assert_called_once_with(slider.mapToGlobal(slider.rect().bottomLeft()),
                                            'Could not save keyboard setting. Disk full', slider)
            backend.change_system_setting.reset_mock()
            tooltip.reset_mock()

            toggle.click()
            self.assertTrue(toggle.isChecked())
            backend.change_system_setting.assert_called_once_with(TFCSettingKey.OSK_ANIMATE, 'False')
            tooltip.assert_called_once_with(toggle.mapToGlobal(toggle.rect().bottomLeft()),
                                            'Could not save keyboard setting. Disk full', toggle)

    def test_multiline_editors_receive_text_and_enter(self) -> None:
        """Deliver actual key events to both supported multiline editor types."""
        for editor_type in (QTextEdit, QPlainTextEdit):
            with self.subTest(editor=editor_type.__name__):
                editor = editor_type(self.window)
                layout = self.window.layout()
                assert layout is not None
                layout.addWidget(editor)
                editor.show()
                editor.setFocus()
                self.app.processEvents()
                self.button('a').click()
                self.button('Enter').click()
                self.button('b').click()
                self.assertEqual(editor.toPlainText(), 'a\nb')
                editor.setReadOnly(True)
                self.button('c').click()
                self.assertEqual(editor.toPlainText(), 'a\nb')

    def test_unavailable_or_unrelated_targets_receive_no_events(self) -> None:
        """Reject absent, external, hidden, disabled, read-only and non-editor targets."""
        other = QWidget()
        self.addCleanup(other.deleteLater)
        external = QLineEdit(other)
        other.show()
        external.show()
        unsupported = QPushButton('Action', self.window)
        unsupported.show()
        for reason in ('absent', 'external', 'unsupported', 'hidden', 'disabled', 'read-only', 'owner-hidden'):
            with self.subTest(reason=reason):
                self.field.show()
                self.field.setEnabled(True)
                self.field.setReadOnly(False)
                target: O[QWidget] = self.field
                if reason == 'absent':
                    target = None
                elif reason == 'external':
                    target = external
                elif reason == 'unsupported':
                    target = unsupported
                elif reason == 'hidden':
                    self.field.hide()
                elif reason == 'disabled':
                    self.field.setEnabled(False)
                elif reason == 'read-only':
                    self.field.setReadOnly(True)
                elif reason == 'owner-hidden':
                    self.window.hide()
                with patch.object(QApplication, 'focusWidget', return_value=target), \
                        patch.object(QApplication, 'activeWindow', return_value=self.window), \
                        patch.object(QCoreApplication, 'sendEvent') as send:
                    self.keyboard._send_key(Qt.Key.Key_A, 'a')
                    send.assert_not_called()
                self.assertEqual(self.field.text(), '')
                self.assertEqual(external.text(), '')

    def test_detached_keyboard_cannot_send_keys(self) -> None:
        """Require an owning Transmitter page before delivering any key event."""
        self.keyboard.setParent(None)
        self.addCleanup(self.keyboard.deleteLater)
        with patch.object(QCoreApplication, 'sendEvent') as send:
            self.keyboard._send_key(Qt.Key.Key_A, 'a')
            send.assert_not_called()

    def test_active_tool_window_uses_owners_focused_editor(self) -> None:
        """Recover the owner's focused field when the window system activates the keyboard."""
        with patch.object(QApplication, 'activeWindow', return_value=self.keyboard), \
                patch.object(QApplication, 'focusWidget', return_value=None):
            self.keyboard._send_key(Qt.Key.Key_A, 'a')
        self.assertEqual(self.field.text(), 'a')

    def test_destroyed_target_stops_before_key_release(self) -> None:
        """Contain Qt failures when handling Enter destroys the receiving field."""
        with patch.object(QCoreApplication, 'sendEvent', side_effect=RuntimeError('Deleted target')) as send:
            self.keyboard._send_key(Qt.Key.Key_Return, '\r')
        self.assertEqual(send.call_count, 1)
        self.assertEqual(send.call_args.args[1].type(), QEvent.Type.KeyPress)

    def test_owner_hide_and_close_close_keyboard_but_other_events_do_not(self) -> None:
        """Keep the tool visible until its owning page is hidden or closed."""
        self.keyboard.show()
        self.keyboard.eventFilter(self.window, QEvent(QEvent.Type.User))
        self.keyboard.eventFilter(self.field, QEvent(QEvent.Type.Hide))
        self.assertTrue(self.keyboard.isVisible())
        self.window.hide()
        self.assertFalse(self.keyboard.isVisible())
        self.window.show()
        self.keyboard.show()
        self.window.close()
        self.assertFalse(self.keyboard.isVisible())


if __name__ == '__main__':
    unittest.main()
