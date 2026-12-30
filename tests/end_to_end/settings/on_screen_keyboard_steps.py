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

from typing import TYPE_CHECKING, cast, Optional as O

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QColor, QWindow
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLineEdit, QPlainTextEdit, QPushButton, QSlider, QStyle, QStyleOptionSlider

from src.gui.common.theme.colors import contrast_color, rgb
from src.gui.transmitter.main_window.on_screen_keyboard import OnScreenKeyboard


if TYPE_CHECKING:
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


PANEL_SHADE     = 72
KEY_SHADE       = 80
KEY_CONTRAST    = 65
FONT_SIZE       = 24
CURSOR_SHADE    = 64
CURSOR_CONTRAST = 75


# noinspection PyProtectedMember
def open_keyboard(journey: 'PreparedUsersJourney') -> OnScreenKeyboard:
    """Open the floating keyboard through Transmitter's visible menu."""
    tx = journey.window.transmitter._conversation_page
    QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
    menu = tx._main_menu
    if menu is None or not menu.isVisible() or not menu.keyboard_item.isEnabled():
        raise AssertionError('Transmitter menu did not offer the on-screen keyboard')
    QTest.mouseClick(menu.keyboard_item, Qt.MouseButton.LeftButton)
    keyboard: O[OnScreenKeyboard] = tx._on_screen_keyboard
    if keyboard is None or not keyboard.isVisible() or not keyboard.isWindow():
        raise AssertionError('The menu did not open the floating on-screen keyboard')
    QTest.qWait(25)
    return keyboard


def keyboard_button(keyboard: OnScreenKeyboard, label: str) -> QPushButton:
    """Find the currently labeled key after Shift or a randomized layout has changed it."""
    buttons = [button for button in keyboard.findChildren(QPushButton) if button.text().replace('&&', '&') == label]
    if len(buttons) != 1 or not buttons[0].isVisible() or not buttons[0].isEnabled():
        raise AssertionError(f'Expected one available on-screen {label!r} key')
    return buttons[0]


def focus_field(journey: 'PreparedUsersJourney', field: QLineEdit | QPlainTextEdit) -> None:
    """Select the actual editable field in the active application before clicking floating keys."""
    journey.window.activateWindow()
    target = field.viewport() if isinstance(field, QPlainTextEdit) else field
    QTest.mouseClick(target, Qt.MouseButton.LeftButton)
    QTest.qWait(25)
    if not field.hasFocus():
        raise AssertionError('The intended input field did not receive application focus')


def press_key(keyboard : OnScreenKeyboard,
              field    : QLineEdit | QPlainTextEdit,
              label    : str,
              ) -> None:
    """Click a visible key and retain the intended editable field's focus."""
    QTest.mouseClick(keyboard_button(keyboard, label), Qt.MouseButton.LeftButton)
    if not field.hasFocus():
        raise AssertionError('Clicking an on-screen key stole focus from the intended input')


def press_key_with_feedback(keyboard : OnScreenKeyboard,
                            field    : QPlainTextEdit,
                            label    : str,
                            ) -> bool:
    """Click a key and report whether its rendered appearance changed while held."""
    button = keyboard_button(keyboard, label)
    QTest.mouseMove(button, button.rect().center())
    QTest.qWait(25)
    normal = button.grab().toImage()
    QTest.mousePress(button, Qt.MouseButton.LeftButton)
    QTest.qWait(25)
    pressed = button.grab().toImage()
    QTest.mouseRelease(button, Qt.MouseButton.LeftButton)
    if not field.hasFocus():
        raise AssertionError('Clicking an on-screen key stole focus from the chat draft')
    return normal != pressed


# noinspection PyProtectedMember
def type_on_keyboard(keyboard : OnScreenKeyboard,
                     field    : QLineEdit | QPlainTextEdit,
                     text     : str,
                     ) -> None:
    """Type only through the displayed keys, including uppercase letters, spaces, and punctuation."""
    for character in text:
        uppercase = character.isalpha() and character.isupper()
        if character.isalpha() and keyboard._shift.isChecked() != uppercase:
            press_key(keyboard, field, 'Shift')
        press_key(keyboard, field, 'Space' if character == ' ' else character)


# noinspection PyProtectedMember
def key_positions(keyboard: OnScreenKeyboard) -> list[tuple[int, int]]:
    """Read each original key's current grid position so shuffling can be observed without fixing its order."""
    positions = []
    for button in keyboard._character_buttons:
        row, column, _height, _width = cast(tuple[int, int, int, int],
                                           keyboard._key_grid.getItemPosition(keyboard._key_grid.indexOf(button)))
        positions.append((row, column))
    return positions


def move_slider(slider: QSlider, value: int) -> None:
    """Drag and release the visible handle to commit an appearance preference."""
    option = QStyleOptionSlider()
    slider.initStyleOption(option)
    style = slider.style()
    groove = style.subControlRect(QStyle.ComplexControl.CC_Slider, option, QStyle.SubControl.SC_SliderGroove, slider)
    handle = style.subControlRect(QStyle.ComplexControl.CC_Slider, option, QStyle.SubControl.SC_SliderHandle, slider)
    span   = groove.width() - handle.width()

    position = QStyle.sliderPositionFromValue(slider.minimum(), slider.maximum(), value, span, option.upsideDown)
    target   = handle.center() + QPoint(groove.left() + position - handle.left(), 0)

    QTest.mousePress(slider, Qt.MouseButton.LeftButton, pos=handle.center())
    QTest.mouseMove(slider, target)
    preview = slider.value()
    QTest.mouseRelease(slider, Qt.MouseButton.LeftButton, pos=target)
    if preview != value:
        raise AssertionError(f'{slider.accessibleName()} previewed {preview} instead of {value}')
    if slider.value() != value:
        raise AssertionError(f'{slider.accessibleName()} reached {slider.value()} instead of {value}')


# noinspection PyProtectedMember
def check_keyboard_appearance(keyboard: OnScreenKeyboard) -> None:
    """Verify the six appearance controls and their applied panel, key, and cursor styles."""
    for slider, value in ((keyboard._panel_shade,    PANEL_SHADE),
                          (keyboard._background,     KEY_SHADE),
                          (keyboard._contrast,       KEY_CONTRAST),
                          (keyboard._font_size,      FONT_SIZE),
                          (keyboard._cursor_fill,    CURSOR_SHADE),
                          (keyboard._cursor_outline, CURSOR_CONTRAST)):
        if slider.value() != value:
            raise AssertionError(f'{slider.accessibleName()} showed {slider.value()} instead of {value}')

    panel = keyboard._key_panel
    if f'background: {rgb((PANEL_SHADE,) * 3)}' not in panel.styleSheet():
        raise AssertionError('Shade (OSK) did not recolor the keyboard panel')

    background = rgb((KEY_SHADE,) * 3)
    foreground = contrast_color(KEY_CONTRAST, background)
    for key in panel.findChildren(QPushButton):
        style = key.styleSheet()
        if f'background-color: {background}' not in style:
            raise AssertionError(f'Shade (keys) did not recolor {key.text()!r}')
        if f'color: {foreground}; border: 1px solid {foreground}' not in style:
            raise AssertionError(f'Contrast (keys) did not change the label and outline of {key.text()!r}')
        if key.font().pointSize() != FONT_SIZE:
            raise AssertionError(f'Font size did not resize the label on {key.text()!r}')

    cursor = panel.cursor().pixmap().toImage()
    if cursor.isNull() or cursor.pixelColor(7, 13) != QColor(CURSOR_SHADE, CURSOR_SHADE, CURSOR_SHADE):
        raise AssertionError('Shade (cursor) did not recolor the arrow fill')
    # Sample the antialiased stroke just outside the arrow's straight left edge.
    outline  = cursor.pixelColor(1, 13)
    expected = QColor(contrast_color(CURSOR_CONTRAST, (CURSOR_SHADE,) * 3))
    if not outline.alpha() or abs(outline.red() - expected.red()) > 3:
        raise AssertionError(f'Contrast (cursor) drew outline {outline.name()} instead of {expected.name()}')


# noinspection PyProtectedMember
def check_keyboard_preferences(keyboard: OnScreenKeyboard) -> None:
    """Verify the chosen toggles and appearance in the open keyboard."""
    if not keyboard._randomize.isChecked() or keyboard._animate.isChecked():
        raise AssertionError('The keyboard did not retain Randomize on and Animate off')
    check_keyboard_appearance(keyboard)


# noinspection PyProtectedMember
def compose_with_keyboard(journey: 'PreparedUsersJourney') -> None:
    """Correct a mixed-case draft with real keys and submit it with the floating Enter key."""
    tx    = journey.window.transmitter._conversation_page
    field = tx.message_input
    QApplication.clipboard().setText('Clipboard stays unchanged during on-screen typing')
    keyboard = open_keyboard(journey)
    focus_field(journey, field)
    type_on_keyboard(keyboard, field, 'Hello Bob & friendx')
    press_key(keyboard, field, 'Backspace')
    type_on_keyboard(keyboard, field, 's!')
    if field.toPlainText() != 'Hello Bob & friends!':
        raise AssertionError('Shift, space, punctuation, or backspace changed the intended message')
    press_key(keyboard, field, 'Enter')
    if field.toPlainText() or tx.status_text != 'Message queued':
        raise AssertionError('The on-screen Enter key did not submit the completed message')
    if QApplication.clipboard().text() != 'Clipboard stays unchanged during on-screen typing':
        raise AssertionError('The on-screen keyboard unexpectedly used the system clipboard')
    keyboard.close()


# noinspection PyProtectedMember
def authenticate_with_keyboard(journey: 'PreparedUsersJourney') -> None:
    """Enter a wrong then correct password in a real protected action while retaining the unsent chat draft."""
    tx       = journey.window.transmitter._conversation_page
    field    = tx.message_input
    keyboard = open_keyboard(journey)
    focus_field(journey, field)
    type_on_keyboard(keyboard, field, 'Keep this draft')
    card = journey.open_history_settings()
    QApplication.clipboard().setText('No contact address copied before authentication')
    QTest.mouseClick(card.copy_address_button, Qt.MouseButton.LeftButton)
    auth = tx._action_authentication_popover
    if auth is None or not auth.isVisible() or auth.password_input.echoMode() != QLineEdit.EchoMode.Password:
        raise AssertionError('The protected action did not open a masked password field')
    password = auth.password_input
    focus_field(journey, password)
    type_on_keyboard(keyboard, password, 'wrong')
    press_key(keyboard, password, 'Enter')
    if (tx._action_authentication_popover is not auth or not auth.status_label.text()
            or QApplication.clipboard().text() != 'No contact address copied before authentication'):
        raise AssertionError('An incorrect on-screen password authorized the action or hid its error')
    # The password error selects the rejected entry; one Backspace removes that selection.
    press_key(keyboard, password, 'Backspace')
    type_on_keyboard(keyboard, password, journey.password_old)
    QTest.mouseClick(keyboard_button(keyboard, 'Enter'), Qt.MouseButton.LeftButton)
    if tx._action_authentication_popover is not None or QApplication.clipboard().text() != journey.peer_address:
        raise AssertionError('The correct on-screen password did not authorize copying the intended contact address')
    if field.toPlainText() != 'Keep this draft':
        raise AssertionError('Typing a password with the floating keyboard changed the chat draft')
    buttons = [button for button in card.findChildren(QPushButton) if button.text() == 'Cancel']
    if len(buttons) != 1:
        raise AssertionError('Contact settings lost its Cancel action after authentication')
    QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
    focus_field(journey, field)
    press_key(keyboard, field, 'Enter')
    if field.toPlainText():
        raise AssertionError('Returning focus to the composer did not allow the retained draft to be sent')
    keyboard.close()


# noinspection PyProtectedMember
def exercise_keyboard_options(journey: 'PreparedUsersJourney') -> None:
    """Customize the keyboard, then keep typing after moving and reopening it."""
    tx       = journey.window.transmitter._conversation_page
    field    = tx.message_input
    keyboard = open_keyboard(journey)
    focus_field(journey, field)
    if (keyboard._contrast.value() != 9 or keyboard._font_size.value() != 20
            or keyboard._randomize.isChecked() or not keyboard._animate.isChecked()):
        raise AssertionError('A fresh on-screen keyboard did not use its default controls')
    if not press_key_with_feedback(keyboard, field, 'a') or field.toPlainText() != 'a':
        raise AssertionError('Enabled key feedback did not visibly react to a real key press')
    QTest.mouseClick(keyboard._animate, Qt.MouseButton.LeftButton)
    if press_key_with_feedback(keyboard, field, 'a') or field.toPlainText() != 'aa':
        raise AssertionError('Disabling key feedback changed the draft or retained a visible pressed effect')

    move_slider(keyboard._panel_shade,     PANEL_SHADE)
    move_slider(keyboard._background,      KEY_SHADE)
    move_slider(keyboard._contrast,        KEY_CONTRAST)
    move_slider(keyboard._font_size,       FONT_SIZE)
    move_slider(keyboard._cursor_fill,     CURSOR_SHADE)
    move_slider(keyboard._cursor_outline,  CURSOR_CONTRAST)
    check_keyboard_appearance(keyboard)
    if not field.hasFocus() or field.toPlainText() != 'aa':
        raise AssertionError('Adjusting the appearance controls changed focus or the chat draft')

    ordered = key_positions(keyboard)
    QTest.mouseClick(keyboard._randomize, Qt.MouseButton.LeftButton)
    shuffled = key_positions(keyboard)
    if shuffled == ordered or set(shuffled) != set(ordered):
        raise AssertionError('Randomize did not rearrange the same character keys')
    press_key(keyboard, field, 'Space')
    before_press = key_positions(keyboard)
    press_key(keyboard, field, 'r')
    if key_positions(keyboard) == before_press or field.toPlainText() != 'aa r':
        raise AssertionError('Randomize did not reshuffle the keys after a single press or insert the selected key')
    type_on_keyboard(keyboard, field, 'andomized keys work')
    QTest.mouseClick(keyboard._randomize, Qt.MouseButton.LeftButton)
    if key_positions(keyboard) != ordered:
        raise AssertionError('Turning off Randomize did not restore the original character order')
    QTest.mouseClick(keyboard._randomize, Qt.MouseButton.LeftButton)

    # The headless platform has no desktop title bar; use Qt's native move/close boundary.
    handle = cast(O[QWindow], keyboard.windowHandle())
    if handle is None:
        raise AssertionError('The floating keyboard has no movable native window')
    position = handle.position()
    handle.setPosition(position + QPoint(37, 23))
    QTest.qWait(25)
    if handle.position() == position or field.toPlainText() != 'aa randomized keys work':
        raise AssertionError('Moving the floating keyboard failed or altered the current draft')
    press_key(keyboard, field, 'Backspace')
    type_on_keyboard(keyboard, field, 'k')
    if field.toPlainText() != 'aa randomized keys work':
        raise AssertionError('The moved keyboard stopped typing into the intended draft')
    keyboard.close()
    if keyboard.isVisible() or field.toPlainText() != 'aa randomized keys work':
        raise AssertionError('Closing the floating keyboard discarded the message draft')
    reopened = open_keyboard(journey)
    if reopened is not keyboard:
        raise AssertionError('Reopening the keyboard did not restore the current floating window')
    check_keyboard_preferences(reopened)
    focus_field(journey, field)
    press_key(reopened, field, 'Enter')
    if field.toPlainText():
        raise AssertionError('The customized keyboard did not submit the draft')
    reopened.close()


# noinspection PyProtectedMember
def check_keyboard_after_restart(journey: 'PreparedUsersJourney') -> None:
    """Reopen Transmitter, verify the saved keyboard preferences, and send a new message."""
    tx = journey.window.transmitter._conversation_page
    if tx._on_screen_keyboard is not None:
        raise AssertionError('Application restart restored an old floating keyboard instance')
    keyboard = open_keyboard(journey)
    check_keyboard_preferences(keyboard)

    field = tx.message_input
    focus_field(journey, field)
    before_press = key_positions(keyboard)
    if press_key_with_feedback(keyboard, field, 'k'):
        raise AssertionError('After reopening Transmitter, the keyboard showed pressed feedback with Animate off')
    if key_positions(keyboard) == before_press or field.toPlainText() != 'k':
        raise AssertionError('Saved Randomize did not reshuffle after typing the selected key')
    type_on_keyboard(keyboard, field, 'ept my keyboard preferences')
    press_key(keyboard, field, 'Enter')
    if field.toPlainText():
        raise AssertionError('The reopened keyboard could not send a message after restart')
    keyboard.close()
