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

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from src.gui.common.theme.colors import BG_2_RAISED
from src.gui.receiver.common import (
    LOCAL_KEY_CHECKSUM_ERROR,
    LOCAL_KEY_CHUNK_BACKGROUND_GRAY,
    LOCAL_KEY_CLIPBOARD_ERROR,
    WARNING_STATUS_STYLE,
)
from src.gui.receiver.local_key_setup.local_key_page import LocalKeySetupPage


# noinspection PyProtectedMember
def clear_key_fields(page: LocalKeySetupPage) -> None:
    """Erase each chunk through normal keyboard editing."""
    for box in page._key_input._boxes:
        QTest.keyClick(box, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClick(box, Qt.Key.Key_Backspace)
    QTest.mouseClick(page._key_input._boxes[0], Qt.MouseButton.LeftButton)
    if page._key_input.key_text():
        raise AssertionError('Clearing the decimal key fields left entered digits behind')


# noinspection PyProtectedMember
def check_contrast_and_editing(page: LocalKeySetupPage) -> None:
    """Reveal the keypad and fields, then exercise chunk navigation and both backspace paths."""
    boxes = page._key_input._boxes
    gray  = LOCAL_KEY_CHUNK_BACKGROUND_GRAY

    hidden_text = QColor(gray, gray, gray)
    if len(boxes) != 29 or page._contrast_slider.value() != 0:
        raise AssertionError('Receiver did not begin with 29 hidden three-digit chunks')
    for box in boxes:
        box.ensurePolished()
        if box.palette().color(QPalette.ColorRole.Text) != hidden_text or not box.placeholderText():
            raise AssertionError('An empty key field exposed text before contrast was raised')
    for button in page._digit_buttons:
        button.ensurePolished()
        if button.palette().color(QPalette.ColorRole.ButtonText) != QColor(BG_2_RAISED):
            raise AssertionError('Secure numpad digits were visible before contrast was raised')
    QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
    if page._contrast_slider.value() != 100 or not page._keypad.isVisible():
        raise AssertionError('The contrast slider did not reveal the secure numpad')
    for box in boxes:
        if box.palette().color(QPalette.ColorRole.Text) == hidden_text:
            raise AssertionError('Raising contrast left key input text invisible')
    for button in page._digit_buttons:
        if not button.isVisible() or button.palette().color(QPalette.ColorRole.ButtonText) == QColor(BG_2_RAISED):
            raise AssertionError('Raising contrast left a secure numpad digit invisible')

    QTest.mouseClick(boxes[0], Qt.MouseButton.LeftButton)
    QTest.keyClicks(boxes[0], '012')
    if boxes[0].text() != '012' or page._key_input.focusWidget() is not boxes[1]:
        raise AssertionError('Typing three digits did not advance to the next chunk')
    QTest.keyClicks(boxes[1], '3')
    QTest.mouseClick(page._backspace_button, Qt.MouseButton.LeftButton)
    if boxes[1].text():
        raise AssertionError('Numpad Backspace did not erase the current digit')
    QTest.mouseClick(page._backspace_button, Qt.MouseButton.LeftButton)
    if boxes[0].text() != '01' or page._key_input.focusWidget() is not boxes[0]:
        raise AssertionError('Numpad Backspace did not return to the previous chunk')
    QTest.keyClicks(boxes[0], '2')
    QTest.keyClick(boxes[1], Qt.Key.Key_Tab)
    if page._key_input.focusWidget() is not boxes[2]:
        raise AssertionError('Tab did not move to the next key chunk')
    QTest.keyClick(boxes[2], Qt.Key.Key_Backtab)
    if page._key_input.focusWidget() is not boxes[1]:
        raise AssertionError('Shift+Tab did not return to the previous key chunk')
    QTest.keyClick(boxes[1], Qt.Key.Key_Backspace)
    if boxes[0].text() != '01' or page._key_input.focusWidget() is not boxes[0]:
        raise AssertionError('Keyboard Backspace did not cross an empty chunk')
    clear_key_fields(page)
    QTest.keyClicks(boxes[0], 'abc-+')
    if page._key_input.key_text():
        raise AssertionError('A decimal key chunk accepted non-digit keyboard input')


# noinspection PyProtectedMember
def reject_invalid_pastes(page: LocalKeySetupPage, key: str) -> None:
    """Keep partial input unchanged and clear the clipboard after malformed complete-key pastes."""
    box = page._key_input._boxes[0]
    QTest.keyClicks(box, key[:3])
    wrong_checksum = key[:-1] + str((int(key[-1]) + 1) % 10)
    cases          = (key[:-1], key + '0', key[:-1] + 'x', key[:-1] + '١', wrong_checksum)
    for value in cases:
        before = page._key_input.key_text()
        QApplication.clipboard().setText(value)
        QTest.keyClick(page._key_input._boxes[12], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if (page._key_input.key_text() != before or QApplication.clipboard().text()
                or page._status.text() != LOCAL_KEY_CLIPBOARD_ERROR
                or page._status.styleSheet() != WARNING_STATUS_STYLE
                or page._success_panel.isVisible() or page._confirmation_code.text()
                or page._backend is None or page._backend.local_key_db.has_keyset):
            raise AssertionError('An invalid complete-key paste changed input, installed a key, or omitted its warning')
    clear_key_fields(page)


# noinspection PyProtectedMember
def enter_decimal_key(page   : LocalKeySetupPage,
                      key    : str,
                      *,
                      method : str,
                      ) -> None:
    """Exercise decimal-key controls and import the authentic key through the selected user action."""
    if len(key) != 87 or not key.isascii() or not key.isdecimal():
        raise AssertionError('Source did not display a complete 87-digit decimal protection key')
    check_contrast_and_editing(page)
    boxes = page._key_input._boxes
    if method in ('paste', 'paste-spaced'):
        reject_invalid_pastes(page, key)
        value = key if method == 'paste' else '\n'.join(key[index:index + 3] for index in range(0, 87, 3))
        QApplication.clipboard().setText(value)
        QTest.keyClick(boxes[12], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if QApplication.clipboard().text():
            raise AssertionError('Pasting a complete protection key left it on the clipboard')
    else:
        for index, box in enumerate(boxes):
            QTest.keyClicks(box, key[index * 3:min((index + 1) * 3, 86)])
        if (page._success_panel.isVisible() or page._confirmation_code.text()
                or page._backend is None or page._backend.local_key_db.has_keyset):
            raise AssertionError('Receiver accepted an incomplete 86-digit protection key')
        QTest.keyClicks(boxes[-1], str((int(key[-1]) + 1) % 10))
        if (page._status.text() != LOCAL_KEY_CHECKSUM_ERROR or page._status.styleSheet() != WARNING_STATUS_STYLE
                or page._success_panel.isVisible() or page._backend.local_key_db.has_keyset):
            raise AssertionError('Receiver accepted a bad decimal checksum or omitted its warning')
        clear_key_fields(page)
        layouts = set()
        for index, digit in enumerate(key):
            layout = tuple(button.text() for button in page._digit_buttons)
            if sorted(layout) != list('0123456789'):
                raise AssertionError('The secure numpad omitted or duplicated a digit')
            layouts.add(layout)
            if method == 'numpad':
                button = next(button for button in page._digit_buttons if button.text() == digit)
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            else:
                QTest.keyClicks(boxes[index // 3], digit)
            if page._key_input.key_text() != key[:index + 1]:
                raise AssertionError('Typing or clicking a digit changed the wrong key chunk')
        if len(layouts) < 2:
            raise AssertionError('The secure numpad never randomized its digit positions during entry')
    if (page._key_input.key_text() != key or not page._success_panel.isVisible()
            or page._keypad.isVisible() or page._keypad.isEnabled()
            or page._contrast_slider_row.isVisible() or page._contrast_slider.value() != 0
            or any(not box.isReadOnly() for box in boxes)):
        raise AssertionError('Successful import did not freeze and hide the entered protection key controls')
