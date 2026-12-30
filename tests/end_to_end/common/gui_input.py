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

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QInputMethodEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QWidget

from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationMixin


def focus_widget(widget: QWidget) -> None:
    """Give a widget Qt keyboard focus before sending test input."""
    # QTest sends events inside this process even when the desktop has another active window.
    QApplication.setActiveWindow(widget.window())
    widget.setFocus()
    if not widget.hasFocus():
        raise AssertionError(f'Could not focus {type(widget).__name__} '
                             f'(visible={widget.isVisible()}, enabled={widget.isEnabled()})')


def paste_text(field: QLineEdit, text: str) -> None:
    """Send a clipboard paste through the visible field's keyboard input."""
    clipboard = QApplication.clipboard()
    clipboard.setText(text)
    try:
        QTest.keyClick(field, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
    finally:
        clipboard.clear()


def commit_input_method_text(field: QLineEdit, text: str) -> None:
    """Commit a text edit through the field's input method."""
    event = QInputMethodEvent()
    event.setCommitString(text)
    QApplication.sendEvent(field, event)


def reject_overlong_confirmation(field       : QLineEdit,
                                 code        : str,
                                 *,
                                 code_length : int = 2,
                                 ) -> None:
    """Keep a one-character draft when an oversized edit begins with the authentic code."""
    if not field.isVisible() or len(code) != code_length:
        raise AssertionError(f'Confirmation requires a visible field and the displayed {code_length}-character code')
    field.selectAll()
    QTest.keyClicks(field, code[0])
    field.selectAll()
    rejected = QSignalSpy(field.inputRejected)
    # Both peer processes can validate confirmation codes at the same time.
    commit_input_method_text(field, code + '0')
    if field.text() != code[0]:
        raise AssertionError('An oversized confirmation replaced the draft or accepted its prefix')
    if rejected.count() != 1:
        raise AssertionError('The confirmation field did not reject the oversized edit')


# noinspection PyProtectedMember
def check_action_password(owner             : ActionAuthenticationMixin,
                          trigger           : Callable[[], None],
                          unchanged         : Callable[[], bool],
                          approve           : Callable[[], None],
                          password_required : bool,
                          description       : str,
                          ) -> None:
    """Reject a wrong password, cancel the pending action, and retry with approval."""
    trigger()
    auth = owner._action_authentication_popover
    if not password_required:
        if auth is not None:
            raise AssertionError('The action asked for a password after its rule was turned off')
        return

    reject_action_password(owner, unchanged, description)
    trigger()
    if not unchanged():
        raise AssertionError('Retrying the action changed the pending selection')
    approve()


# noinspection PyProtectedMember
def reject_action_password(owner       : ActionAuthenticationMixin,
                           unchanged   : Callable[[], bool],
                           description : str,
                           ) -> None:
    """Reject an incorrect password and cancel a visible pending action."""
    auth = owner._action_authentication_popover
    if auth is None or not auth.isVisible():
        raise AssertionError('The action did not ask for the current master password')
    if not any(label.text() == description and label.isVisible() for label in auth.findChildren(QLabel)):
        raise AssertionError(f'The password prompt did not show {description!r}')
    if not unchanged():
        raise AssertionError('Opening the password prompt changed the draft, selection, or conversation')

    QTest.keyClicks(auth.password_input, 'incorrect test password')
    QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
    if (owner._action_authentication_popover is not auth or not auth.isVisible()
            or not auth.status_label.isVisible() or auth.status_label.text() != 'Invalid master password.'
            or not unchanged()):
        raise AssertionError('A wrong password dismissed the prompt or changed the pending action')

    QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
    if owner._action_authentication_popover is not None or not unchanged():
        raise AssertionError('Cancel changed the pending selection or applied the action')
