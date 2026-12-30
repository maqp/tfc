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
from functools import partial
from typing import Optional as O

from PySide6.QtCore import QDateTime, QPoint, QTimeZone, Qt
from PySide6.QtGui import QContextMenuEvent, QTextCursor
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCalendarWidget, QMenu, QPushButton, QTimeEdit, QWidget

from src.gui.transmitter.main_window.conversation_pane.scheduled_messages import ScheduledBubbles, SchedulePopover
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from tests.end_to_end.common.gui_input import check_action_password


def choose_menu_action(widget : QWidget,
                       point  : QPoint,
                       label  : str,
                       ) -> None:
    """Open the context menu at the control or bubble and click its action."""
    event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point, widget.mapToGlobal(point))
    QApplication.sendEvent(widget, event)
    menu = QApplication.activePopupWidget()
    if not isinstance(menu, QMenu) or not menu.isVisible():
        raise AssertionError(f'No context menu opened for {label!r}')

    actions = [action for action in menu.actions() if action.text() == label and action.isEnabled()]
    if len(actions) != 1:
        raise AssertionError(f'The context menu did not offer {label!r}')
    QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(actions[0]).center())


def submit_schedule(tx      : TransmitterMainWindow,
                    label   : str,
                    send_at : int,
                    ) -> None:
    """Set the date and local time through the visible picker and click submit."""
    pickers = [picker for picker in tx.findChildren(SchedulePopover) if picker.isVisible()]
    if len(pickers) != 1:
        raise AssertionError(f'{label} did not open the scheduling picker')

    picker = pickers[0]

    local_time = QDateTime.fromSecsSinceEpoch(send_at, QTimeZone.systemTimeZone())
    calendar   = picker.findChild(QCalendarWidget)
    time_edit  = picker.findChild(QTimeEdit)
    buttons    = [button for button in picker.findChildren(QPushButton)
                  if button.isVisible() and button.text() == label]
    if calendar is None or time_edit is None or len(buttons) != 1:
        raise AssertionError(f'{label} did not show a date, time, and submit control')

    calendar.setSelectedDate(local_time.date())
    time_edit.setTime(local_time.time())
    QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
    if picker.isVisible():
        raise AssertionError(f'{label} did not accept {local_time.toString(Qt.DateFormat.ISODate)}')


def schedule_draft(tx                : TransmitterMainWindow,
                   text              : str,
                   send_at           : int,
                   approve           : Callable[[], None],
                   *,
                   password_required : bool,
                   ) -> None:
    """Schedule text from the Send menu and require the clock to appear."""
    clock             = tx.conversation_pane.composer.scheduled_button
    clock_was_visible = clock.isVisible()
    QTest.keyClicks(tx.message_input, text)

    def submit() -> None:
        """Open and submit the calendar for the current draft."""
        choose_menu_action(tx.send_button, tx.send_button.rect().center(), 'Schedule')
        submit_schedule(tx, 'Schedule', send_at)

    def draft_is_pending() -> bool:
        """Keep the draft in the composer until the password is accepted."""
        return (tx.message_input.toPlainText() == text and clock.isVisible() == clock_was_visible
                and text not in tx.message_view.toPlainText())

    check_action_password(tx, submit, draft_is_pending, approve, password_required, 'Schedule this message.')
    if tx.message_input.toPlainText() or text in tx.message_view.toPlainText() or not clock.isVisible():
        raise AssertionError('Scheduling did not clear the draft and leave it out of the transcript')


def open_schedule(tx                : TransmitterMainWindow,
                  approve           : Callable[[], None],
                  *,
                  password_required : bool,
                  ) -> None:
    """Open the selected conversation's schedule through the clock button."""
    clock = tx.conversation_pane.composer.scheduled_button
    if not clock.isVisible():
        raise AssertionError('The selected conversation has no visible scheduled-messages clock')

    check_action_password(tx, partial(QTest.mouseClick, clock, Qt.MouseButton.LeftButton),
                          lambda: not any(view.isVisible() for view in tx.findChildren(ScheduledBubbles)),
                          approve, password_required, 'View scheduled messages.')
    scheduled_bubbles(tx)


def scheduled_bubbles(tx: TransmitterMainWindow) -> ScheduledBubbles:
    """Find the visible schedule and its back button."""
    views = [view for view in tx.findChildren(ScheduledBubbles) if view.isVisible()]
    if len(views) != 1 or not tx.conversation_pane.header.scheduled_back_button.isVisible():
        raise AssertionError('The selected conversation did not show its scheduled messages')
    return views[0]


def check_scheduled_message(tx      : TransmitterMainWindow,
                            text    : str,
                            send_at : int,
                            ) -> None:
    """Require the pending text and deadline to appear only in the schedule."""
    view       = scheduled_bubbles(tx)
    local_time = QDateTime.fromSecsSinceEpoch(send_at, QTimeZone.systemTimeZone())
    timestamp  = local_time.toString('yyyy-MM-dd HH:mm t')
    if f'{text}\n{timestamp}' not in view.toPlainText() or text in tx.message_view.toPlainText():
        raise AssertionError(f'The schedule did not show {text!r} at {timestamp}: {view.toPlainText()!r}')


def choose_scheduled_action(tx    : TransmitterMainWindow,
                            text  : str,
                            label : str,
                            ) -> None:
    """Open the context menu on the bubble with the named scheduled text."""
    view   = scheduled_bubbles(tx)
    cursor = view.document().find(text)
    if cursor.isNull():
        raise AssertionError(f'No scheduled bubble contains {text!r}')

    cursor.setPosition(cursor.selectionStart())
    cursor.movePosition(QTextCursor.MoveOperation.NextCharacter)
    view.setTextCursor(cursor)
    view.ensureCursorVisible()
    choose_menu_action(view.viewport(), view.cursorRect(cursor).center(), label)


def send_scheduled_message_now(tx      : TransmitterMainWindow,
                               text    : str,
                               approve : Callable[[], None],
                               ) -> None:
    """Reject an incorrect password and send the pending message only after approval."""
    view = scheduled_bubbles(tx)
    check_action_password(tx, partial(choose_scheduled_action, tx, text, 'Send now'),
                          lambda: view.isVisible() and text in view.toPlainText()
                          and text not in tx.message_view.toPlainText(),
                          approve, True, 'Send this scheduled message now.')


def scheduled_message_delivered(tx      : TransmitterMainWindow,
                                text    : str,
                                send_at : O[int],
                                ) -> bool:
    """Check the normal transcript has one outgoing copy at or after the required time."""
    address = tx.selected_address
    if address is None:
        raise AssertionError('No conversation is selected for checking the delivered message')

    rows = [row for row in tx.loaded_message_history(address) if row.content == text]
    if not rows:
        return False
    if len(rows) != 1 or not rows[0].is_from_user:
        raise AssertionError('The scheduled message did not appear once as outgoing')
    if send_at is not None and rows[0].timestamp.timestamp() < send_at:
        raise AssertionError('The scheduled message was delivered before its deadline')
    if (tx.conversation_pane.composer.scheduled_button.isVisible()
            or tx.conversation_pane.header.scheduled_back_button.isVisible()):
        raise AssertionError('The last queued message left the scheduled view or clock visible')
    return tx.message_view.isVisible() and text in tx.message_view.toPlainText()
