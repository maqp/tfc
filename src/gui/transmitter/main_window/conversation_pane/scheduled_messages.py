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

from __future__ import annotations

import html

from collections.abc import Callable
from functools import partial
from typing import Optional as O, TYPE_CHECKING, cast
from uuid import UUID

from PySide6.QtCore import QDateTime, QPoint, QTime, QTimeZone, Qt, Signal
from PySide6.QtGui import QColor, QContextMenuEvent
from PySide6.QtWidgets import QCalendarWidget, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength
from src.gui.common.message_bubbles import message_bubble_html
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import accent_palette, TEXT_NORMAL, WHITE
from src.gui.common.theme.qss import settings_time_input_qss
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.buttons import ActionButton, RoundedMenu
from src.gui.common.widgets.popover import PopoverBase
from src.gui.common.widgets.settings_inputs import NoWheelTimeEdit

if TYPE_CHECKING:
    from src.common.entities.window_uid import WindowUID
    from src.database.db_scheduled_messages import ScheduledMessage
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


SCHEDULE_ANCHOR = 'scheduled-'
SCHEDULE_ERRORS = (OSError, RuntimeError, SoftError, ValidationError, ValueError)


class SchedulePopover(PopoverBase):
    """Pick an absolute delivery second using the system's current time zone."""

    submitted = Signal(object)

    def __init__(self,
                 parent       : QWidget,
                 send_at      : O[int],
                 *,
                 accent_color : str,
                 ) -> None:
        """Open a calendar and time field at the saved or next suggested time."""
        rescheduling = send_at is not None
        submit_label = 'Reschedule' if rescheduling else 'Schedule'
        title        = f'{submit_label} message'

        super().__init__(parent, title=title, object_name='scheduleMessagePopover')
        self.ARROW_EDGE = 'top' if rescheduling else 'bottom'

        accent, highlight, _ = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QWidget#scheduleMessagePopover QLabel {{
                background: transparent;
            }}
            QWidget#scheduleMessagePopover QCalendarWidget QTableView {{
                selection-background-color: {accent};
                selection-color: {WHITE};
            }}
            QWidget#scheduleMessagePopover QWidget#qt_calendar_navigationbar QToolButton {{
                min-height: 36px;
            }}
            QWidget#scheduleMessagePopover QSpinBox#qt_calendar_yearedit {{
                min-height: 28px;
            }}
        ''' + settings_time_input_qss('QWidget#scheduleMessagePopover', accent, highlight))

        self._time_zone = QTimeZone.systemTimeZone()
        current_time    = QDateTime.currentDateTime().toTimeZone(self._time_zone)
        current_second  = current_time.toSecsSinceEpoch()

        initial_send_at = send_at
        if initial_send_at is None or initial_send_at <= current_second:
            initial_send_at = (current_second // 60 + 5) * 60
        initial_time = QDateTime.fromSecsSinceEpoch(initial_send_at, self._time_zone)

        top_margin    = 12 + self.ARROW_HEIGHT if self.ARROW_EDGE == 'top' else 12
        bottom_margin = 12 + self.ARROW_HEIGHT if self.ARROW_EDGE == 'bottom' else 12

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, top_margin, 16, bottom_margin)
        layout.addWidget(QLabel(title))

        self._calendar = QCalendarWidget(self)
        self._calendar.setMinimumDate(current_time.date())
        self._calendar.setSelectedDate(initial_time.date())
        for day, color in ((Qt.DayOfWeek.Saturday, TEXT_NORMAL), (Qt.DayOfWeek.Sunday, accent)):
            day_format = self._calendar.weekdayTextFormat(day)
            day_format.setForeground(QColor(color))
            self._calendar.setWeekdayTextFormat(day, day_format)
        layout.addWidget(self._calendar)

        self._time_edit = NoWheelTimeEdit(self)
        self._time_edit.setDisplayFormat('HH:mm')
        self._time_edit.setTime(initial_time.time())
        self._time_edit.setAccessibleName('Send time')
        self._time_edit.setMinimumWidth(108)
        self._time_edit.lineEdit().setTextMargins(self._time_edit.fontMetrics().horizontalAdvance('0'), 0, 0, 0)

        zone_name  = bytes(self._time_zone.id().data()).decode() or current_time.timeZoneAbbreviation()
        zone_label = QLabel(zone_name)
        zone_label.setTextFormat(Qt.TextFormat.PlainText)

        time_row = QHBoxLayout()
        time_row.addWidget(self._time_edit)
        time_row.addWidget(zone_label)
        time_row.addStretch()
        layout.addLayout(time_row)

        self._status = QLabel()
        self._status.setWordWrap(True)
        self._status.hide()
        layout.addWidget(self._status)

        actions = QHBoxLayout()
        actions.addStretch()
        cancel = ActionButton('Cancel')
        submit = ActionButton(submit_label)
        cancel.clicked.connect(self.reject)
        submit.clicked.connect(self._submit)
        actions.addWidget(cancel)
        actions.addWidget(submit)
        layout.addLayout(actions)

    def _submit(self) -> None:
        """Submit a valid future time or explain an invalid local time."""
        selected_date = self._calendar.selectedDate()
        selected_time = self._time_edit.time()
        send_time     = QTime(selected_time.hour(), selected_time.minute())

        send_at = QDateTime(selected_date, send_time, self._time_zone, QDateTime.TransitionResolution.Reject)
        if not send_at.isValid():
            self._status.setText('This local time is skipped or repeated by a clock change. Choose another time.')
        elif send_at <= QDateTime.currentDateTime():
            self._status.setText('Choose a future date and time.')
        else:
            self.submitted.emit(send_at.toSecsSinceEpoch())
            self.accept()
            return

        self._status.show()
        self.adjustSize()


class ScheduledBubbles(RoundedBubbleTextEdit):
    """Display scheduled text with a context menu on each message bubble."""

    send_now_requested   = Signal(object)
    reschedule_requested = Signal(object)
    remove_requested     = Signal(object)

    def __init__(self) -> None:
        """Create a read-only view for the selected conversation's schedule."""
        super().__init__()
        self.setReadOnly(True)

    def contextMenuEvent(self, event: QContextMenuEvent) -> None:
        """Offer scheduled-message actions for the right-clicked bubble."""
        self._close_message_context_menu()
        anchor = next((name for name in self._bubble_anchor_names_at(event.pos())
                       if name.startswith(SCHEDULE_ANCHOR)), '')
        if not anchor:
            super().contextMenuEvent(event)
            return

        try:
            schedule_id = UUID(hex=anchor.removeprefix(SCHEDULE_ANCHOR))
        except ValueError:
            super().contextMenuEvent(event)
            return

        menu                       = RoundedMenu(self)
        self._message_context_menu = menu
        menu.addAction('Send now', partial(self.send_now_requested.emit, schedule_id))
        menu.addAction('Reschedule', partial(self.reschedule_requested.emit, schedule_id))
        menu.addAction('Delete', partial(self.remove_requested.emit, schedule_id))
        menu.aboutToHide.connect(partial(self._clear_message_context_menu, menu))
        menu.popup(event.globalPos())
        event.accept()


class ScheduledMessagesView(QWidget):
    """Replace the transcript with the authenticated conversation schedule."""

    def __init__(self) -> None:
        """Fill the conversation stack with the scheduled message bubbles."""
        super().__init__()
        self.setProperty('role', 'panelFill')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.bubbles = ScheduledBubbles()
        layout.addWidget(self.bubbles, stretch=1)

    def show_messages(self,
                      messages        : tuple[ScheduledMessage, ...],
                      background      : str,
                      text_color      : str,
                      timestamp_color : str,
                      ) -> None:
        """Render escaped draft text and its current local send time."""
        time_zone = QTimeZone.systemTimeZone()

        rows: list[str] = []
        for message in messages:
            anchor       = SCHEDULE_ANCHOR + message.schedule_id.hex
            escaped_text = html.escape(message.text).replace('\n', '<br>')
            content_html = f'<a name="{anchor}"></a>{escaped_text}'

            send_time      = QDateTime.fromSecsSinceEpoch(message.send_at, time_zone)
            timestamp_html = html.escape(send_time.toString('yyyy-MM-dd HH:mm t'))

            bubble = message_bubble_html(content_html    = content_html,
                                         timestamp_html  = timestamp_html,
                                         outgoing        = True,
                                         background      = background,
                                         text_color      = text_color,
                                         timestamp_color = timestamp_color)
            rows.append(bubble)
        self.bubbles.setHtml(''.join(rows))


class ScheduledMessagesUI:
    """Bind scheduled-message actions to the selected Transmitter conversation."""

    def __init__(self, window: TransmitterMainWindow) -> None:
        """Connect composer and view controls while keeping authorization local to one view."""
        self._window  = window
        self._popover = AnchoredPopoverHandle(window, self._position_popover)
        self._view    = ScheduledMessagesView()

        self._view_window_uid    : O[WindowUID]                 = None
        self._popover_window_uid : O[WindowUID]                 = None
        self._visible_messages   : tuple[ScheduledMessage, ...] = ()

        self._clock_button = window.conversation_pane.composer.scheduled_button
        self._back_button  = window.conversation_pane.header.scheduled_back_button
        self._clock_button.clicked.connect(self._open_view)
        self._back_button.clicked.connect(self.close)
        self._view.bubbles.send_now_requested.connect(self._send_now)
        self._view.bubbles.reschedule_requested.connect(self._reschedule)
        self._view.bubbles.remove_requested.connect(self._delete)

    @property
    def is_view_open(self) -> bool:
        """Return whether the selected conversation's schedule is authorized for display."""
        return self._view_window_uid is not None

    def refresh_conversation(self, embedded_widget: O[QWidget]) -> O[QWidget]:
        """Update the clock and close views whose authorized conversation changed."""
        window     = self._window
        backend    = window.backend
        window_uid = self._selected_window_uid()

        has_schedule  = window_uid is not None and backend is not None and backend.has_scheduled_messages(window_uid)
        clock_visible = has_schedule and embedded_widget is None
        self._clock_button.setVisible(clock_visible)
        if self._popover_window_uid != window_uid or embedded_widget is not None or window.is_editing_message:
            self._popover.close()

        if self._view_window_uid is None:
            return embedded_widget
        if window_uid is None or self._view_window_uid != window_uid or not clock_visible or backend is None:
            self._clear_view()
            return embedded_widget

        messages = backend.scheduled_messages_for(window_uid)
        if messages != self._visible_messages:
            self._visible_messages = messages

            background      = window.accent_muted_color()
            text_color      = window.message_bubble_text_color(background)
            timestamp_color = window.message_bubble_timestamp_color(background)
            self._view.show_messages(messages, background, text_color, timestamp_color)
        return self._view

    def close(self) -> None:
        """Restore the transcript and composer after leaving the scheduled view."""
        was_open = self.is_view_open
        self._clear_view()
        if was_open:
            self._window.update_conversation_state()

    def _clear_view(self) -> None:
        """Close the schedule form and discard the authorized view and its content."""
        self._popover.close()
        self._popover_window_uid = None
        if self._view_window_uid is not None:
            self._view_window_uid  = None
            self._visible_messages = ()
            self._window.conversation_pane.embedded_workflow_host.remove_workflow(self._view)
            self._view.bubbles.clear()

    def position_popover(self) -> None:
        """Keep the calendar anchored when the conversation page is resized."""
        self._popover.position()

    def queue_due_messages(self) -> None:
        """Show confirmed queueing in the normal transcript and refresh the schedule."""
        window  = self._window
        backend = window.backend
        if backend is None:
            return

        queued_messages = False
        try:
            for window_uid, history_row in backend.poll_scheduled_messages():
                window.append_message_history(window_uid, history_row)
                queued_messages = True
        except SCHEDULE_ERRORS as error:
            window.set_status(str(error))

        if queued_messages:
            window.update_conversation_state()

    def _selected_window_uid(self) -> O[WindowUID]:
        """Look up the selected conversation's window within its profile."""
        window  = self._window
        backend = window.backend
        if backend is None:
            return None
        try:
            recipient = window.selected_backend_recipient()
            return backend.scheduled_window(recipient) if recipient is not None else None
        except SCHEDULE_ERRORS as error:
            window.set_status(str(error))
            return None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Schedule viewing and editing                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_view(self) -> None:
        """Require view authentication before reading any scheduled text."""
        if self._view_window_uid is not None:
            self.close()
            return

        window_uid = self._selected_window_uid()
        backend    = self._window.backend
        if window_uid is None or backend is None:
            return

        show_view = partial(self._show_authorized_view, window_uid)
        if backend.settings.auth_view_scheduled_messages:
            self._authenticate(show_view, self._clock_button, 'View scheduled messages.')
        else:
            show_view()

    def _show_authorized_view(self, window_uid: WindowUID) -> None:
        """Open the view only if the authenticated selection is still current."""
        if self._selected_window_uid() == window_uid:
            self._view_window_uid = window_uid
            self._window.update_conversation_state()

    def can_schedule_draft(self) -> bool:
        """Check whether the Send menu can offer scheduling for the current draft."""
        draft = self._window.message_input.toPlainText()
        return bool(draft.strip()) and self._draft_window() is not None

    def open_schedule(self) -> None:
        """Open the date picker for the current draft without modifying it."""
        window     = self._window
        window_uid = self._draft_window()
        draft      = window.message_input.toPlainText()
        if window_uid is None or not draft.strip():
            return
        if len(draft) > FieldLength.MESSAGE_MAX_LEN:
            window.set_status(f'Message drafts must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters.')
            return

        save_draft = partial(self._authenticate_draft, window_uid, draft)
        self._open_popover(window_uid, window.send_button, None, save_draft)

    def _draft_window(self) -> O[WindowUID]:
        """Return the conversation only for editable text that would be sent as a message."""
        window = self._window
        draft  = window.message_input
        if window.is_editing_message or draft.isReadOnly() or not window.selected_contact_ready:
            return None
        if not draft.is_forwarding_message and draft.toPlainText().startswith('/'):
            return None
        return self._selected_window_uid()

    def _authenticate_draft(self,
                            window_uid : WindowUID,
                            draft      : str,
                            send_at    : int,
                            ) -> None:
        """Authenticate the captured draft before saving it."""
        save_draft = partial(self._save_draft, window_uid, draft, send_at)
        self._authorize_send(save_draft, self._window.send_button, 'Schedule this message.')

    def _save_draft(self,
                    window_uid : WindowUID,
                    draft      : str,
                    send_at    : int,
                    ) -> None:
        """Store the captured draft and clear it only if it is still current."""
        window  = self._window
        backend = window.backend
        if backend is None or self._selected_window_uid() != window_uid:
            return
        try:
            backend.schedule_message(window_uid, draft, send_at)
        except SCHEDULE_ERRORS as error:
            window.set_status(str(error))
            return

        if window.message_input.toPlainText() == draft:
            window.message_input.clear()
        window.set_status('Message scheduled.')
        window.update_conversation_state()

    def _send_now(self, schedule_id: UUID) -> None:
        """Request authorization to send the selected message immediately."""
        window_uid = self._view_window_uid
        if window_uid is None:
            return

        send_now = partial(self._queue_now, window_uid, schedule_id)
        self._authorize_send(send_now, self._back_button, 'Send this scheduled message now.')

    def _queue_now(self,
                   window_uid  : WindowUID,
                   schedule_id : UUID,
                   ) -> None:
        """Queue the message and append the confirmed send to the transcript."""
        window  = self._window
        backend = window.backend
        if backend is None or not self._is_view_open_for(window_uid):
            return
        try:
            history_row = backend.send_scheduled_message(window_uid, schedule_id)
            window.append_message_history(window_uid, history_row)
        except SCHEDULE_ERRORS as error:
            window.set_status(str(error))
        else:
            window.set_status('Scheduled message queued.')
        window.update_conversation_state()

    def _reschedule(self, schedule_id: UUID) -> None:
        """Open the date picker at the message's current send time."""
        window_uid = self._view_window_uid
        if window_uid is None:
            return

        message = next((m for m in self._visible_messages if m.schedule_id == schedule_id), None)
        if message is None:
            return

        reschedule = partial(self._authenticate_reschedule, window_uid, schedule_id)
        title      = self._window.conversation_pane.header.scheduled_title
        self._open_popover(window_uid, title, message.send_at, reschedule)

    def _authenticate_reschedule(self,
                                 window_uid  : WindowUID,
                                 schedule_id : UUID,
                                 send_at     : int,
                                 ) -> None:
        """Request authorization to change the selected message's send time."""
        reschedule = partial(self._save_reschedule, window_uid, schedule_id, send_at)
        self._authorize_send(reschedule, self._back_button, 'Reschedule this message.')

    def _save_reschedule(self,
                         window_uid  : WindowUID,
                         schedule_id : UUID,
                         send_at     : int,
                         ) -> None:
        """Save the new send time while the authorized conversation is open."""
        window  = self._window
        backend = window.backend
        if backend is None or not self._is_view_open_for(window_uid):
            return
        try:
            backend.reschedule_message(window_uid, schedule_id, send_at)
        except SCHEDULE_ERRORS as error:
            window.set_status(str(error))
        else:
            window.set_status('Message rescheduled.')
        window.update_conversation_state()

    def _delete(self, schedule_id: UUID) -> None:
        """Delete the selected message from the authorized conversation."""
        window     = self._window
        backend    = window.backend
        window_uid = self._view_window_uid
        if backend is None or window_uid is None or not self._is_view_open_for(window_uid):
            return
        try:
            backend.delete_scheduled_message(window_uid, schedule_id)
        except SCHEDULE_ERRORS as error:
            window.set_status(str(error))
        else:
            window.set_status('Scheduled message deleted.')
        window.update_conversation_state()

    def _is_view_open_for(self, window_uid: WindowUID) -> bool:
        """Verify the action still targets the authorized conversation view."""
        return self._view_window_uid == window_uid and self._selected_window_uid() == window_uid

    def _authorize_send(self,
                        on_authenticated : Callable[[], None],
                        anchor           : QWidget,
                        description      : str,
                        ) -> None:
        """Use the same master-password requirement as immediate sends."""
        backend = self._window.backend
        if backend is None:
            return
        if backend.settings.auth_send_message:
            self._authenticate(on_authenticated, anchor, description)
        else:
            on_authenticated()

    def _authenticate(self,
                      on_authenticated : Callable[[], None],
                      anchor           : QWidget,
                      description      : str,
                      ) -> None:
        """Prompt for the current password next to the visible action row."""
        window = self._window
        window.open_action_authentication(owner            = window,
                                          anchor           = anchor,
                                          on_authenticated = on_authenticated,
                                          arrow_edge       = 'top' if anchor is self._back_button else 'bottom',
                                          arrow_alignment  = 'right',
                                          description      = description)

    def _open_popover(self,
                      window_uid  : WindowUID,
                      anchor      : QWidget,
                      send_at     : O[int],
                      on_selected : Callable[[int], None],
                      ) -> None:
        """Show the date picker at the composer or scheduled view header."""
        popover = SchedulePopover(self._window, send_at, accent_color=self._window.accent_color)
        popover.submitted.connect(on_selected)
        self._popover_window_uid = window_uid
        self._popover.open(popover, anchor)

    def _position_popover(self,
                          popover : QWidget,
                          anchor  : QWidget,
                          ) -> QWidget:
        """Place the calendar beside its anchor and within the conversation page."""
        popover.adjustSize()
        calendar     = cast(SchedulePopover, popover)
        below_anchor = calendar.ARROW_EDGE == 'top'
        anchor_y     = anchor.height() if below_anchor else 0

        if below_anchor:
            anchor_x = anchor.contentsRect().left() + anchor.fontMetrics().horizontalAdvance('Scheduled') // 2
            arrow_x  = calendar.ARROW_MARGIN
        else:
            anchor_x = anchor.width() // 2
            arrow_x  = calendar.width() - calendar.ARROW_MARGIN

        origin = anchor.mapTo(self._window, QPoint(anchor_x, anchor_y))

        edge_margin = 8
        preferred_x = origin.x() - arrow_x
        max_x       = self._window.width() - calendar.width() - edge_margin
        x           = max(edge_margin, min(preferred_x, max_x))
        y           = origin.y() if below_anchor else origin.y() - calendar.height()

        calendar.set_arrow_tip_x(origin.x() - x)
        popover.move(x, max(edge_margin, y))
        popover.show()
        popover.raise_()
        return popover
