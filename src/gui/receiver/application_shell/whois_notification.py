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

from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QEvent, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QCloseEvent, QEnterEvent, QMouseEvent
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import BG_2_RAISED, contrast_color, TEXT_MUTED, TEXT_NORMAL
from src.gui.common.widgets.chrome import Panel
from src.gui.receiver.backend_and_state.event_models import ReceiverWhoisGroupIDEvent, ReceiverWhoisGroupMemberEvent
from src.gui.receiver.common import (
    DEFAULT_MESSAGE_TEXT_CONTRAST,
    MESSAGE_PREVIEW_WIDTH,
    WHOIS_NOTIFICATION_DURATION_MS,
    WHOIS_NOTIFICATION_MARGIN,
    WHOIS_NOTIFICATION_TICK_MS,
)

if TYPE_CHECKING:
    from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class WhoisNotification(Panel):
    """Clickable Receiver overlay for lookups, previews, and system alerts."""

    dismissed = Signal()

    def __init__(self,
                 message     : str,
                 parent      : O[QWidget] = None,
                 *,
                 author      : O[str]     = None,
                 text_color  : str        = TEXT_NORMAL,
                 duration_ms : int        = WHOIS_NOTIFICATION_DURATION_MS,
                 ) -> None:
        """Create and start a short-lived lookup or message notification."""
        super().__init__()
        self.setParent(parent)

        # Present the lookup result without intercepting events through child labels.
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setStyleSheet(f'QFrame {{ background: {BG_2_RAISED}; border-radius: 4px; }} '
                           'QLabel { background: transparent; }')
        self._remaining_ms = duration_ms
        self._hovered      = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(4)

        if author is not None:
            self.setFixedWidth(MESSAGE_PREVIEW_WIDTH)
            author_label = QLabel(author)
            author_label.setTextFormat(Qt.TextFormat.PlainText)
            author_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            author_label.setWordWrap(True)
            author_label.setStyleSheet(f'color: {text_color};')
            author_font = author_label.font()
            author_font.setBold(True)
            author_label.setFont(author_font)
            layout.addWidget(author_label)

        self._message = QLabel(message)
        self._message.setTextFormat(Qt.TextFormat.PlainText)
        self._message.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        if author is not None:
            self._message.setWordWrap(True)
            self._message.setStyleSheet(f'color: {text_color};')
        layout.addWidget(self._message)

        self._countdown = QLabel('')
        self._countdown.setObjectName('mutedLabel')
        self._countdown.setStyleSheet(f'background: transparent; color: {TEXT_MUTED};')
        self._countdown.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        layout.addWidget(self._countdown)

        # Count down in visible tenths while allowing pointer hover to pause dismissal.
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.setInterval(min(self._remaining_ms, WHOIS_NOTIFICATION_TICK_MS))
        self._timer.timeout.connect(self._tick)
        self._update_countdown()
        self.adjustSize()
        self._timer.start()

    def sizeHint(self) -> QSize:
        """Fit the notification height to text wrapped at its actual width."""
        size   = super().sizeHint()
        layout = self.layout()
        if layout is not None and layout.hasHeightForWidth():
            size.setWidth(self.width())
            size.setHeight(layout.totalHeightForWidth(size.width()))
        return size

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def enterEvent(self, event: QEnterEvent) -> None:
        """Pause the countdown while the pointer is over the notification."""
        self._hovered = True
        super().enterEvent(event)

    def leaveEvent(self, event: QEvent) -> None:
        """Resume the countdown when the pointer leaves the notification."""
        self._hovered = False
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Dismiss the notification when clicked."""
        self.close()
        event.accept()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop the countdown and release the owning window's reference."""
        self._timer.stop()
        self.dismissed.emit()
        super().closeEvent(event)

    def _tick(self) -> None:
        """Advance the countdown by one tick, allowing a shorter final tick."""
        if self._hovered:
            return

        self._remaining_ms = max(0, self._remaining_ms - WHOIS_NOTIFICATION_TICK_MS)
        self._update_countdown()
        if self._remaining_ms == 0:
            self.close()
        elif self._remaining_ms < WHOIS_NOTIFICATION_TICK_MS:
            self._timer.setInterval(self._remaining_ms)

    def _update_countdown(self) -> None:
        """Render the remaining lifetime using muted text."""
        seconds = f'{self._remaining_ms / 1000:.3f}'.rstrip('0')
        if seconds.endswith('.'):
            seconds += '0'
        self._countdown.setText(f'{seconds} s')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class WhoisNotificationController:
    """Mixin for a QWidget shell that supplies backend, lock, and notification state."""

    _backend            : O['ReceiverBackend']
    _locked_widget      : O[QWidget]
    _whois_notification : O[WhoisNotification]

    def _poll_whois_events(self) -> None:
        """Display member and group lookups delivered by Relay without database reloads."""
        if self._backend is None:
            return

        events: list[ReceiverWhoisGroupMemberEvent | ReceiverWhoisGroupIDEvent] = []
        events.extend(self._backend.drain_whois_group_member_events())
        events.extend(self._backend.drain_whois_group_id_events())
        if self._locked_widget is not None:
            return

        for event in events:
            self._show_whois_notification(event)

    def _show_whois_notification(self, event: ReceiverWhoisGroupMemberEvent | ReceiverWhoisGroupIDEvent) -> None:
        """Show the latest whois result as a top-right Receiver overlay."""
        self._show_notification(event.message)

    def show_message_preview(self, message: str) -> None:
        """Show an incoming message preview while Receiver is unlocked."""
        if self._locked_widget is not None:
            return
        author, _, preview = message.partition('\n')
        self._show_notification(preview, author=author)

    def show_system_alert(self,
                           message : str,
                           color   : str,
                           ) -> None:
        """Show one timed system alert with the existing click and hover behavior."""
        if self._locked_widget is not None:
            return
        self._show_notification(message, author='System', text_color=color)

    def _show_notification(self,
                            message    : str,
                            *,
                            author     : O[str] = None,
                            text_color : O[str] = None,
                            ) -> None:
        """Replace the current transient Receiver overlay at the top right."""
        if self._whois_notification is not None:
            self._whois_notification.close()

        host        = cast(QWidget, cast(object, self))
        duration_ms = (WHOIS_NOTIFICATION_DURATION_MS if self._backend is None
                       else round(self._backend.settings.new_message_notify_duration * 1000))

        if text_color is None and author is not None:
            contrast = (DEFAULT_MESSAGE_TEXT_CONTRAST if self._backend is None
                        else int(self._backend.settings.message_text_contrast))
            text_color = contrast_color(contrast, BG_2_RAISED)
        if text_color is None:
            text_color = TEXT_NORMAL

        notification = WhoisNotification(message,
                                         host,
                                         author      = author,
                                         text_color  = text_color,
                                         duration_ms = duration_ms)
        notification.dismissed.connect(
            lambda whois_notification=notification: self._clear_whois_notification(whois_notification))
        self._whois_notification = notification
        notification.show()
        notification.raise_()
        self._position_whois_notification()

    def _clear_whois_notification(self, notification: WhoisNotification) -> None:
        """Release a dismissed notification when it is still the active overlay."""
        if self._whois_notification is notification:
            self._whois_notification = None

    def _position_whois_notification(self) -> None:
        """Anchor the active whois notification to the Receiver window's top-right corner."""
        if self._whois_notification is None:
            return

        host = cast(QWidget, cast(object, self))
        self._whois_notification.adjustSize()
        x_pos = max(0, host.width() - self._whois_notification.width() - WHOIS_NOTIFICATION_MARGIN)
        self._whois_notification.move(x_pos, WHOIS_NOTIFICATION_MARGIN)
