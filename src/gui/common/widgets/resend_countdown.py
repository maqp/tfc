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

from PySide6.QtCore import QElapsedTimer, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import accent_palette, TEXT_DISABLED


RESEND_INTERVAL_MS = 5000


class ResendCountdown(QWidget):
    """Display a circular countdown and request a resend every five seconds.

    The owning workflow starts and stops retries and connects an error-handling
    slot to resend_requested. Hiding the widget alone does not stop retries.
    """

    resend_requested = Signal()

    def __init__(self,
                 parent       : QWidget,
                 accent_color : str,
                 ) -> None:
        """Create the countdown, initially hidden and stopped."""
        super().__init__(parent)
        self.setStyleSheet('QWidget { background: transparent; }')
        self._accent_color = accent_color
        self._remaining_ms = RESEND_INTERVAL_MS

        self._elapsed = QElapsedTimer()
        self._timer   = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self._ring = QLabel()
        self._ring.setFixedSize(48, 48)
        layout.addWidget(self._ring, alignment=Qt.AlignmentFlag.AlignHCenter)

        self._label = QLabel()
        self._label.setObjectName('mutedLabel')
        self._label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._label)

        self._show_remaining(RESEND_INTERVAL_MS)
        self.hide()

    def start(self) -> None:
        """Show the countdown and begin a fresh five-second retry cycle."""
        self._show_remaining(RESEND_INTERVAL_MS)
        self._elapsed.start()
        self._timer.start(50)
        self.show()

    def stop(self) -> None:
        """Stop requesting resends and hide the countdown."""
        self._timer.stop()
        self.hide()

    def set_accent_color(self, accent_color: str) -> None:
        """Redraw the ring in the selected accent without restarting the cycle."""
        self._accent_color = accent_color
        self._show_remaining(self._remaining_ms)

    def _tick(self) -> None:
        """Advance the animation and request a resend when the interval expires."""
        remaining_ms = max(0, RESEND_INTERVAL_MS - self._elapsed.elapsed())
        self._show_remaining(remaining_ms)
        if remaining_ms:
            self._timer.setInterval(50)
            return

        self._elapsed.restart()
        # Leave "Resending" visible briefly before drawing the next countdown.
        self._timer.setInterval(250)
        # Restart before notifying the owner so its slot can stop the countdown.
        self.resend_requested.emit()

    def _show_remaining(self, remaining_ms: int) -> None:
        """Draw the remaining retry interval above its countdown text."""
        self._remaining_ms = remaining_ms

        scale = self.devicePixelRatioF()
        ring  = QPixmap(round(48 * scale), round(48 * scale))
        ring.setDevicePixelRatio(scale)
        ring.fill(Qt.GlobalColor.transparent)

        painter = QPainter(ring)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(TEXT_DISABLED), 3))
        bounds = QRectF(4, 4, 40, 40)
        painter.drawEllipse(bounds)
        painter.setPen(QPen(QColor(accent_palette(self._accent_color)[1]), 3))
        painter.drawArc(bounds, 90 * 16, -round(360 * 16 * remaining_ms / RESEND_INTERVAL_MS))
        painter.end()
        self._ring.setPixmap(ring)

        seconds = (remaining_ms + 999) // 1000
        self._label.setText(f'resending in 00:{seconds:02d}' if remaining_ms else 'Resending')
