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

from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QVBoxLayout, QWidget

from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupRequest
from src.gui.common.theme.colors import POPOVER_BACKGROUND_RAISED, TEXT_CAUTION, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase


def format_catchup_duration(seconds: int) -> str:
    """Format the estimate from its largest nonzero unit through seconds."""
    years, seconds = divmod(seconds, 365 * 24 * 60 * 60)
    days, seconds  = divmod(seconds,       24 * 60 * 60)
    hours, seconds = divmod(seconds,            60 * 60)
    minutes, secs  = divmod(seconds,                 60)

    units: list[str] = []
    if years:
        units.append(f'{years} year' if years == 1 else f'{years} years')
    if days or units:
        units.append(f'{days} day' if days == 1 else f'{days} days')
    if hours or units:
        units.append(f'{hours}h')
    if minutes or units:
        units.append(f'{minutes}m')
    units.append(f'{secs}s')
    return ' '.join(units)


class RatchetCatchupPopover(PopoverBase):
    """Confirm a ratchet jump and show its cancellable progress."""

    EMIT_REJECTED_ON_CLOSE = True

    confirmed = Signal()

    def __init__(self, parent: QWidget, request: RatchetCatchupRequest) -> None:
        """Show the offset and estimated work for the authenticated header."""
        super().__init__(parent, title='Hash Ratchet Catch-up', object_name='ratchetCatchupPopover')
        self.request_id = request.request_id
        self.setFixedWidth(self.POPOVER_WIDTH)

        self._warning = QLabel(self._warning_text(request))
        self._warning.setTextFormat(Qt.TextFormat.PlainText)
        self._warning.setWordWrap(True)
        self._warning.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')

        self._progress = QProgressBar()
        self._progress.setStyleSheet(f'QProgressBar {{ background: {POPOVER_BACKGROUND_RAISED}; }}')
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.hide()

        self._confirm_button = ActionButton('Catch Up')
        self._confirm_button.clicked.connect(self._start_catchup)
        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.reject)

        actions = QHBoxLayout()
        actions.addStretch()
        actions.addWidget(cancel_button)
        actions.addWidget(self._confirm_button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16 + self.ARROW_HEIGHT, 16, 16)
        layout.addWidget(self._warning)
        layout.addWidget(self._progress)
        layout.addLayout(actions)

    @staticmethod
    def _warning_text(request: RatchetCatchupRequest) -> str:
        """Describe the gap and identify the contact on incoming messages."""
        estimate = format_catchup_duration(request.seconds)
        warning  = (f'Warning: The received message indicates {request.offset:,} messages have been lost since '
                   f'the previous one. Do you want to catch up? (This takes approximately {estimate}).')
        if not request.from_user:
            warning += (f' If the value is very high, {request.nick} may be attempting a denial of service attack '
                        'and you should block them.')
        return warning

    @Slot()
    def _start_catchup(self) -> None:
        """Switch the popover to progress and send the confirmation once."""
        self._confirm_button.hide()
        self._warning.setText('Catching up…')
        self._warning.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL};')
        self._progress.show()
        self.adjustSize()
        self.confirmed.emit()

    def set_progress(self, percent: int) -> None:
        """Display the work completed so far."""
        self._progress.setValue(percent)
