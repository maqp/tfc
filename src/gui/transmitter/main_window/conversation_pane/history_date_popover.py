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

from PySide6.QtCore import QDate, QTimeZone, Signal
from PySide6.QtWidgets import QCalendarWidget, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import WHITE, accent_palette
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase


class HistoryDatePopover(PopoverBase):
    """Choose the first local calendar day to include in message history."""

    submitted = Signal(object)

    def __init__(self,
                 parent       : QWidget,
                 *,
                 accent_color : str,
                 ) -> None:
        """Open the calendar at today and allow any earlier day in the log format."""
        super().__init__(parent, title='Load History', object_name='historyDatePopover')
        accent, _, _ = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QWidget#historyDatePopover QLabel {{
                background: transparent;
            }}
            QWidget#historyDatePopover QCalendarWidget QTableView {{
                selection-background-color: {accent};
                selection-color: {WHITE};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12 + self.ARROW_HEIGHT, 16, 12)
        layout.addWidget(QLabel('Load history from'))

        today = QDate.currentDate()
        self.calendar = QCalendarWidget(self)
        self.calendar.setAccessibleName('First day to load')
        self.calendar.setDateRange(QDate(1970, 1, 1), today)
        self.calendar.setSelectedDate(today)
        layout.addWidget(self.calendar)

        self._status = QLabel()
        self._status.setWordWrap(True)
        self._status.hide()
        layout.addWidget(self._status)

        actions = QHBoxLayout()
        actions.addStretch()
        cancel = ActionButton('Cancel')
        self.load_button = ActionButton('Load History')
        cancel.clicked.connect(self.reject)
        self.load_button.clicked.connect(self._submit)
        actions.addWidget(cancel)
        actions.addWidget(self.load_button)
        layout.addLayout(actions)

    def _submit(self) -> None:
        """Send the selected day's first valid Unix second to the authorization flow."""
        start = self.calendar.selectedDate().startOfDay(QTimeZone.systemTimeZone())
        if not start.isValid():
            self._status.setText('This date was skipped in the local time zone. Choose another date.')
            self._status.show()
            return

        self.submitted.emit(max(0, start.toSecsSinceEpoch()))
        self.accept()
