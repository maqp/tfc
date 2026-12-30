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

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.gui.common.theme.colors import CARD_OUTLINE, TEXT_MUTED
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.settings.settings_controls import SettingsToggleSwitch


class MessageSearchPopover(PopoverBase):
    """Collect a message search term beside the conversation header."""

    submitted        = Signal(str)
    message_selected = Signal(object)

    POPOVER_WIDTH   = 560
    BUBBLE_BORDER   = CARD_OUTLINE
    DRAW_ARROW_JOIN = True

    def __init__(self, parent: QWidget) -> None:
        """Place the search input and actions below a top-right anchor pointer."""
        super().__init__(parent,
                         title       = 'Search messages',
                         object_name = 'messageSearchPopover',
                         arrow_tip_x = self.POPOVER_WIDTH - self.ARROW_MARGIN)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet('QWidget#messageSearchPopover { background: transparent; }')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, self.ARROW_HEIGHT + 18, 18, 18)
        layout.setSpacing(10)

        controls = QHBoxLayout()
        controls.setSpacing(10)
        layout.addLayout(controls)

        self.search_input = QLineEdit(self)
        self.search_input.setPlaceholderText('Search messages')
        self.search_input.setStyleSheet(f'placeholder-text-color: {TEXT_MUTED};')
        controls.addWidget(self.search_input, stretch=1)

        self.cancel_button = ActionButton('Cancel', parent=self)
        self.cancel_button.clicked.connect(self.reject)
        controls.addWidget(self.cancel_button)
        self.search_button = ActionButton('Search', parent=self)
        self.search_button.clicked.connect(self.submit)
        controls.addWidget(self.search_button)

        history_controls = QHBoxLayout()
        history_controls.setSpacing(10)
        self.history_toggle = SettingsToggleSwitch()
        self.history_toggle.setAccessibleName('Search in History')
        history_controls.addWidget(self.history_toggle)
        history_label = QLabel('Search in History', self)
        history_label.setStyleSheet('background: transparent;')
        history_label.setBuddy(self.history_toggle)
        history_controls.addWidget(history_label)
        history_controls.addStretch()
        layout.addLayout(history_controls)

        self.results = QListWidget(self)
        self.results.setFixedHeight(300)
        self.results.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.results.itemClicked.connect(self.select_message)
        self.results.hide()
        layout.addWidget(self.results)

        self.empty_label = QLabel('No matching messages', self)
        self.empty_label.setStyleSheet(f'color: {TEXT_MUTED}; background: transparent;')
        self.empty_label.hide()
        layout.addWidget(self.empty_label)

    def set_history_enabled(self, enabled: bool) -> None:
        """Reflect confirmed history access without starting authentication again."""
        self.history_toggle.blockSignals(True)
        self.history_toggle.setChecked(enabled)
        self.history_toggle.blockSignals(False)

    def show_results(self, messages: list[MessageHistoryDisplay]) -> None:
        """Show outgoing message matches with Me and the timestamp above each."""
        self.results.clear()
        for message in messages:
            row = QWidget(self.results)
            row.setStyleSheet('background: transparent;')
            layout = QGridLayout(row)
            layout.setContentsMargins(10, 8, 10, 8)
            layout.setColumnStretch(0, 1)

            sender = QLabel('Me', row)
            sender.setTextFormat(Qt.TextFormat.PlainText)
            layout.addWidget(sender, 0, 0)
            timestamp = QLabel(message.timestamp.strftime('%Y-%m-%d %H:%M:%S'), row)
            timestamp.setStyleSheet(f'color: {TEXT_MUTED};')
            layout.addWidget(timestamp, 0, 1, alignment=Qt.AlignmentFlag.AlignRight)

            content = QLabel(message.content, row)
            content.setTextFormat(Qt.TextFormat.PlainText)
            content.setWordWrap(True)
            layout.addWidget(content, 1, 0, 1, 2)
            # Let the list own clicking; labels must not consume message selections.
            row.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            scrollbar_width = self.results.verticalScrollBar().sizeHint().width()
            row.setFixedWidth(self.POPOVER_WIDTH - 36 - 2 * self.results.frameWidth() - scrollbar_width)
            item = QListWidgetItem(self.results)
            item.setData(Qt.ItemDataRole.UserRole, message)
            item.setSizeHint(QSize(row.width(), layout.totalHeightForWidth(row.width())))
            self.results.setItemWidget(item, row)

        self.results.setVisible(bool(messages))
        self.empty_label.setVisible(not messages)
        self.adjustSize()

    def select_message(self, item: QListWidgetItem) -> None:
        """Send the message row selected in the search results."""
        message = item.data(Qt.ItemDataRole.UserRole)
        self.message_selected.emit(message)

    def submit(self) -> None:
        """Submit the full input while keeping the search popover open."""
        self.submitted.emit(self.search_input.text())

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Close with Escape and submit with Enter from the popover controls."""
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            event.accept()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.submit()
            event.accept()
            return
        super().keyPressEvent(event)
