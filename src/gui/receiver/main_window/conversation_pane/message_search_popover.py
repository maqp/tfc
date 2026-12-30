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

from src.gui.common.theme.colors import CARD_OUTLINE, TEXT_MUTED
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase
from src.gui.receiver.backend_and_state.display_models import MessageDisplay


class ReceiverMessageSearchPopover(PopoverBase):
    """Show matching sent and received messages for a Transmitter search."""
    message_selected = Signal(object)

    POPOVER_WIDTH   = 560
    BUBBLE_BORDER   = CARD_OUTLINE
    DRAW_ARROW_JOIN = True

    def __init__(self,
                 parent   : QWidget,
                 query    : str,
                 messages : list[MessageDisplay],
                 ) -> None:
        """Display the full query and scrollable, plain-text conversation matches."""
        super().__init__(parent, title='Search results', object_name='receiverMessageSearchPopover')
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet('QWidget#receiverMessageSearchPopover { background: transparent; }')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, self.ARROW_HEIGHT + 18, 18, 18)
        layout.setSpacing(10)

        header = QHBoxLayout()
        title  = QLabel('Search results', self)
        title.setStyleSheet('background: transparent;')
        header.addWidget(title)
        header.addStretch()
        self.close_button = ActionButton('Close', parent=self)
        self.close_button.clicked.connect(self.reject)
        header.addWidget(self.close_button)
        layout.addLayout(header)
        self.query_input = QLineEdit(query, self)
        self.query_input.setReadOnly(True)
        layout.addWidget(self.query_input)

        self.results = QListWidget(self)
        self.results.setFixedHeight(300)
        self.results.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.results.itemClicked.connect(self.select_message)
        layout.addWidget(self.results)
        for message in messages:
            row = QWidget(self.results)
            row.setStyleSheet('background: transparent;')
            row_layout = QGridLayout(row)
            row_layout.setContentsMargins(10, 8, 10, 8)
            row_layout.setColumnStretch(0, 1)
            sender = QLabel('Me' if message.is_from_user else message.sender, row)
            sender.setTextFormat(Qt.TextFormat.PlainText)
            row_layout.addWidget(sender, 0, 0)
            timestamp = QLabel(message.timestamp.strftime('%Y-%m-%d %H:%M:%S'), row)
            timestamp.setStyleSheet(f'color: {TEXT_MUTED};')
            row_layout.addWidget(timestamp, 0, 1, alignment=Qt.AlignmentFlag.AlignRight)
            content = QLabel(message.content, row)
            content.setTextFormat(Qt.TextFormat.PlainText)
            content.setWordWrap(True)
            row_layout.addWidget(content, 1, 0, 1, 2)

            # Preserve full wrapped text while leaving item clicks to the list.
            row.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            scrollbar_width = self.results.verticalScrollBar().sizeHint().width()
            row.setFixedWidth(self.POPOVER_WIDTH - 36 - 2 * self.results.frameWidth() - scrollbar_width)
            item = QListWidgetItem(self.results)
            item.setData(Qt.ItemDataRole.UserRole, message)
            item.setSizeHint(QSize(row.width(), row_layout.totalHeightForWidth(row.width())))
            self.results.setItemWidget(item, row)

        self.results.setVisible(bool(messages))
        empty_label = QLabel('No matching messages', self)
        empty_label.setStyleSheet(f'color: {TEXT_MUTED}; background: transparent;')
        empty_label.setVisible(not messages)
        layout.addWidget(empty_label)

    def select_message(self, item: QListWidgetItem) -> None:
        """Send the selected message so the transcript can jump to it."""
        self.message_selected.emit(item.data(Qt.ItemDataRole.UserRole))

    def prune_expired_messages(self, now: int) -> None:
        """Close results as soon as any displayed message expires."""
        for index in range(self.results.count()):
            message = self.results.item(index).data(Qt.ItemDataRole.UserRole)
            if message.delete_at and message.delete_at <= now:
                self.reject()
                return

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Close Receiver search results with Escape."""
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            event.accept()
            return
        super().keyPressEvent(event)
