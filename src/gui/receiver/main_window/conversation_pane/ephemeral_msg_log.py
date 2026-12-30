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

from functools import partial
from typing import TYPE_CHECKING

from PySide6.QtCore import QRect, Qt, QUrl, Signal
from PySide6.QtGui import QPixmap, QResizeEvent, QTextCursor, QTextDocument
from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import TEXT_MUTED
from src.gui.common.widgets.buttons import ActionButton

if TYPE_CHECKING:
    from src.backend.receiver.files.contact_file_reception import PendingFileNotice


class EphemeralMsgLog(RoundedBubbleTextEdit):
    """Receiver conversation transcript."""

    SESSION_PLACEHOLDER = 'Conversation for this session will appear here'
    FILE_APPROVAL_IMAGE = 'tfc-file-approval-slot'
    FILE_APPROVAL_GAP   = 6

    file_decision_requested = Signal(bytes, bool)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the transcript and its centered empty-session message."""
        super().__init__()
        self._session_placeholder = QLabel(self.SESSION_PLACEHOLDER, self.viewport())
        self._session_placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._session_placeholder.setWordWrap(True)
        self._session_placeholder.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._session_placeholder.setStyleSheet(f'background: transparent; color: {TEXT_MUTED};')
        self._session_placeholder.hide()

        self._file_approval_rows  : dict[str, QWidget]     = {}
        self._file_approval_slots : dict[str, QTextCursor] = {}

        self.verticalScrollBar().valueChanged.connect(self._position_file_approvals)
        self.horizontalScrollBar().valueChanged.connect(self._position_file_approvals)

    def set_pending_files(self, files: list['PendingFileNotice']) -> None:
        """Keep one button row for each file awaiting approval in this transcript."""
        pending = {self.file_approval_row_name(file.file_id): file for file in files}
        for name in self._file_approval_rows.keys() - pending.keys():
            row = self._file_approval_rows.pop(name)
            self._file_approval_slots.pop(name, None)
            row.hide()
            row.deleteLater()

        for name, file in pending.items():
            if name not in self._file_approval_rows:
                self._file_approval_rows[name] = self._create_file_approval_row(name, file)

    @staticmethod
    def file_approval_row_name(file_id: bytes) -> str:
        """Identify a file's buttons and their reserved space in the transcript."""
        return f'tfc-file-approval:{file_id.hex()}'

    def _create_file_approval_row(self,
                                  name : str,
                                  file : 'PendingFileNotice',
                                  ) -> QWidget:
        """Create buttons bound to the exact pending file ID."""
        row    = QWidget(self.viewport())
        layout = QHBoxLayout(row)
        row.setObjectName(name)
        row.setStyleSheet('.QWidget { background: transparent; }')
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(self.FILE_APPROVAL_GAP)

        accept = ActionButton('Accept')
        reject = ActionButton('Reject')
        reject.setProperty('variant', 'danger')
        accept.setAccessibleName(f'Accept {file.file_name}')
        reject.setAccessibleName(f'Reject {file.file_name}')
        accept.clicked.connect(partial(self.file_decision_requested.emit, file.file_id, True))
        reject.clicked.connect(partial(self.file_decision_requested.emit, file.file_id, False))
        layout.addWidget(accept)
        layout.addWidget(reject)
        return row

    def file_approval_html(self, file_id: bytes) -> str:
        """Reserve room for the file's buttons inside its card."""
        name = self.file_approval_row_name(file_id)
        size = self._file_approval_rows[name].sizeHint()
        return (f'<a href="{name}"><img src="{self.FILE_APPROVAL_IMAGE}" '
                f'width="{size.width()}" height="{size.height() + self.FILE_APPROVAL_GAP}" '
                'style="vertical-align:top"></a>')

    def setHtml(self, text: str) -> None:
        """Find the reserved button positions after replacing the transcript."""
        self._file_approval_slots.clear()
        if self._file_approval_rows:
            # Clearing the transcript also clears its image resources.
            spacer = QPixmap(1, 1)
            spacer.fill(Qt.GlobalColor.transparent)
            self.document().addResource(QTextDocument.ResourceType.ImageResource, QUrl(self.FILE_APPROVAL_IMAGE), spacer)

        super().setHtml(text)
        if self._file_approval_rows:
            self._find_file_approval_slots()
            self._position_file_approvals()

    def _find_file_approval_slots(self) -> None:
        """Index the inline images that mark where pending file buttons belong."""
        document = self.document()
        cursor   = document.find('\ufffc')
        while not cursor.isNull():
            name = cursor.charFormat().anchorHref()
            if name in self._file_approval_rows:
                slot = QTextCursor(document)
                slot.setPosition(cursor.selectionStart())
                self._file_approval_slots[name] = slot
            cursor = document.find('\ufffc', cursor)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def show_session_placeholder(self) -> None:
        """Show the muted message in the center of the conversation."""
        self._session_placeholder.show()
        self._session_placeholder.raise_()
        self._position_session_placeholder()

    def hide_session_placeholder(self) -> None:
        """Hide the empty-session message."""
        self._session_placeholder.hide()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the overlay label and file buttons aligned with the transcript."""
        super().resizeEvent(event)
        self._position_session_placeholder()
        self._position_file_approvals()

    def _position_session_placeholder(self) -> None:
        """Fill the viewport with a centered overlay label."""
        viewport = self.viewport()
        self._session_placeholder.setGeometry(24, 0, max(0, viewport.width() - 48), viewport.height())

    def _position_file_approvals(self) -> None:
        """Move button rows with their file cards as the transcript scrolls."""
        viewport_rect = self.viewport().rect()
        for name, row in self._file_approval_rows.items():
            cursor = self._file_approval_slots.get(name)
            if cursor is None:
                row.hide()
                continue

            top_left = self.cursorRect(cursor).topLeft()
            top_left.setY(top_left.y() + self.FILE_APPROVAL_GAP)
            geometry = QRect(top_left, row.sizeHint())
            row.setGeometry(geometry)
            row.setVisible(viewport_rect.intersects(geometry))
