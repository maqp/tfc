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

import time

from collections.abc import Callable

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QListWidget, QListWidgetItem, QSplitter, QVBoxLayout, QWidget

from src.common.entities.message_revision import MessageRevision
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.widgets.buttons import ActionButton


class MessageRevisionsDialog(QDialog):
    """Display revision timestamps beside a scrollable message bubble."""

    def __init__(self,
                 parent          : QWidget,
                 revisions       : tuple[MessageRevision, ...],
                 render_revision : Callable[[MessageRevision], str],
                 *,
                 delete_at       : int = 0,
                 ) -> None:
        """Create a window-modal viewer, initially showing the latest revision."""
        super().__init__(parent)
        self.setWindowTitle('Message revisions')
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(820, 480)
        self.setMinimumSize(580, 300)

        self._revision_html = tuple(render_revision(revision) for revision in revisions)

        self._delete_at = delete_at

        layout   = QVBoxLayout(self)
        splitter = QSplitter(Qt.Orientation.Horizontal, self)

        self.revision_list = QListWidget(splitter)
        self.revision_list.setMinimumWidth(210)
        self.preview = RoundedBubbleTextEdit(splitter)
        self.preview.setReadOnly(True)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([240, 560])
        layout.addWidget(splitter)

        for index, revision in enumerate(revisions):
            label = 'Original' if index == 0 else f'Edit {index}'
            item  = QListWidgetItem(f'{revision.timestamp:%Y-%m-%d %H:%M:%S}\n{label}')
            item.setToolTip(revision.timestamp.isoformat(sep=' ', timespec='microseconds'))
            self.revision_list.addItem(item)
        self.revision_list.currentRowChanged.connect(self._select_revision)
        self.revision_list.setCurrentRow(len(revisions) - 1)

        buttons = QDialogButtonBox(self)
        buttons.addButton(ActionButton('Close'), QDialogButtonBox.ButtonRole.RejectRole)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self._expiry_timer = QTimer(self)
        self._expiry_timer.setInterval(250)
        self._expiry_timer.timeout.connect(self._close_if_expired)
        if delete_at:
            self._expiry_timer.start()

    def _select_revision(self, row: int) -> None:
        """Show the selected revision using the conversation's bubble renderer."""
        if 0 <= row < len(self._revision_html):
            self.preview.setHtml(self._revision_html[row])
            self.preview.verticalScrollBar().setValue(0)

    def _close_if_expired(self) -> None:
        """Dismiss the viewer when the original message reaches its expiry."""
        if self._delete_at and self._delete_at <= int(time.time()):
            self.reject()

    def done(self, result: int) -> None:
        """Release plaintext previews and stop expiry checks when closing."""
        self._expiry_timer.stop()
        self._revision_html = ()
        self.preview.clear()
        self.revision_list.clear()
        super().done(result)
