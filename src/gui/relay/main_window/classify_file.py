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
from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import QObject, Qt
from PySide6.QtWidgets import QDialog, QFileDialog, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.gui.common.theme.colors import CARD_OUTLINE, TEXT_NORMAL
from src.gui.common.widgets.anchoring import show_top_left_anchored_popover
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase


class ClassifyFilePopover(PopoverBase):
    """Ask for explicit approval before uploading a selected file to Destination."""
    BUBBLE_BORDER          = CARD_OUTLINE
    EMIT_REJECTED_ON_CLOSE = True

    def __init__(self,
                 parent    : QWidget,
                 file_name : str,
                 ) -> None:
        """Create the filename confirmation and Yes/No actions."""
        super().__init__(parent, title='Classify', object_name='classifyFilePopover')
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'QWidget#classifyFilePopover QLabel {{ background: transparent; color: {TEXT_NORMAL}; }}')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 20, 22, 20)
        label = QLabel(f'Are you sure you want to upload file {file_name} to Destination Computer?')
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        layout.addWidget(label)

        actions = QHBoxLayout()
        actions.addStretch(1)

        no_button  = ActionButton('No')
        yes_button = ActionButton('Yes')

        no_button.clicked.connect(self.reject)
        yes_button.clicked.connect(self.accept)

        actions.addWidget(no_button)
        actions.addWidget(yes_button)
        layout.addLayout(actions)
        no_button.setFocus()


class ClassifyFilePrompt(QObject):
    """Present one asynchronous file picker and confirmation per backend token."""

    def __init__(self,
                 owner       : QWidget,
                 anchor      : QWidget,
                 on_selected : Callable[[bytes, O[Path]], None],
                 ) -> None:
        """Retain prompt widgets without blocking Relay's queue polling."""
        super().__init__(owner)
        self.owner       = owner
        self.anchor      = anchor
        self.on_selected = on_selected

        self.file_dialog : O[QFileDialog]         = None
        self.popover     : O[ClassifyFilePopover] = None

    def open(self, token: bytes) -> None:
        """Replace older prompt surfaces and open a single-file picker."""
        if self.file_dialog is not None:
            self.file_dialog.reject()
        if self.popover is not None:
            self.popover.reject()

        dialog = QFileDialog(self.owner, 'Select file to classify')
        dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
        dialog.setModal(False)
        dialog.finished.connect(partial(self._file_selected, token, dialog))
        self.file_dialog = dialog
        dialog.open()

    def _file_selected(self,
                       token  : bytes,
                       dialog : QFileDialog,
                       result : int,
                       ) -> None:
        """Cancel a dismissed picker or ask approval for its selected basename."""
        self.file_dialog = None
        paths = dialog.selectedFiles()
        dialog.deleteLater()
        if result != QDialog.DialogCode.Accepted or not paths:
            self.on_selected(token, None)
            return

        path    = Path(paths[0])
        popover = ClassifyFilePopover(self.owner, path.name)
        popover.accepted.connect(partial(self.on_selected, token, path))
        popover.rejected.connect(partial(self.on_selected, token, None))
        popover.finished.connect(self._clear_popover)
        self.popover = popover
        show_top_left_anchored_popover(self.owner, popover, self.anchor)

    def _clear_popover(self, _result: int) -> None:
        """Release the completed confirmation surface."""
        if self.popover is not None:
            self.popover.deleteLater()
        self.popover = None
