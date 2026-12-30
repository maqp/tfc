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
from typing import Optional as O

from PySide6.QtCore import QPoint, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QContextMenuEvent, QKeyEvent, QResizeEvent, QTextCursor
from PySide6.QtWidgets import QApplication, QBoxLayout, QHBoxLayout, QLayout, QPlainTextEdit, QWidget

from src.gui.common.widgets.buttons import ActionButton, IconButton, PrimaryButton
from src.gui.common.widgets.icons import emoji_browser_icon, link_icon
from src.gui.transmitter.main_window.conversation_pane.emoji_picker import EmojiPicker
from src.gui.transmitter.main_window.conversation_pane.emoji_suggestions import EmojiSuggestions


COMPACT_COMPOSER_HEIGHT = 46


class MessageInput(QPlainTextEdit):
    """Message field with emoji suggestions and a keyboard gesture for whispers."""

    whisperSubmitted = Signal()
    returnPressed    = Signal()
    emojiRequested   = Signal()

    def __init__(self) -> None:
        """Create the draft input and its inline emoji suggestions."""
        super().__init__()
        self.setMinimumHeight(COMPACT_COMPOSER_HEIGHT)
        self.setTabChangesFocus(True)
        self.setToolTip('Enter to send; Shift+Enter for a new line; Alt+Enter to whisper')
        self.is_forwarding_message = False
        self.textChanged.connect(self._clear_forwarding_when_empty)
        self.emoji_suggestions = EmojiSuggestions(self)

    def set_forwarded_text(self, text: str) -> None:
        """Keep the forwarded draft as message data until it is cleared."""
        self.is_forwarding_message = bool(text)
        self.setPlainText(text)
        self.moveCursor(QTextCursor.MoveOperation.End)

    def _clear_forwarding_when_empty(self) -> None:
        """Restore command entry after the forwarded draft is cleared or sent."""
        if self.toPlainText() == '':
            self.is_forwarding_message = False

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def contextMenuEvent(self, event: QContextMenuEvent) -> None:
        """Open the standard text actions without a nested Qt event loop."""
        menu = self.createStandardContextMenu(event.pos())
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(event.globalPos())
        event.accept()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep compact text vertically centered like the original single-line field."""
        super().resizeEvent(event)
        text_height      = self.fontMetrics().height() + 2 * int(self.document().documentMargin())
        available_height = self.viewport().height() + self.viewportMargins().top()

        top_margin = max(0, (available_height - text_height + 1) // 2) if self.height() == COMPACT_COMPOSER_HEIGHT else 0
        self.setViewportMargins(0, top_margin, 0, 0)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Handle draft submission and open the emoji browser from the input."""
        if event.key() == Qt.Key.Key_Space and event.modifiers() == Qt.KeyboardModifier.ControlModifier:
            if not event.isAutoRepeat():
                self.emojiRequested.emit()
            event.accept()
            return

        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if event.modifiers() & Qt.KeyboardModifier.AltModifier:
                self.whisperSubmitted.emit()
            elif event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
                super().keyPressEvent(event)
            else:
                self.returnPressed.emit()
            event.accept()
            return

        super().keyPressEvent(event)


class MessageComposer(QWidget):
    """Composer input and action row for the selected recipient."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Presentation and action connections                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    favorite_error = Signal(str)

    def __init__(self,
                 send_message_callback       : Callable[[],       None],
                 send_whisper_callback       : Callable[[],       None],
                 send_file_callback          : Callable[[],       None],
                 open_send_menu_callback     : Callable[[QPoint], None],
                 update_send_button_callback : Callable[...,      None],
                 ) -> None:
        """Create the message composer input and action buttons."""
        super().__init__()
        self.setProperty('role', 'panelFill')
        self.setMinimumHeight(COMPACT_COMPOSER_HEIGHT)
        self._emoji_picker  : O[EmojiPicker]                 = None
        self._get_favorites : O[Callable[[], list[str]]]     = None
        self._set_favorite  : O[Callable[[str, bool], bool]] = None
        self._move_favorite : O[Callable[[str, int], None]]  = None

        self._input_layout = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self._input_layout.setContentsMargins(0, 0, 0, 0)
        self._input_layout.setSpacing(10)
        # Allow dragging below the expanded layout's minimum to restore the compact row.
        self._input_layout.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)

        self.message_input = MessageInput()
        self.message_input.returnPressed.connect(send_message_callback)
        self.message_input.whisperSubmitted.connect(send_whisper_callback)
        self.message_input.emojiRequested.connect(self.toggle_emoji_picker)
        self.message_input.textChanged.connect(
            lambda: update_send_button_callback(self.message_input.toPlainText()))
        self._input_layout.addWidget(self.message_input, stretch=1)

        buttons_row = QWidget(self)
        buttons_row.setProperty('role', 'panelFill')
        buttons_row.setFixedHeight(COMPACT_COMPOSER_HEIGHT)

        buttons_layout = QHBoxLayout(buttons_row)
        buttons_layout.setContentsMargins(0, 0, 0, 0)
        buttons_layout.setSpacing(10)
        buttons_layout.addStretch(1)
        self._input_layout.addWidget(buttons_row, alignment=Qt.AlignmentFlag.AlignBottom)

        self.emoji_button = IconButton('', 'Choose an emoji', icon=emoji_browser_icon())
        self.emoji_button.setObjectName('emojiBrowserButton')
        self.emoji_button.setIconSize(QSize(22, 22))
        self.emoji_button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.emoji_button.clicked.connect(self.toggle_emoji_picker)
        buttons_layout.addWidget(self.emoji_button)

        self.file_button = IconButton('', 'Send file', icon=link_icon())
        self.file_button.setObjectName('attachmentButton')
        self.file_button.setIconSize(QSize(18, 18))
        self.file_button.clicked.connect(send_file_callback)
        buttons_layout.addWidget(self.file_button)

        self.scheduled_button = IconButton('🕒︎', 'Scheduled messages')
        self.scheduled_button.setObjectName('scheduledMessagesButton')
        self.scheduled_button.setAccessibleName('Scheduled messages')
        self.scheduled_button.hide()
        buttons_layout.addWidget(self.scheduled_button)

        self.send_button = PrimaryButton('Send')
        self.send_button.setProperty('role', 'send')
        self.send_button.setProperty('readyToSend', 'false')
        self.send_button.setProperty('sendFlash', 'false')
        self.send_button.clicked.connect(lambda _checked=False: send_message_callback())
        self.send_button.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.send_button.customContextMenuRequested.connect(open_send_menu_callback)
        buttons_layout.addWidget(self.send_button)

        self.cancel_edit_button = ActionButton('Cancel')
        self.submit_edit_button = PrimaryButton('Submit Edit')
        self.submit_edit_button.setObjectName('submitEditButton')
        buttons_layout.addWidget(self.cancel_edit_button)
        buttons_layout.addWidget(self.submit_edit_button)
        self.set_editing_message(False)

        QTimer.singleShot(1000, self, self._prepare_emoji_picker)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Move the expanded input above the bottom buttons, restoring the compact row."""
        expanded_height = 2 * COMPACT_COMPOSER_HEIGHT + self._input_layout.spacing()

        expanded  = event.size().height() >= expanded_height
        direction = QBoxLayout.Direction.TopToBottom if expanded else QBoxLayout.Direction.LeftToRight

        self._input_layout.setDirection(direction)
        super().resizeEvent(event)

    def _prepare_emoji_picker(self) -> EmojiPicker:
        """Start preparing the reusable browser after startup or on an early click."""
        picker = self._emoji_picker
        if picker is None:
            picker = EmojiPicker(self)
            picker.selected         .connect(self.insert_emoji)
            picker.keyboard_selected.connect(self._insert_emoji)
            picker.favorite_error   .connect(self.favorite_error)
            picker.aboutToHide      .connect(self.message_input.setFocus)
            if (self._get_favorites is not None and self._set_favorite is not None
                    and self._move_favorite is not None):
                picker.set_favorite_callbacks(self._get_favorites, self._set_favorite, self._move_favorite)
            self._emoji_picker = picker
        return picker

    def set_favorite_callbacks(self,
                               get_favorites : Callable[[], list[str]],
                               set_favorite  : Callable[[str, bool], bool],
                               move_favorite : Callable[[str, int], None],
                               ) -> None:
        """Attach favorite requests before or after the browser has been prepared."""
        self._get_favorites = get_favorites
        self._set_favorite  = set_favorite
        self._move_favorite = move_favorite
        if self._emoji_picker is not None:
            self._emoji_picker.set_favorite_callbacks(get_favorites, set_favorite, move_favorite)

    def toggle_emoji_picker(self) -> None:
        """Open the emoji grid above its button while preserving the draft caret."""
        if not self.message_input.isEnabled():
            return
        self.message_input.emoji_suggestions.dismiss()
        picker = self._emoji_picker
        if picker is not None and picker.isVisible():
            self.close_emoji_picker()
            return
        picker = self._prepare_emoji_picker()

        picker.adjustSize()
        position = self.emoji_button.mapToGlobal(QPoint(self.emoji_button.width() - picker.width(),
                                                       -picker.height() - 4))
        picker.popup(position)

    def close_emoji_picker(self) -> None:
        """Close emoji choices when the conversation or input availability changes."""
        self.message_input.emoji_suggestions.dismiss()
        if self._emoji_picker is not None:
            self._emoji_picker.close()

    def insert_emoji(self, emoji: str) -> None:
        """Insert at the caret, retaining the browser and its focus on Ctrl-click."""
        keep_open = bool(QApplication.keyboardModifiers() & Qt.KeyboardModifier.ControlModifier)
        self._insert_emoji(emoji, keep_open)

    def _insert_emoji(self, emoji: str, keep_open: bool) -> None:
        """Insert at the draft caret and restore focus when the browser closes."""
        if not self.message_input.isEnabled():
            return
        if not keep_open:
            self.close_emoji_picker()
        self.message_input.insertPlainText(emoji)
        if not keep_open:
            self.message_input.setFocus()

    def set_editing_message(self, editing: bool) -> None:
        """Replace Send with the two message-edit actions."""
        self.send_button.setVisible(not editing)
        self.cancel_edit_button.setVisible(editing)
        self.submit_edit_button.setVisible(editing)
