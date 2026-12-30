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

import re

from typing import Optional as O, cast

from PySide6.QtCore import QEvent, QObject, QPoint, QSignalBlocker, QSize, Qt
from PySide6.QtGui import QFocusEvent, QHideEvent, QKeyEvent, QTextCursor
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QPlainTextEdit, QListWidget, QListWidgetItem, QSizePolicy, QWidget

from src.common.emoji_data import emoji_dict
from src.gui.transmitter.main_window.conversation_pane.emoji_picker import EmojiButton


MAX_EMOJI_SUGGESTIONS = 20
EMOJI_QUERY           = re.compile(r'(?<![\w:/]):(?P<keyword>[a-zA-Z0-9_+\-]+)$')


class EmojiSuggestions(QListWidget):
    """Offer a vertical list of emojis and their main keywords while typing."""

    def __init__(self, message_input: QPlainTextEdit) -> None:
        """Connect draft changes and keyboard choices to the existing input."""
        super().__init__(message_input)
        self._message_input = message_input

        self._buttons   : list[EmojiButton]  = []
        self._dismissed : O[tuple[str, int]] = None

        self.setWindowFlags(Qt.WindowType.ToolTip)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setStyleSheet('QListWidget::item { padding: 0; min-height: 52px; }'
                           'QWidget#emojiSuggestionRow, QLabel { background: transparent; }')
        self.setAccessibleName('Emoji suggestions')
        self.setToolTip('Up/Down to choose; Enter or Tab to insert; Escape to dismiss')
        self.itemClicked.connect(self._choose_item)
        self.hide()

        message_input.textChanged.connect(self._refresh)
        message_input.cursorPositionChanged.connect(self._refresh)
        message_input.selectionChanged.connect(self._refresh)
        message_input.installEventFilter(self)

    def _active_query(self) -> O[re.Match[str]]:
        """Find a complete colon query, excluding selections, URLs, and times."""
        message_input = self._message_input
        if not message_input.isEnabled() or message_input.textCursor().hasSelection():
            return None

        # Qt caret offsets count UTF-16 code units, including both emoji surrogates.
        text   = message_input.toPlainText().encode('utf-16-le', errors='surrogatepass')
        cursor = message_input.textCursor().position() * 2
        before = text[:cursor].decode('utf-16-le', errors='surrogatepass')
        after  = text[cursor:].decode('utf-16-le', errors='surrogatepass')
        if after and (after[0].isalnum() or after[0] in '_+-'):
            return None
        query = EMOJI_QUERY.search(before)
        if query is None or len(query.group('keyword')) < 2:
            return None
        return query

    def _refresh(self) -> None:
        """Show up to twenty matches after two keyword characters, even for broad queries."""
        query   = self._active_query()
        context = (self._message_input.toPlainText(), self._message_input.textCursor().position())
        if context != self._dismissed:
            self._dismissed = None
        if query is None or context == self._dismissed or not self._message_input.hasFocus():
            self.hide()
            return

        keyword = query.group('keyword').casefold().replace('-', '_')
        matches: list[dict[str, tuple[str, str, *tuple[str, ...]]]] = []
        for groups in emoji_dict.values():
            for emoji, variants in groups.items():
                metadata = variants[emoji]
                if any(keyword in word.casefold().replace(' ', '_').replace('-', '_') for word in metadata):
                    matches.append(variants)

        if not matches:
            self.hide()
            return

        # Prefer the visible main keyword over matches found only in other keywords.
        matches.sort(key=lambda group: not next(iter(group.values()))[0].startswith(keyword))
        matches = matches[:MAX_EMOJI_SUGGESTIONS]

        # Keep held buttons and their variant menus alive through redundant signals.
        emojis = [next(iter(variants)) for variants in matches]
        if emojis != [button.text() for button in self._buttons]:
            for button in self._buttons:
                button.close_variants()
            self.clear()
            self._buttons.clear()
            for variants in matches:
                emoji    = next(iter(variants))
                metadata = variants[emoji]

                item = QListWidgetItem(self)
                item.setData(Qt.ItemDataRole.UserRole, emoji)
                item.setData(Qt.ItemDataRole.AccessibleTextRole, metadata[0])
                item.setToolTip(metadata[1])
                item.setSizeHint(QSize(0, 52))

                choice = QWidget(self)
                choice.setObjectName('emojiSuggestionRow')
                layout = QHBoxLayout(choice)
                layout.setContentsMargins(4, 4, 8, 4)
                layout.setSpacing(8)

                button = EmojiButton(variants, choice)
                button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
                button.selected.connect(self._insert)
                self._buttons.append(button)
                layout.addWidget(button)

                label = QLabel(f':{metadata[0]}', choice)
                label.setTextFormat(Qt.TextFormat.PlainText)
                label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
                label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
                layout.addWidget(label, stretch=1)
                self.setItemWidget(item, choice)
            self._select_button(0)
        self._position_list()
        self.show()

    def _position_list(self) -> None:
        """Anchor the list above the draft while keeping it inside the current screen."""
        message_input = self._message_input
        screen        = message_input.screen().availableGeometry()
        width         = min(max(message_input.width(), 240), 480, screen.width())
        height        = min(self.count(), 6) * 52 + 10
        self.resize(width, min(height, screen.height()))

        position = message_input.mapToGlobal(QPoint(0, -self.height() - 4))
        if position.y() < screen.top():
            position = message_input.mapToGlobal(QPoint(0, message_input.height() + 4))
        position.setX(max(screen.left(), min(position.x(), screen.right()  - self.width() + 1)))
        position.setY(max(screen.top(),  min(position.y(), screen.bottom() - self.height() + 1)))
        self.move(position)
        message_input.window().installEventFilter(self)

    def _select_button(self, index: int) -> None:
        """Highlight the keyboard choice while leaving the caret in the input."""
        self.setCurrentRow(index)
        self.scrollTo(self.model().index(index, 0))

    def _choose_item(self, item: QListWidgetItem) -> None:
        """Insert an emoji when its keyword row is clicked."""
        self._insert(item.data(Qt.ItemDataRole.UserRole))

    def dismiss(self) -> None:
        """Hide suggestions until the draft or caret changes again."""
        self._dismissed = (self._message_input.toPlainText(), self._message_input.textCursor().position())
        for button in self._buttons:
            button.close_variants()
        self.hide()

    def hideEvent(self, event: QHideEvent) -> None:
        """Cancel held buttons and their variant menus when the list disappears."""
        for button in self._buttons:
            button.close_variants()
        super().hideEvent(event)

    def _insert(self, emoji: str) -> None:
        """Replace only the active query and preserve the input's undo history."""
        query = self._active_query()
        if query is None or not self.isVisible():
            return

        message_input = self._message_input
        length        = len(query.group())
        start         = message_input.textCursor().position() - length
        self.dismiss()
        with QSignalBlocker(message_input):
            cursor = message_input.textCursor()
            cursor.setPosition(start)
            cursor.setPosition(start + length, QTextCursor.MoveMode.KeepAnchor)
            message_input.setTextCursor(cursor)
        message_input.insertPlainText(emoji)
        message_input.setFocus()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Consume suggestion keys before they can submit a message or whisper."""
        if watched is not self._message_input:
            if (watched is self._message_input.window() and self.isVisible()
                    and event.type() in (QEvent.Type.Move, QEvent.Type.Resize, QEvent.Type.WindowDeactivate)
                    and QApplication.activePopupWidget() is None):
                self.dismiss()
            return super().eventFilter(watched, event)

        if event.type() == QEvent.Type.EnabledChange and not self._message_input.isEnabled():
            self.dismiss()
        elif event.type() == QEvent.Type.FocusIn:
            self._refresh()
        elif event.type() == QEvent.Type.Hide:
            self.dismiss()
        elif event.type() == QEvent.Type.FocusOut:
            popup = QApplication.activePopupWidget()

            # A variant menu is a separate window, parented to its emoji button.
            popup_parent = popup.parentWidget() if popup is not None else None
            if (cast(QFocusEvent, event).reason() != Qt.FocusReason.PopupFocusReason
                    and (popup_parent is None or not self.isAncestorOf(popup_parent))):
                self.dismiss()
        if event.type() != QEvent.Type.KeyPress or not self.isVisible():
            return super().eventFilter(watched, event)

        key_event = cast(QKeyEvent, event)
        key       = key_event.key()
        if key == Qt.Key.Key_Escape:
            self.dismiss()
        elif key in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Tab):
            self._insert(self._buttons[self.currentRow()].text())
        elif (key in (Qt.Key.Key_Up, Qt.Key.Key_Down)
              and key_event.modifiers() == Qt.KeyboardModifier.NoModifier):
            step = -1 if key == Qt.Key.Key_Up else 1
            self._select_button((self.currentRow() + step) % len(self._buttons))
        else:
            return super().eventFilter(watched, event)
        event.accept()
        return True
