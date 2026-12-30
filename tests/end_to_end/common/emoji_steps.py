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

import hashlib
import time

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import cast, Optional as O

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QContextMenuEvent, QCursor, QKeySequence, QTextCursor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QMenu, QPushButton

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.database.db_emoji_favorites import EmojiFavorites
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.transmitter.main_window.conversation_pane.emoji_picker import EmojiButton, EmojiPicker, FavoriteEmojiButton
from src.gui.transmitter.main_window.conversation_pane.emoji_suggestions import EmojiSuggestions
from src.gui.transmitter.main_window.conversation_pane.message_composer import MessageInput
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX
from tests.end_to_end.common.e2e_settings import GUI_RENDER_TIMEOUT_SECONDS
from tests.end_to_end.common.gui_input import focus_widget
from tests.end_to_end.common.preview_steps import MessagePreviewSteps
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import MsgDir, User


# noinspection PyProtectedMember
class EmojiBrowserSteps(MessagePreviewSteps):
    """Exercise emoji drafts, selection gestures, and exact delivered/stored Unicode."""

    def emoji_conversation(self) -> tuple[WindowUID, str]:
        """Resolve the full profile-owned contact or group used by the emoji fixture."""
        own  = self.preview_profile()
        peer = self.required_record(self.expected_target, 'address')['address']
        if self.expected_setting == 'contact':
            return WindowUID.for_profile_contact(own, OnionPublicKeyContact.from_onion_address(peer)), peer
        if self.expected_setting == 'group':
            group_id = self.required_record(User.Alice, 'group')['id']
            return WindowUID.for_profile_group(own, GroupID.from_string(group_id)), GROUP_SELECTOR_PREFIX + group_id
        raise AssertionError('The emoji fixture requires a contact or group composer')

    def open_emoji_browser(self) -> EmojiPicker:
        """Open through the composer button while retaining the exact draft, caret, and selection."""
        composer = self.window.transmitter._conversation_page.conversation_pane.composer
        field    = composer.message_input
        before   = (field.toPlainText(), field.textCursor().position(),
                    field.textCursor().selectionStart(), field.textCursor().selectedText())
        QTest.mouseClick(composer.emoji_button, Qt.MouseButton.LeftButton)
        picker: O[EmojiPicker] = composer._emoji_picker
        if picker is None or not picker.isVisible():
            raise AssertionError('The composer emoji button did not open its real browser')
        if (field.toPlainText(), field.textCursor().position(),
            field.textCursor().selectionStart(), field.textCursor().selectedText()) != before:
            raise AssertionError('Opening the emoji browser changed the draft or its insertion position')
        return picker

    @staticmethod
    def select_emoji_category(
            picker   : EmojiPicker,
            category : str,
            ) -> int:
        """Choose the exact category through its visible navigation row."""
        rows = [row for row in range(picker.categories.count()) if picker.categories.item(row).text() == category]
        if len(rows) != 1:
            raise AssertionError('The emoji browser did not have a unique requested category')
        item = picker.categories.item(rows[0])
        # A preloaded popup can still have a pending update to the grid's scroll range.
        QCoreApplication.sendPostedEvents(picker.emoji_scroll, QEvent.Type.LayoutRequest)
        picker.categories.scrollToItem(item)
        QTest.mouseClick(picker.categories.viewport(), Qt.MouseButton.LeftButton,
                         pos=picker.categories.visualItemRect(item).center())
        if not picker.isVisible():
            raise AssertionError(f'Clicking category {category!r} closed the emoji browser')
        if picker.categories.currentRow() != rows[0]:
            raise AssertionError(f'Clicking category {category!r} selected row {picker.categories.currentRow()} '
                                 f'instead of row {rows[0]}')
        return rows[0]

    def click_browser_emoji(
            self,
            picker   : EmojiPicker,
            category : str,
            emoji    : str,
            *,
            control  : bool = False,
            ) -> None:
        """Click a visible generic emoji, optionally holding the real Control key."""
        row = self.select_emoji_category(picker, category)

        buttons = [button for button in picker._sections[row].findChildren(EmojiButton) if button.text() == emoji]
        if len(buttons) != 1:
            raise AssertionError('The requested generic emoji was not unique in its category')
        button   = buttons[0]
        viewport = picker.emoji_scroll.viewport()
        if not viewport.rect().contains(button.mapTo(viewport, button.rect().center())):
            raise AssertionError('Category navigation did not expose the emoji button to a real mouse click')
        if control:
            # Window-level events also update Qt's modifier state read by the composer.
            QTest.keyPress(picker.windowHandle(), Qt.Key.Key_Control, Qt.KeyboardModifier.ControlModifier)
            try:
                if not QApplication.keyboardModifiers() & Qt.KeyboardModifier.ControlModifier:
                    raise AssertionError('The emoji browser did not receive the held Control key')
                QTest.mouseClick(button, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.ControlModifier)
            finally:
                QTest.keyRelease(picker.windowHandle(), Qt.Key.Key_Control)
        else:
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)

    def check_emoji_draft(
            self,
            picker : EmojiPicker,
            text   : str,
            caret  : int,
            *,
            opened : bool = False,
            ) -> None:
        """Require exact text and UTF-16 caret position, plus input focus after closing the browser."""
        field = self.window.transmitter._conversation_page.message_input
        if (field.toPlainText() != text or field.textCursor().position() != caret or field.textCursor().selectedText()
                or picker.isVisible() != opened):
            raise AssertionError('Emoji insertion changed surrounding text, the caret, selection, or browser lifetime')
        if not opened and self.window.focusWidget() is not field:
            raise AssertionError('Closing the emoji browser did not restore composer focus')

    @staticmethod
    def search_emojis(picker: EmojiPicker, query: str) -> None:
        """Replace the search using the focused Search emojis field."""
        if not picker.search.hasFocus():
            raise AssertionError('The emoji browser did not focus Search emojis')
        QTest.keyClick(picker.search, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(picker.search, query)
        if picker.search.text() != query:
            raise AssertionError(f'Search emojis did not accept {query!r}')

    @staticmethod
    def check_emoji_search_categories(picker: EmojiPicker, expected: list[str]) -> None:
        """Compare the category menu and the section headings shown for a search."""
        items = [picker.categories.item(row) for row in range(picker.categories.count())]
        menu  = [item.text() for item in items if not item.isHidden()]
        grid  = [item.text() for item, section in zip(items, picker._sections) if not section.isHidden()]
        if menu != expected or grid != expected:
            raise AssertionError(f'Search categories were {menu!r} in the menu and {grid!r} in the grid, '
                                 f'expected {expected!r}')

    def choose_emoji_search_results(self, picker: EmojiPicker) -> None:
        """Check empty and cleared searches, then insert two results with the arrow and Enter keys."""
        categories = [picker.categories.item(row).text() for row in range(picker.categories.count())]
        self.search_emojis(picker, 'no matching emoji zzq')
        self.check_emoji_search_categories(picker, [])
        QTest.keyClick(picker.search, Qt.Key.Key_Down)
        QTest.keyClick(picker.search, Qt.Key.Key_Return)
        self.check_emoji_draft(picker, 'left right', 5, opened=True)
        QTest.keyClick(picker.search, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClick(picker.search, Qt.Key.Key_Backspace)
        if picker.search.text():
            raise AssertionError('Clearing Search emojis left search text behind')
        self.check_emoji_search_categories(picker, categories)

        self.search_emojis(picker, 'CAT FACE')
        self.check_emoji_search_categories(picker, ['Smileys & Emotion', 'Animals & Nature'])
        for key in (Qt.Key.Key_Right, Qt.Key.Key_Down, Qt.Key.Key_Down, Qt.Key.Key_Left):
            QTest.keyClick(picker.search, key)
        QTest.keyClick(picker.search, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
        self.check_emoji_draft(picker, 'left 🐱right', 7, opened=True)
        if not picker.search.hasFocus() or picker.search.text() != 'CAT FACE':
            raise AssertionError('Ctrl+Enter lost the active emoji search')
        QTest.keyClick(picker.search, Qt.Key.Key_Right)
        QTest.keyClick(picker.search, Qt.Key.Key_Return)
        self.check_emoji_draft(picker, 'left 🐱🐯right', 9)

    def choose_emoji_skin_tone_with_keys(self, picker: EmojiPicker) -> None:
        """Open the thumbs-up skin tones and insert the medium tone with the keyboard."""
        self.search_emojis(picker, 'thumbs up')
        self.check_emoji_search_categories(picker, ['People & Body'])
        QTest.keyClick(picker.search, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        popup = QApplication.activePopupWidget()
        if popup is None or popup is picker:
            raise AssertionError('Alt+Enter did not open the skin tones')
        menu = cast(QMenu, popup)
        for _ in range(3):
            QTest.keyClick(menu, Qt.Key.Key_Right)
        QTest.keyClick(menu, Qt.Key.Key_Return)
        self.check_emoji_draft(picker, 'left 👍🏽right', 9)
        if menu.isVisible():
            raise AssertionError('Selecting a skin tone left its menu open')

    def exercise_emoji_browser(self) -> None:
        """Browse categories and insert at a caret/selection in the exact selected contact or group."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        uid, selector = self.emoji_conversation()
        self.click_profile(self.preview_profile().public_bytes_raw.hex())
        self._click_settings_recipient(selector)

        def start() -> None:
            """Capture message stores before editing a draft through the browser."""
            baseline = self.forwarding_state()
            field    = tx.message_input
            if self.expected_method == 'selection':
                # Set the active Qt window before checking that the picker returns focus.
                QApplication.setActiveWindow(self.window)
            field.setFocus()
            field.selectAll()
            QTest.keyClicks(field, 'start REPLACE end' if self.expected_method in ('control', 'selection') else 'left right')
            if self.expected_method in ('control', 'selection'):
                cursor = field.textCursor()
                cursor.setPosition(6)
                cursor.setPosition(13, QTextCursor.MoveMode.KeepAnchor)
                field.setTextCursor(cursor)
            else:
                cursor = field.textCursor()
                cursor.setPosition(5)
                field.setTextCursor(cursor)
            picker = self.open_emoji_browser()

            def browse() -> None:
                """Use only real category, scrollbar, emoji, and dismissal controls."""
                selected          = QSignalSpy(picker.selected)
                keyboard_selected = QSignalSpy(picker.keyboard_selected)
                scrollbar         = picker.emoji_scroll.verticalScrollBar()

                keyboard_choices: list[list[str | bool]] = []
                if self.expected_method == 'control':
                    self.click_browser_emoji(picker, 'Smileys & Emotion', '😀', control=True)
                    self.check_emoji_draft(picker, 'start 😀 end', 8, opened=True)
                    self.click_browser_emoji(picker, 'Animals & Nature', '🐱', control=True)
                    self.check_emoji_draft(picker, 'start 😀🐱 end', 10, opened=True)
                    self.click_browser_emoji(picker, 'Smileys & Emotion', '😀')
                    self.check_emoji_draft(picker, 'start 😀🐱😀 end', 12)
                    wanted = ['😀', '🐱', '😀']
                elif self.expected_method == 'selection':
                    self.click_browser_emoji(picker, 'Smileys & Emotion', '😀')
                    self.check_emoji_draft(picker, 'start 😀 end', 8)
                    QTest.keySequence(field, QKeySequence.StandardKey.Undo)
                    if field.toPlainText() != 'start REPLACE end':
                        raise AssertionError('Undo did not restore the replaced draft text')
                    if picker.isVisible():
                        raise AssertionError('Undo reopened the emoji browser')
                    if not field.hasFocus():
                        raise AssertionError('Undo lost composer keyboard focus')
                    QTest.keySequence(field, QKeySequence.StandardKey.Redo)
                    self.check_emoji_draft(picker, 'start 😀 end', 8)
                    QTest.keyClicks(field, '?')
                    self.check_emoji_draft(picker, 'start 😀? end', 9)
                    wanted = ['😀']
                elif self.expected_method == 'insert':
                    self.select_emoji_category(picker, 'Flags')
                    if scrollbar.value() <= 0:
                        raise AssertionError('Selecting Flags did not scroll the emoji grid')
                    QTest.keyClick(scrollbar, Qt.Key.Key_Home)
                    if scrollbar.value() or picker.categories.currentRow() != 0:
                        raise AssertionError('Manual scrolling to the top did not select Favorites')
                    QTest.keyClick(scrollbar, Qt.Key.Key_End)
                    if scrollbar.value() != scrollbar.maximum() or picker.categories.currentItem().text() != 'Flags':
                        raise AssertionError('Manual scrolling to the bottom did not select Flags')
                    self.click_browser_emoji(picker, 'Animals & Nature', '🐱')
                    self.check_emoji_draft(picker, 'left 🐱right', 7)
                    QTest.keyClicks(field, '!')
                    self.check_emoji_draft(picker, 'left 🐱!right', 8)
                    field.selectAll()
                    QTest.keyClicks(field, 'prefix REPLACE suffix')
                    selection = field.textCursor()
                    selection.setPosition(7)
                    selection.setPosition(14, QTextCursor.MoveMode.KeepAnchor)
                    field.setTextCursor(selection)
                    self.open_emoji_browser()
                    self.click_browser_emoji(picker, 'Smileys & Emotion', '😀')
                    self.check_emoji_draft(picker, 'prefix 😀 suffix', 9)
                    QTest.keyClicks(field, '?')
                    self.check_emoji_draft(picker, 'prefix 😀? suffix', 10)
                    for method in ('escape', 'button'):
                        if self.open_emoji_browser() is not picker:
                            raise AssertionError('Reopening created a second browser instead of reusing the prepared grid')
                        if method == 'escape':
                            QTest.keyClick(picker, Qt.Key.Key_Escape)
                        else:
                            QTest.mouseClick(tx.conversation_pane.composer.emoji_button, Qt.MouseButton.LeftButton)
                        self.check_emoji_draft(picker, 'prefix 😀? suffix', 10)
                    wanted = ['🐱', '😀']
                elif self.expected_method == 'search':
                    self.choose_emoji_search_results(picker)
                    wanted           = []
                    keyboard_choices = [['🐱', True], ['🐯', False]]
                elif self.expected_method == 'keyboard_tone':
                    self.choose_emoji_skin_tone_with_keys(picker)
                    wanted           = []
                    keyboard_choices = [['👍🏽', False]]
                elif self.expected_method == 'escape_search':
                    self.search_emojis(picker, 'finland flag')
                    self.check_emoji_search_categories(picker, ['Flags'])
                    QTest.keyClick(picker.search, Qt.Key.Key_Escape)
                    self.check_emoji_draft(picker, 'left right', 5)
                    QTest.keyClicks(field, '!')
                    self.check_emoji_draft(picker, 'left !right', 6)
                    wanted = []
                else:
                    raise AssertionError('Unknown emoji-browser journey')
                if selected.count() != len(wanted) or [selected.at(index)[0] for index in range(selected.count())] != wanted:
                    raise AssertionError('Browsing/dismissal inserted extra emojis or reordered explicit choices')
                if [keyboard_selected.at(index) for index in range(keyboard_selected.count())] != keyboard_choices:
                    raise AssertionError('Keyboard browsing inserted extra emojis or changed the requested popup behavior')

                def unchanged() -> None:
                    """Keep conversation identities and message stores unchanged after all GUI events settle."""
                    if (self.forwarding_state() != baseline or tx.selected_address != selector
                            or rx._conversation_state.active_uid != uid.raw_bytes.hex()):
                        raise AssertionError('Emoji browsing sent a message or changed conversation identity/history')
                    field.clear()
                    self.finish_command()

                self.later(unchanged)

            self.wait('emoji browser finished loading its real grid',
                      lambda: picker.categories.isEnabled() and not picker._load_timer.isActive(), browse)

        self.wait('emoji recipient selected on Source and Receiver',
                  lambda: tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex(), start)

    def send_browser_emoji(self) -> None:
        """Select an exact catalog or favorite sequence through its visible controls, then send it."""
        tx = self.window.transmitter._conversation_page
        uid, selector = self.emoji_conversation()
        if (tx.selected_address != selector or not tx.send_button.isEnabled()
                or self.window.receiver._conversation_page._conversation_state.active_uid != uid.raw_bytes.hex()):
            raise AssertionError('The emoji message requires its exact recipient selected on both endpoints')
        field = tx.message_input
        if field.toPlainText():
            raise AssertionError('The emoji message requires an empty draft')
        QTest.keyClicks(field, self.expected_keep)
        picker = self.open_emoji_browser()

        def select() -> None:
            """Locate the requested catalog or saved-favorite entry through category navigation."""
            if self.expected_method == 'favorite':
                button = self.emoji_browser_button(picker, self.expected_value, favorite=True)
                if not isinstance(button, FavoriteEmojiButton):
                    raise AssertionError('Sending a favorite requires a saved entry in the Favorites section')
            else:
                matches: list[tuple[int, EmojiButton]] = []
                for row, section in enumerate(picker._sections):
                    if row == 0:  # Favorites are a separate copy of catalog choices.
                        continue
                    for candidate in section.findChildren(EmojiButton):
                        if self.expected_value in candidate._variants:
                            matches.append((row, candidate))
                if len(matches) != 1:
                    raise AssertionError('The expected emoji sequence has no unique generic catalog entry')
                row, button = matches[0]
                self.select_emoji_category(picker, picker.categories.item(row).text())
                picker.emoji_scroll.ensureWidgetVisible(button)
                viewport = picker.emoji_scroll.viewport()
                if not viewport.rect().contains(button.mapTo(viewport, button.rect().center())):
                    raise AssertionError('The emoji gesture target is outside the visible grid')
            selected = QSignalSpy(picker.selected)

            def send() -> None:
                """Require one exact insertion before submitting and checking its outgoing Receiver copy."""
                inserted = self.expected_keep + self.expected_value
                caret    = len(inserted.encode('utf-16-le')) // 2
                self.check_emoji_draft(picker, inserted, caret)
                if selected.count() != 1 or selected.at(0) != [self.expected_value]:
                    raise AssertionError('The emoji gesture inserted a generic fallback, duplicate, or different sequence')
                QTest.keyClicks(field, ' done')
                if field.toPlainText() != self.expected_text:
                    raise AssertionError('Continued typing changed the selected Unicode sequence')
                QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
                if field.toPlainText() or tx.status_text != 'Message queued':
                    raise AssertionError('The emoji message was not queued through the composer')
                self.check_emoji_delivery()

            def choose_variant() -> None:
                """Release a completed hold without inserting its generic emoji, then click the exact skin tone."""
                if self.expected_method == 'hold':
                    QTest.mouseRelease(button, Qt.MouseButton.LeftButton)
                menu = button._variant_menu
                if (menu is None or not menu.isVisible() or not picker.isVisible()
                        or field.toPlainText() != self.expected_keep or selected.count()):
                    raise AssertionError('Opening skin tones closed the browser or inserted before a choice')
                choices = [choice for choice in menu.findChildren(QPushButton)
                           if choice.text() == self.expected_value]
                if len(choices) != 1:
                    raise AssertionError('The skin-tone menu has no unique exact requested choice')
                QTest.mouseClick(choices[0], Qt.MouseButton.LeftButton)
                if menu.isVisible():
                    raise AssertionError('The skin-tone menu remained open after insertion')
                send()

            if self.expected_method in ('click', 'favorite'):
                if button.text() != self.expected_value:
                    raise AssertionError('A normal click requires the exact requested emoji sequence')
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                send()
            elif self.expected_method == 'hold':
                QTest.mousePress(button, Qt.MouseButton.LeftButton)
                if not button.isDown() or not button._hold_timer.isActive():
                    raise AssertionError('Pressing the emoji did not start its normal hold timer')
                self.wait('held emoji opened its real skin-tone menu',
                          lambda: button._variant_menu is not None and button._variant_menu.isVisible(), choose_variant)
            elif self.expected_method == 'right':
                QTest.mouseClick(button, Qt.MouseButton.RightButton)
                position = button.rect().center()
                # The offscreen platform does not synthesize mouse context-menu events.
                QApplication.sendEvent(button, QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                                                 button.mapToGlobal(position)))
                choose_variant()
            else:
                raise AssertionError('Unknown emoji selection gesture')

        self.wait('emoji delivery browser finished loading its real grid',
                  lambda: picker.categories.isEnabled() and not picker._load_timer.isActive(), select)

    def check_emoji_delivery(self) -> None:
        """Require one byte-for-byte Unicode copy in the correct live and encrypted Receiver histories."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        uid, selector = self.emoji_conversation()

        def delivered() -> bool:
            """Poll the real encrypted log writer and reject duplicates, wrong direction, or cross-chat copies."""
            state = rx._conversation_state
            if tx.selected_address != selector or state.active_uid != uid.raw_bytes.hex():
                raise AssertionError('Emoji delivery changed the selected conversation')
            live: list[MessageDisplay]  = state.live_messages_by_uid.get(uid.raw_bytes.hex(), [])
            saved: list[MessageDisplay] = rx._backend.load_message_history(uid.raw_bytes.hex())

            copies: list[bytes] = []
            for rows in (live, saved):
                matches = [row for row in rows if row.content == self.expected_text]
                if len(matches) > 1:
                    raise AssertionError('Emoji delivery produced duplicate messages')
                if not matches:
                    return False
                message = matches[0]
                if (message.is_from_user != (self.expected_direction == MsgDir.Outgoing)
                        or message.system or message.whisper or not message.message_id):
                    raise AssertionError('The emoji message lost its direction or normal-message identity')
                copies.append(message.message_id)
            if copies[0] != copies[1]:
                raise AssertionError('Saved emoji history changed the live message identity')
            for other_uid, rows in state.live_messages_by_uid.items():
                if other_uid != uid.raw_bytes.hex() and any(row.content == self.expected_text for row in rows):
                    raise AssertionError('An emoji message appeared in a different conversation')
            return True

        self.wait('exact emoji message reached live and encrypted Receiver history', delivered, self.finish_command)

    def check_emoji_history(self) -> None:
        """Check complete ordered Unicode content and directions after resetting and loading through the GUI."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        uid, selector = self.emoji_conversation()
        if tx.selected_address != selector or rx._conversation_state.active_uid != uid.raw_bytes.hex():
            raise AssertionError('Emoji history loaded into a different conversation')
        histories: dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]] = {
            'source': tx._stored_message_history_by_uid.get(tx.message_history_uid(selector), []),
            'receiver': rx._conversation_state.rendered_messages,
            'saved_receiver': rx._backend.load_message_history(uid.raw_bytes.hex()),
        }
        prefix = f'emoji-{self.expected_setting} {self.side} '
        for name, history in histories.items():
            messages = [row for row in history if not row.system and not row.event]
            wanted   = self.expected_order
            if name == 'source':
                wanted = [text for text in wanted if text.startswith(prefix)]
            if [row.content for row in messages] != wanted:
                raise AssertionError(f'{name} emoji history lost exact Unicode, order, or message count')
            for row in messages:
                if row.is_from_user != row.content.startswith(prefix) or row.whisper or not row.message_id:
                    raise AssertionError(f'{name} emoji history lost direction or normal-message identity')
        self.finish_command()

    def type_emoji_query(
            self,
            prefix : str,
            query  : str,
            suffix : str,
            ) -> EmojiSuggestions:
        """Paste a possibly non-BMP prefix, then type an ASCII query before an existing suffix."""
        field: MessageInput = self.window.transmitter._conversation_page.message_input
        field.clear()
        QApplication.clipboard().setText(prefix)
        QTest.keyClick(field, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(field, suffix)
        cursor = field.textCursor()
        cursor.setPosition(len(prefix.encode('utf-16-le')) // 2)
        field.setTextCursor(cursor)
        QTest.keyClicks(field, query)
        if field.toPlainText() != prefix + query + suffix:
            raise AssertionError('Typing a colon query changed surrounding draft text')
        return field.emoji_suggestions

    def check_emoji_suggestion_choice(self) -> None:
        """Navigate real matches and replace only the keyword, retaining focus and the undo/redo history."""
        field: MessageInput = self.window.transmitter._conversation_page.message_input

        prefix      = '😀 Before '
        query       = ':grinning'
        suffix      = ' after'
        suggestions = self.type_emoji_query(prefix, query, suffix)
        if not suggestions.isVisible() or suggestions.count() < 3 or suggestions.currentRow() != 0:
            raise AssertionError('Typing a complete keyword did not open several suggestions with the first selected')
        if suggestions.item(0).data(Qt.ItemDataRole.UserRole) != '😀':
            raise AssertionError('The grinning query did not prefer the emoji with that primary name')
        for key, row in ((Qt.Key.Key_Up, suggestions.count() - 1), (Qt.Key.Key_Down, 0),
                         (Qt.Key.Key_Down, 1), (Qt.Key.Key_Down, 2), (Qt.Key.Key_Up, 1)):
            QTest.keyClick(field, key)
            if (suggestions.currentRow() != row or field.toPlainText() != prefix + query + suffix
                    or not field.hasFocus() or not suggestions.isVisible()):
                raise AssertionError('Suggestion arrows failed to wrap/select without changing the draft or focus')
        if suggestions.item(1).data(Qt.ItemDataRole.UserRole) != '😃':
            raise AssertionError('The second grinning suggestion was not the expected distinct choice')

        method = self.expected_method
        if method in ('return', 'enter', 'tab', 'alt_return'):
            key = {'return': Qt.Key.Key_Return, 'enter': Qt.Key.Key_Enter,
                   'tab': Qt.Key.Key_Tab, 'alt_return': Qt.Key.Key_Return}[method]
            modifiers = Qt.KeyboardModifier.AltModifier if method == 'alt_return' else Qt.KeyboardModifier.NoModifier
            QTest.keyClick(field, key, modifiers)
        elif method == 'row':
            item     = suggestions.item(1)
            position = suggestions.visualItemRect(item).center()
            # Exercise the keyword row separately from its emoji button on the left.
            position.setX(suggestions.visualItemRect(item).right() - 12)
            QTest.mouseClick(suggestions.viewport(), Qt.MouseButton.LeftButton, pos=position)
        elif method == 'button':
            QTest.mouseClick(suggestions._buttons[1], Qt.MouseButton.LeftButton)
        else:
            raise AssertionError('Unknown suggestion insertion gesture')

        inserted = prefix + '😃' + suffix
        caret    = len((prefix + '😃').encode('utf-16-le')) // 2
        if (field.toPlainText() != inserted or field.textCursor().position() != caret or field.textCursor().hasSelection()
                or suggestions.isVisible() or not field.hasFocus()):
            raise AssertionError('Suggestion insertion changed surrounding text, caret, selection, visibility, or focus')
        QTest.keySequence(field, QKeySequence.StandardKey.Undo)
        if field.toPlainText() != prefix + query + suffix:
            raise AssertionError('Undo did not restore just the replaced colon keyword')
        QTest.keySequence(field, QKeySequence.StandardKey.Redo)
        if field.toPlainText() != inserted or field.textCursor().position() != caret or suggestions.isVisible():
            raise AssertionError('Redo did not restore the exact emoji insertion and caret')
        QTest.keyClicks(field, '?')
        if field.toPlainText() != prefix + '😃?' + suffix or not field.hasFocus():
            raise AssertionError('Typing after a suggestion did not continue at its saved insertion position')

    def check_emoji_query_boundaries(self) -> None:
        """Exclude URLs, times, incomplete words, and selected draft text."""
        field: MessageInput = self.window.transmitter._conversation_page.message_input
        excluded = (':', ':g', ':zzzz_no_emoji_match', 'name:grinning', 'https://host/:grinning',
                    'https://host:8080', '10:30', '::grinning')
        for prefix in ('', '😀 Before '):
            for query in excluded:
                suggestions = self.type_emoji_query(prefix, query, '')
                if suggestions.isVisible() or not field.hasFocus():
                    raise AssertionError('A URL, time, short/unmatched keyword, or ineligible colon opened suggestions')
            for suffix in ('ning after', '_after', '+after', '-after'):
                suggestions = self.type_emoji_query(prefix, ':grin', suffix)
                if suggestions.isVisible():
                    raise AssertionError('A caret inside an unfinished keyword opened suggestions')

        suggestions = self.type_emoji_query('😀 Before ', ':HEART-EYES', ' after')
        if not suggestions.isVisible() or suggestions.item(0).data(Qt.ItemDataRole.UserRole) != '😍':
            raise AssertionError('A case-insensitive hyphenated keyword after a surrogate pair did not match')
        field.selectAll()
        if suggestions.isVisible():
            raise AssertionError('Selecting draft text left unrelated suggestions active')

    def check_emoji_query_escape(self) -> None:
        """Dismiss matching suggestions and reopen them only after the query changes."""
        field: MessageInput = self.window.transmitter._conversation_page.message_input

        suggestions = self.type_emoji_query('😀 Before ', ':grinnin', ' after')
        before      = (field.toPlainText(), field.textCursor().position())
        if not suggestions.isVisible():
            raise AssertionError('The Escape probe did not start with visible suggestions')
        QTest.keyClick(field, Qt.Key.Key_Escape)
        if suggestions.isVisible() or (field.toPlainText(), field.textCursor().position()) != before or not field.hasFocus():
            raise AssertionError('Escape changed the query, caret, or focus instead of dismissing suggestions')
        QTest.keyClicks(field, 'g')
        if not suggestions.isVisible() or suggestions.item(0).data(Qt.ItemDataRole.UserRole) != '😀':
            raise AssertionError('Changing a dismissed query did not reopen its matching suggestions')
        QTest.keyClick(field, Qt.Key.Key_Escape)

    def exercise_emoji_suggestions(self) -> None:
        """Run one suggestion journey in a real enabled composer without emitting send or whisper signals."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        field: MessageInput = tx.message_input

        uid, selector = self.emoji_conversation()
        self.click_profile(self.preview_profile().public_bytes_raw.hex())
        self._click_settings_recipient(selector)

        def focus() -> None:
            """Give the real input active-window focus so its ordinary query observer can show suggestions."""
            focus_widget(field)
            exercise()

        def exercise() -> None:
            """Drive only input events while observing submission signals and unchanged message stores."""
            baseline  = self.forwarding_state()
            submitted = QSignalSpy(field.returnPressed)
            whispered = QSignalSpy(field.whisperSubmitted)
            if self.expected_method == 'boundaries':
                self.check_emoji_query_boundaries()
                self.check_emoji_query_escape()
            elif self.expected_method == 'queries':
                self.check_emoji_query_boundaries()
            elif self.expected_method == 'escape':
                self.check_emoji_query_escape()
            else:
                self.check_emoji_suggestion_choice()
            draft = (field.toPlainText(), field.textCursor().position())

            def unchanged() -> None:
                """Check settled GUI events did not submit, reopen choices, or change either conversation/history."""
                if (submitted.count() or whispered.count() or self.forwarding_state() != baseline
                        or tx.selected_address != selector or rx._conversation_state.active_uid != uid.raw_bytes.hex()
                        or (field.toPlainText(), field.textCursor().position()) != draft or field.emoji_suggestions.isVisible()
                        or not field.hasFocus()):
                    raise AssertionError('Emoji suggestions submitted a message/whisper or changed settled draft/history')
                field.clear()
                self.finish_command()

            self.later(unchanged)

        self.wait('suggestion recipient selected on Source and Receiver',
                  lambda: tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex(), focus)

    def open_emoji_choices_for_dismissal_test(self, ready: Callable[[EmojiButton], None]) -> None:
        """Open real browser/suggestion choices and retain a button for a delayed-selection probe."""
        field = self.window.transmitter._conversation_page.message_input
        if self.expected_method == 'browser':
            field.clear()
            QTest.keyClicks(field, 'stale draft')
            cursor = field.textCursor()
            cursor.setPosition(6)
            field.setTextCursor(cursor)
            picker = self.open_emoji_browser()

            def loaded() -> None:
                """Expose a real catalog choice after the incremental grid finishes loading."""
                ready(self.emoji_browser_button(picker, '😀'))

            self.wait('emoji browser finished loading',
                      lambda: picker.categories.isEnabled() and not picker._load_timer.isActive(), loaded)
        elif self.expected_method == 'suggestions':
            suggestions = self.type_emoji_query('stale ', ':grinning', ' draft')
            if not suggestions.isVisible() or suggestions._buttons[0].text() != '😀':
                raise AssertionError('The dismissal test requires visible matching emoji suggestions')
            ready(suggestions._buttons[0])
        else:
            raise AssertionError('Unknown emoji chooser')

    def check_emoji_menu_dismissal(self) -> None:
        """Retire open emoji choices on selection/blocking and reject delayed choices while disabled."""
        tx       = self.window.transmitter._conversation_page
        rx       = self.window.receiver._conversation_page
        composer = tx.conversation_pane.composer

        field: MessageInput = tx.message_input

        uid, selector = self.emoji_conversation()
        destination   = self.expected_value
        if destination not in ('conversation', 'system_log', 'block'):
            raise AssertionError('Unknown action for dismissing emoji choices')
        if destination == 'block' and self.expected_setting != 'contact':
            raise AssertionError('The blocking probe requires a direct contact')
        group_id = self.required_record(User.Alice, 'group')['id']

        other_selector = (GROUP_SELECTOR_PREFIX + group_id if self.expected_setting == 'contact'
                          else self.required_record(self.expected_target, 'address')['address'])
        other_uid = (WindowUID.for_profile_group(self.preview_profile(), GroupID.from_string(group_id))
                     if self.expected_setting == 'contact' else self.blocking_contact_uid())
        self.click_profile(self.preview_profile().public_bytes_raw.hex())
        self._click_settings_recipient(selector)

        def choices_closed() -> bool:
            """Require both reusable chooser surfaces to be hidden."""
            picker = composer._emoji_picker
            return not field.emoji_suggestions.isVisible() and (picker is None or not picker.isVisible())

        def start() -> None:
            """Observe submissions and histories before opening choices in the composer."""
            baseline  = self.forwarding_state()
            submitted = QSignalSpy(field.returnPressed)
            whispered = QSignalSpy(field.whisperSubmitted)
            events    = self.blocking_relay_events()

            def recovered() -> None:
                """Keep dismissed choices closed on return and allow a fresh explicit insertion."""
                if not choices_closed() or not field.isEnabled() or not composer.emoji_button.isEnabled():
                    raise AssertionError('Returning/unblocking reopened stale choices or left the composer disabled')
                field.clear()
                focus_widget(field)

                def choose(button: EmojiButton) -> None:
                    """Click the fresh choice and check exact insertion without sending."""
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                    wanted = 'stale 😀draft' if self.expected_method == 'browser' else 'stale 😀 draft'
                    if field.toPlainText() != wanted or not choices_closed():
                        raise AssertionError('The recovered chooser failed to insert at its fresh draft caret')
                    self.later(finish)

                self.open_emoji_choices_for_dismissal_test(choose)

            def finish() -> None:
                """Retain both programs' full histories and the exact original conversation identity."""
                if (submitted.count() or whispered.count() or self.forwarding_state() != baseline
                        or tx.selected_address != selector or rx._conversation_state.active_uid != uid.raw_bytes.hex()
                        or not choices_closed()):
                    raise AssertionError('Dismissing emoji choices submitted text or changed the conversation or history')
                field.clear()
                self.finish_command()

            def transition(choice: EmojiButton) -> None:
                """Click the actual conversation/system-log row or contact blocking action."""
                draft = (field.toPlainText(), field.textCursor().position())
                if choices_closed():
                    raise AssertionError('The test requires open emoji choices before changing the conversation')
                if destination == 'block':
                    if not self.contact_blocking_matches(False):
                        raise AssertionError('The emoji blocking probe requires an unblocked contact')
                    block_menu   = self.open_blocking_menu()
                    block_action = next(action for action in block_menu.actions() if action.text() == 'Block Contact')
                    QTest.mouseClick(block_menu, Qt.MouseButton.LeftButton,
                                     pos=block_menu.actionGeometry(block_action).center())
                    if tx.backend.settings.auth_block_contact:
                        self.authenticate_history_action()
                elif destination == 'system_log':
                    QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)
                else:
                    self._click_settings_recipient(other_selector)

                def retired() -> None:
                    """Reject a late choice while disabled, then return/unblock through actual controls."""
                    if not choices_closed():
                        raise AssertionError('Changing conversation or blocking left stale emoji choices open')
                    expected_draft = ('', 0) if destination == 'block' else draft
                    if (field.toPlainText(), field.textCursor().position()) != expected_draft:
                        raise AssertionError('Dismissing emoji choices changed the draft unexpectedly')
                    if destination in ('system_log', 'block'):
                        if field.isEnabled() or composer.emoji_button.isEnabled():
                            raise AssertionError('A disabled conversation retained writable emoji controls')
                        # Deliver a late selection through the old button's real connection.
                        choice.selected.emit('😀')
                        QTest.mouseClick(composer.emoji_button, Qt.MouseButton.LeftButton)
                        QTest.keyClicks(field, 'ignored')
                        if (field.toPlainText(), field.textCursor().position()) != expected_draft or not choices_closed():
                            raise AssertionError('A disabled composer accepted a stale selection or reopened choices')
                    if destination == 'block':
                        menu   = self.open_blocking_menu()
                        action = next(action for action in menu.actions() if action.text() == 'Unblock Contact')
                        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
                        if tx.backend.settings.auth_block_contact:
                            self.authenticate_history_action()
                        self.wait('unblocked Source/Receiver and real Relay before emoji recovery',
                                  lambda: self.contact_blocking_matches(False)
                                  and self.blocking_relay_events() == events + ['Blocked', 'Unblocked'], recovered)
                    else:
                        self._click_settings_recipient(selector)
                        self.wait('original emoji recipient restored on both programs',
                                  lambda: tx.selected_address == selector
                                  and rx._conversation_state.active_uid == uid.raw_bytes.hex(), recovered)

                def changed() -> bool:
                    """Wait for an independent Receiver selection or for blocking to agree across stores."""
                    if destination == 'block':
                        return (self.contact_blocking_matches(True)
                                and self.blocking_relay_events() == events + ['Blocked'])
                    if destination == 'system_log':
                        return bool(tx.is_system_log_address(tx.selected_address)
                                    and rx._conversation_state.active_uid == SYSTEM_LOG_UID)
                    return bool(tx.selected_address == other_selector
                                and rx._conversation_state.active_uid == other_uid.raw_bytes.hex())

                self.wait('emoji dismissal action confirmed on both programs', changed, retired)

            def focus() -> None:
                """Focus the visible composer before opening its emoji choices."""
                focus_widget(field)
                self.open_emoji_choices_for_dismissal_test(transition)

            self.later(focus)

        self.wait('original recipient selected on both programs',
                  lambda: tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex(), start)

    def emoji_browser_button(
            self,
            picker   : EmojiPicker,
            emoji    : str,
            *,
            favorite : bool = False,
            ) -> EmojiButton:
        """Expose a unique generic catalog entry or an exact saved favorite through category navigation."""
        matches: list[tuple[int, EmojiButton]] = []
        for row, section in enumerate(picker._sections):
            if (favorite and row != 0) or (not favorite and row == 0):
                continue
            for button in section.findChildren(EmojiButton):
                matches_emoji = button.text() == emoji if favorite else emoji in button._variants
                if matches_emoji:
                    matches.append((row, button))
        if len(matches) != 1:
            raise AssertionError('The requested emoji has no unique catalog/favorite button')
        row, button = matches[0]
        self.select_emoji_category(picker, picker.categories.item(row).text())
        picker.emoji_scroll.ensureWidgetVisible(button)
        viewport = picker.emoji_scroll.viewport()
        if not viewport.rect().contains(button.mapTo(viewport, button.rect().center())):
            raise AssertionError('The emoji favorite target is outside the visible grid')
        return button

    @staticmethod
    def open_emoji_favorite_menu(button: EmojiButton) -> QMenu:
        """Open the real mouse context menu, including stars for generic and exact skin-tone entries."""
        QTest.mouseClick(button, Qt.MouseButton.RightButton)
        position = button.rect().center()
        # The offscreen platform does not synthesize mouse context-menu events.
        QApplication.sendEvent(button, QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                                         button.mapToGlobal(position)))
        menu = button._variant_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('The emoji favorite context menu did not open')
        return menu

    def emoji_favorites_match(self, picker: EmojiPicker) -> bool:
        """Require the displayed ordered favorites to agree with backend state and a fresh encrypted-store read."""
        backend = self.window.transmitter._conversation_page.backend
        wanted  = self.expected_order
        if backend.get_emoji_favorites() != wanted or picker._load_timer.isActive():
            return False
        saved = EmojiFavorites(backend.master_key, backend.settings.program_id).get_favorites()
        if saved != wanted:
            raise AssertionError('Emoji favorites changed in memory without saving the exact encrypted records')
        buttons = [button for button in picker._favorites_section.findChildren(FavoriteEmojiButton)
                   if not button.isHidden()]
        buttons.sort(key=lambda button: (button.y(), button.x()))
        return ([button.text() for button in buttons] == wanted
                and picker._favorite_order == tuple(wanted)
                and picker._favorites_empty_label.isHidden() == bool(wanted))

    def check_emoji_favorite_highlights(self, picker: EmojiPicker) -> None:
        """Highlight saved generic families and only exact saved popover choices while real Shift is held."""
        cat     = self.emoji_browser_button(picker, '🐱')
        smile   = self.emoji_browser_button(picker, '😀')
        thumbs  = self.emoji_browser_button(picker, '👍')
        menu    = self.open_emoji_favorite_menu(thumbs)
        tones   = ('👍', '👍🏻', '👍🏼', '👍🏽', '👍🏾', '👍🏿')
        choices = {button.text(): button for button in menu.findChildren(QPushButton) if button.text() in tones}
        if set(choices) != set(tones):
            raise AssertionError('The highlight probe did not expose all six exact thumb choices')

        def check(enabled: bool) -> None:
            """Compare family and exact-choice outlines with the independently supplied saved sequences."""
            wanted = self.expected_order
            family = any(emoji in wanted for emoji in tones)
            if (bool(thumbs.property('favoriteHighlighted')) != (enabled and family)
                    or bool(smile.property('favoriteHighlighted')) != (enabled and '😀' in wanted)
                    or bool(cat.property('favoriteHighlighted'))):
                raise AssertionError('Shift highlighted the wrong generic emoji family')
            for emoji, choice in choices.items():
                if bool(choice.property('favoriteHighlighted')) != (enabled and emoji in wanted):
                    raise AssertionError('Shift confused a generic favorite with an exact skin-tone favorite')

        check(False)
        QTest.keyPress(menu.windowHandle(), Qt.Key.Key_Shift, Qt.KeyboardModifier.ShiftModifier)
        try:
            if not QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier:
                raise AssertionError('The favorite highlight probe did not receive the held Shift key')
            check(True)
        finally:
            QTest.keyRelease(menu.windowHandle(), Qt.Key.Key_Shift)
        check(False)

        # Dismiss the variant menu directly. Escape can dismiss the whole native popup stack.
        menu.close()
        if not picker.isVisible():
            raise AssertionError('Closing the skin-tone menu also closed the emoji browser')
        QTest.keyPress(picker.search, Qt.Key.Key_Shift, Qt.KeyboardModifier.ShiftModifier)
        try:
            check(True)
            composer = self.window.transmitter._conversation_page.conversation_pane.composer
            QTest.mouseClick(composer.emoji_button, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.ShiftModifier)
            if picker.isVisible():
                raise AssertionError('Closing the browser while Shift was held left it visible')
            check(False)
        finally:
            QTest.keyRelease(picker.search, Qt.Key.Key_Shift)

    def exercise_emoji_favorites(self) -> None:
        """Change or highlight favorites using real controls while retaining the entire unsent draft and histories."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        field: MessageInput = tx.message_input

        uid, selector = self.emoji_conversation()
        self.click_profile(self.preview_profile().public_bytes_raw.hex())
        self._click_settings_recipient(selector)

        def start() -> None:
            """Preserve a selected draft range while opening the browser and observing every insertion signal."""
            baseline = self.forwarding_state()
            field.setFocus()
            QTest.keyClicks(field, 'before REPLACE after')
            cursor = field.textCursor()
            cursor.setPosition(7)
            cursor.setPosition(14, QTextCursor.MoveMode.KeepAnchor)
            field.setTextCursor(cursor)
            draft = (field.toPlainText(), field.textCursor().position(),
                     field.textCursor().selectionStart(), field.textCursor().selectedText())

            picker            = self.open_emoji_browser()
            selected          = QSignalSpy(picker.selected)
            keyboard_selected = QSignalSpy(picker.keyboard_selected)
            submitted         = QSignalSpy(field.returnPressed)
            whispered         = QSignalSpy(field.whisperSubmitted)
            errors            = QSignalSpy(picker.favorite_error)

            def finish() -> None:
                """Close the browser and require zero draft insertions, submissions, errors, or history changes."""
                if self.expected_method == 'shift_enter':
                    categories = ['Favorites', 'Smileys & Emotion'] if self.expected_enabled else ['Smileys & Emotion']
                    self.check_emoji_search_categories(picker, categories)
                    if not picker.search.hasFocus() or picker.search.text() != 'grinning face':
                        raise AssertionError('Shift+Enter lost the active emoji search')
                if picker.isVisible():
                    QTest.mouseClick(tx.conversation_pane.composer.emoji_button, Qt.MouseButton.LeftButton)

                def unchanged() -> None:
                    """Check settled favorite refreshes retained focus, selection, conversation identity, and stores."""
                    current = (field.toPlainText(), field.textCursor().position(),
                               field.textCursor().selectionStart(), field.textCursor().selectedText())
                    if (selected.count() or keyboard_selected.count() or submitted.count()
                            or whispered.count() or errors.count()
                            or current != draft or self.forwarding_state() != baseline or picker.isVisible()
                            or self.window.focusWidget() is not field or tx.selected_address != selector
                            or rx._conversation_state.active_uid != uid.raw_bytes.hex()):
                        raise AssertionError('Favorite editing inserted/submitted text or changed a draft/conversation/history')
                    field.clear()
                    self.finish_command()

                self.later(unchanged)

            def change() -> None:
                """Toggle exactly one requested generic/skin-tone favorite, or inspect held-Shift outlines."""
                if self.expected_method == 'highlights':
                    if not self.emoji_favorites_match(picker):
                        raise AssertionError('Highlighting started with different displayed or stored favorites')
                    self.check_emoji_favorite_highlights(picker)
                    if not self.emoji_favorites_match(picker):
                        raise AssertionError('Holding Shift changed favorite membership')
                    finish()
                    return
                emoji  = self.expected_value
                before = tx.backend.get_emoji_favorites()
                if (emoji in before) == self.expected_enabled:
                    raise AssertionError('The favorite fixture must request a real membership change')
                if self.expected_method == 'shift_enter':
                    self.search_emojis(picker, 'grinning face')
                    QTest.keyClick(picker.search, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
                elif self.expected_method == 'star':
                    button = self.emoji_browser_button(picker, emoji)
                    menu   = self.open_emoji_favorite_menu(button)
                    star   = button._favorite_buttons[emoji]
                    if star.text() != ('☆' if self.expected_enabled else '★'):
                        raise AssertionError('The favorite star does not match its stored membership before clicking')
                    QTest.mouseClick(star, Qt.MouseButton.LeftButton)
                    if not menu.isVisible() or star.text() != ('★' if self.expected_enabled else '☆'):
                        raise AssertionError('Clicking the favorite star closed the menu or failed to invert its state')
                elif self.expected_method in ('shift_catalog', 'shift_variant', 'shift_favorite'):
                    button = self.emoji_browser_button(picker, emoji, favorite=self.expected_method == 'shift_favorite')
                    if self.expected_method == 'shift_variant':
                        menu    = self.open_emoji_favorite_menu(button)
                        choices = [choice for choice in menu.findChildren(QPushButton) if choice.text() == emoji]
                        if len(choices) != 1:
                            raise AssertionError('Shift-click has no unique exact skin-tone choice')
                        target = choices[0]
                    else:
                        if button.text() != emoji:
                            raise AssertionError('Shift-clicking a generic/favorite button requires its exact sequence')
                        target = button
                    QTest.keyPress(picker.windowHandle(), Qt.Key.Key_Shift, Qt.KeyboardModifier.ShiftModifier)
                    try:
                        if not QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier:
                            raise AssertionError('The favorite toggle did not receive the held Shift key')
                        QTest.mouseClick(target, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.ShiftModifier)
                    finally:
                        QTest.keyRelease(picker.windowHandle(), Qt.Key.Key_Shift)
                else:
                    raise AssertionError('Unknown favorite toggle gesture')
                if not picker.isVisible() or selected.count() or keyboard_selected.count():
                    raise AssertionError('Favorite toggling closed the browser or inserted an emoji')
                self.wait('favorite grid and encrypted store reflect the exact membership change',
                          lambda: self.emoji_favorites_match(picker), finish)

            self.wait('favorite browser finished loading its real grid',
                      lambda: picker.categories.isEnabled() and not picker._load_timer.isActive(), change)

        self.wait('favorite recipient selected on Source and Receiver',
                  lambda: tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex(), start)

    def drag_emoji_favorite(self, picker: EmojiPicker) -> None:
        """Drive a native held-button drag and require preview-only state until release at the requested gap."""
        backend = self.window.transmitter._conversation_page.backend

        before: list[str] = backend.get_emoji_favorites()

        source   = cast(FavoriteEmojiButton, self.emoji_browser_button(picker, self.expected_value, favorite=True))
        section  = picker._favorites_section
        window   = picker.windowHandle()
        start    = source.rect().center()
        origin   = source.mapTo(picker, start)
        dropping = self.expected_method in ('before', 'after', 'scroll_after')

        scroll_target: O[EmojiButton] = None
        if self.expected_method == 'scroll_after':
            scroll_target = next(button for button in section.findChildren(FavoriteEmojiButton)
                                 if button.text() == self.expected_keep)
            destination = origin
            gap         = before.index(self.expected_keep) + 1
        elif self.expected_method in ('before', 'after'):
            target = self.emoji_browser_button(picker, self.expected_keep, favorite=True)
            offset = target.rect().center()
            offset.setX(target.rect().left() if self.expected_method == 'before' else target.rect().right())
            destination = target.mapTo(picker, offset)
            gap         = before.index(self.expected_keep) + int(self.expected_method == 'after')
        elif self.expected_method == 'cancel':
            destination = picker.categories.viewport().mapTo(picker, picker.categories.viewport().rect().center())
            gap         = -1
        elif self.expected_method == 'click':
            destination = origin + QPoint(2, 0)
            gap         = -1
        else:
            raise AssertionError('Unknown favorite drag gesture')
        moved   = QSignalSpy(section.moved)
        dropped = QSignalSpy(source.dropped)
        QTest.mouseMove(window, origin)
        QTest.mousePress(window, Qt.MouseButton.LeftButton, pos=origin)
        if not source.isDown() or source._hold_timer.isActive():
            raise AssertionError('Sort-mode press missed the favorite or started its insertion hold timer')
        try:
            QTest.mouseMove(window, origin + QPoint(2, 0))
            if source._dragging or moved.count() or section._drop_index is not None:
                raise AssertionError('A pointer movement below the drag threshold previewed or saved an order')
            if scroll_target is not None:
                destination = self.scroll_favorites_while_dragging(picker, scroll_target)
            # Keep the real cursor in sync with the QtTest event for the drag scroll timer.
            QCursor.setPos(picker.mapToGlobal(destination))
            QTest.mouseMove(window, destination)
            if dropping:
                drop_index = cast(O[int], section._drop_index)
                if not source._dragging or drop_index != gap:
                    raise AssertionError(f'Expected favorite gap {gap}, got {drop_index}, '
                                         f'dragging={source._dragging}, destination={destination}, '
                                         f'cursor={QCursor.pos()}')
            elif section._drop_index is not None:
                raise AssertionError('A click or canceled drag retained a favorite drop marker')
            saved = EmojiFavorites(backend.master_key, backend.settings.program_id).get_favorites()
            if moved.count() or dropped.count() or backend.get_emoji_favorites() != before or saved != before:
                raise AssertionError('A favorite drag saved its preview before mouse release')
        finally:
            QTest.mouseRelease(window, Qt.MouseButton.LeftButton, pos=destination)
        if dropping:
            if moved.count() != 1 or moved.at(0) != [self.expected_value, gap] or dropped.count() != 1:
                raise AssertionError('Dropping a favorite did not request exactly its original sequence and gap')
        elif moved.count():
            raise AssertionError('A click or out-of-grid drop reordered favorites')
        if section._drop_index is not None or section._scroll_timer.isActive():
            raise AssertionError('Finishing a favorite drag retained a drop marker or scrolling timer')

    @staticmethod
    def scroll_favorites_while_dragging(picker: EmojiPicker, target: EmojiButton) -> QPoint:
        """Hover the held pointer at the bottom until the drop target scrolls into view."""
        viewport = picker.emoji_scroll.viewport()
        bar      = picker.emoji_scroll.verticalScrollBar()
        offset   = QPoint(target.rect().right(), target.rect().center().y())
        before   = bar.value()
        if viewport.rect().contains(target.mapTo(viewport, offset)):
            raise AssertionError('The favorite drop target should start below the visible grid')

        edge = QPoint(viewport.width() // 2, viewport.height() - 6)
        # Move the cursor as well as sending the drag event so the scroll timer sees the held pointer.
        QCursor.setPos(viewport.mapToGlobal(edge))
        QTest.mouseMove(picker.windowHandle(), viewport.mapTo(picker, edge))
        deadline = time.monotonic() + GUI_RENDER_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            QTest.qWait(50)
            if bar.value() > before and viewport.rect().contains(target.mapTo(viewport, offset)):
                return target.mapTo(picker, offset)
        raise AssertionError('Dragging at the bottom of Favorites did not scroll the drop target into view')

    def sort_emoji_favorites(self) -> None:
        """Sort or inspect the real favorites grid and verify the same saved order when reopening its browser."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        field: MessageInput = tx.message_input

        uid, selector = self.emoji_conversation()
        if self.expected_method == 'scroll_after':
            # Seed a long saved list so the drag starts with a target below the viewport.
            before = [self.expected_value, *self.expected_order[:-1]]
            tx.backend.emoji_favorites.set_favorites(before)
        self.click_profile(self.preview_profile().public_bytes_raw.hex())
        self._click_settings_recipient(selector)

        def focus() -> None:
            """Start with actual input focus so category/sort clicks must preserve a real selected insertion range."""
            # Virtual X11 may have no window manager to honor an activation request.
            QApplication.setActiveWindow(self.window)
            field.setFocus()
            self.wait('sorting composer has actual keyboard focus', field.hasFocus, start)

        def start() -> None:
            """Retain a selected draft through sorting and observe all insertion/submission/error signals."""
            baseline = self.forwarding_state()
            field.setFocus()
            QTest.keyClicks(field, 'sort REPLACE suffix')
            cursor = field.textCursor()
            cursor.setPosition(5)
            cursor.setPosition(12, QTextCursor.MoveMode.KeepAnchor)
            field.setTextCursor(cursor)
            draft = (field.toPlainText(), field.textCursor().position(),
                     field.textCursor().selectionStart(), field.textCursor().selectedText())

            picker    = self.open_emoji_browser()
            selected  = QSignalSpy(picker.selected)
            submitted = QSignalSpy(field.returnPressed)
            whispered = QSignalSpy(field.whisperSubmitted)
            errors    = QSignalSpy(picker.favorite_error)

            def finish() -> None:
                """Close the reopened browser and require the exact draft/identities and unchanged histories."""
                if (field.toPlainText(), field.textCursor().position(),
                    field.textCursor().selectionStart(), field.textCursor().selectedText()) != draft:
                    raise AssertionError('Favorite sorting lost its draft selection before closing the reopened browser')
                QTest.mouseClick(tx.conversation_pane.composer.emoji_button, Qt.MouseButton.LeftButton)

                def unchanged() -> None:
                    """Check delayed refreshes did not insert/send text or retain sorting artifacts."""
                    current = (field.toPlainText(), field.textCursor().position(),
                               field.textCursor().selectionStart(), field.textCursor().selectedText())
                    if selected.count() or submitted.count() or whispered.count() or errors.count():
                        raise AssertionError(f'Favorite sorting emitted choice/send/whisper/error signals: '
                                             f'{selected.count()}/{submitted.count()}/{whispered.count()}/{errors.count()}')
                    if current != draft:
                        raise AssertionError(f'Favorite sorting changed draft/caret/selection: {current!r} != {draft!r}')
                    if self.forwarding_state() != baseline:
                        raise AssertionError('Favorite sorting changed a live history or physical encrypted message log')
                    if (picker.isVisible() or self.window.focusWidget() is not field
                            or tx.selected_address != selector or rx._conversation_state.active_uid != uid.raw_bytes.hex()):
                        raise AssertionError('Favorite sorting changed browser visibility, input focus, or conversation identity')
                    if (picker._favorites_section._drop_index is not None
                            or picker._favorites_section._scroll_timer.isActive()):
                        raise AssertionError('Favorite sorting retained a drop marker or scrolling timer')
                    field.clear()
                    self.finish_command()

                self.later(unchanged)

            def reopen() -> None:
                """Leave sort mode and reopen through the composer, retaining the prepared browser and saved order."""
                if (field.toPlainText(), field.textCursor().position(),
                    field.textCursor().selectionStart(), field.textCursor().selectedText()) != draft:
                    raise AssertionError('Favorite sorting lost its draft selection before the first browser close')
                if picker._sort_button.isChecked():
                    QTest.mouseClick(picker._sort_button, Qt.MouseButton.LeftButton)
                for button in picker._favorites_section.findChildren(FavoriteEmojiButton):
                    if not button.isHidden() and button._sort_mode:
                        raise AssertionError('Finishing sort mode left a favorite in drag mode')
                QTest.mouseClick(tx.conversation_pane.composer.emoji_button, Qt.MouseButton.LeftButton)
                if picker.isVisible():
                    raise AssertionError('Closing the sorted browser left it visible')
                if self.open_emoji_browser() is not picker:
                    raise AssertionError('Reopening discarded the prepared emoji browser')
                self.select_emoji_category(picker, 'Favorites')
                self.wait('reopened favorites retain their visual order and encrypted records',
                          lambda: self.emoji_favorites_match(picker), finish)

            def sort() -> None:
                """Enable the visible sort control and complete one native drag, click, cancellation, or read check."""
                if (field.toPlainText(), field.textCursor().position(),
                    field.textCursor().selectionStart(), field.textCursor().selectedText()) != draft:
                    raise AssertionError('Loading the favorite browser lost its selected draft range')
                self.select_emoji_category(picker, 'Favorites')
                if self.expected_method != 'check':
                    if picker._sort_button.isChecked():
                        raise AssertionError('The browser unexpectedly retained enabled sort mode')
                    QTest.mouseClick(picker._sort_button, Qt.MouseButton.LeftButton)
                    buttons = picker._favorites_section.findChildren(FavoriteEmojiButton)
                    if (not picker._sort_button.isChecked() or not buttons
                            or any(not button._sort_mode for button in buttons if not button.isHidden())):
                        raise AssertionError('The sort button did not enable dragging for every loaded favorite')
                    self.drag_emoji_favorite(picker)
                self.wait('favorite sorting agrees with its complete visual/backend/encrypted order',
                          lambda: self.emoji_favorites_match(picker), reopen)

            self.wait('sortable emoji browser finished loading its real grid',
                      lambda: picker.categories.isEnabled() and not picker._load_timer.isActive(), sort)

        self.wait('sorting recipient selected on Source and Receiver',
                  lambda: tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex(), focus)

    def check_emoji_favorites_rekey(self) -> None:
        """Capture ciphertext metadata or verify that password replacement rekeyed the exact saved favorites."""
        backend = self.window.transmitter._conversation_page.backend
        path    = Path(backend.emoji_favorites.path_to_db).resolve()
        if not path.is_file():
            raise AssertionError('The encrypted favorites database is missing')
        saved = EmojiFavorites(backend.master_key, backend.settings.program_id).get_favorites()
        if backend.get_emoji_favorites() != self.expected_order or saved != self.expected_order:
            raise AssertionError('In-memory and freshly decrypted favorites differ from the exact expected order')
        ciphertext = path.read_bytes()
        digest     = hashlib.sha256(ciphertext).hexdigest()
        if self.expected_method == 'before':
            publish(self.file(self.side, 'emoji_favorites_ciphertext'),
                    {'path': str(path), 'sha256': digest, 'size': str(len(ciphertext))})
        elif self.expected_method == 'after':
            before = self.required_record(self.side, 'emoji_favorites_ciphertext')
            if str(path) != before['path'] or len(ciphertext) != int(before['size']) or digest == before['sha256']:
                raise AssertionError('Password replacement failed to rekey the same padded favorites database')
        else:
            raise AssertionError('Unknown favorites rekey check')
        self.finish_command()

    def wipe_emoji_favorites(self) -> None:
        """Authenticate /wipe only after confirming the test installation has saved nonempty favorites."""
        tx = self.window.transmitter._conversation_page
        if not self.expected_order or tx.backend.get_emoji_favorites() != self.expected_order:
            raise AssertionError('The wipe probe requires its exact nonempty saved favorites')
        saved = EmojiFavorites(tx.backend.master_key, tx.backend.settings.program_id).get_favorites()
        if saved != self.expected_order:
            raise AssertionError('The wipe probe did not populate the real encrypted favorites store')
        tx.message_input.clear()
        QTest.keyClicks(tx.message_input, '/wipe')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('The /wipe command did not request master-password authentication')
        QTest.keyClicks(auth.password_input, self.password_old)
        self.done = True
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
