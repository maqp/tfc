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

import os
import unittest

from time import monotonic
from typing import cast, ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QTextCursor, QContextMenuEvent, QGuiApplication, QKeyEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QMenu

from src.common.emoji_data import emoji_dict
from src.gui.transmitter.main_window.conversation_pane.emoji_picker import EmojiPicker
from src.gui.transmitter.main_window.conversation_pane.message_composer import MessageComposer, MessageInput


class TestMessageComposer(unittest.TestCase):
    """Use real input events and isolate only the owning page's callbacks."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for key and context-menu events."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create distinct normal/whisper/file/menu/style callback observations."""
        self.normal, self.whisper, self.file, self.menu, self.style = (Mock() for _ in range(5))
        self.composer = MessageComposer(self.normal, self.whisper, self.file, self.menu, self.style)
        self.composer.resize(600, 60)
        self.composer.show()
        self.composer.message_input.setFocus()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy the real input and action widgets together."""
        self.composer.close_emoji_picker()
        self.composer.close()
        self.composer.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def prepare_browser(self) -> EmojiPicker:
        """Prepare a real browser with a small catalog and finish its queued buttons."""
        catalog = {'Smileys & Emotion': {'😀': emoji_dict['Smileys & Emotion']['😀']},
                   'People & Body': {'👍': emoji_dict['People & Body']['👍']}}
        with patch('src.gui.transmitter.main_window.conversation_pane.emoji_picker.emoji_dict', catalog):
            picker = self.composer._prepare_emoji_picker()
        while picker._load_timer.isActive():
            picker._load_emoji_batch()
        return picker

    def test_browser_is_prepared_after_startup_and_reused_on_repeated_requests(self) -> None:
        """Let the startup timer warm the browser without opening it or modifying the draft."""
        self.assertIsNone(self.composer._emoji_picker)
        catalog = {'Smileys & Emotion': {'😀': emoji_dict['Smileys & Emotion']['😀']}}
        with patch('src.gui.transmitter.main_window.conversation_pane.emoji_picker.emoji_dict', catalog):
            deadline = monotonic() + 3
            while self.composer._emoji_picker is None and monotonic() < deadline:
                QTest.qWait(10)
        picker = self.composer._emoji_picker
        assert picker is not None
        self.assertFalse(picker.isVisible())
        self.assertIs(self.composer._prepare_emoji_picker(), picker)
        self.assertEqual(self.composer.message_input.toPlainText(), '')
        self.normal.assert_not_called()
        self.whisper.assert_not_called()

    def test_favorite_callbacks_attach_before_and_after_preparation_and_forward_errors(self) -> None:
        """Connect the same backend operations regardless of whether lazy loading has finished."""
        read  = Mock(return_value=['👍🏽'])
        save  = Mock(return_value=True)
        move  = Mock()
        self.composer.set_favorite_callbacks(read, save, move)
        picker = self.prepare_browser()
        self.assertEqual(picker._favorite_order, ('👍🏽',))
        errors = QSignalSpy(self.composer.favorite_error)
        picker.favorite_error.emit('favorite write failed')
        self.assertEqual(errors.at(0), ['favorite write failed'])
        second_read = Mock(return_value=['😀'])
        self.composer.set_favorite_callbacks(second_read, save, move)
        self.assertIs(picker._get_favorites, second_read)
        self.assertIs(picker._move_favorite, move)
        self.assertEqual(picker._favorite_order, ('😀',))

    def test_browser_toggle_dismisses_suggestions_and_restores_input_focus_on_close(self) -> None:
        """Reuse one browser while leaving the draft and its caret intact across opening and closing."""
        picker = self.prepare_browser()
        field = self.composer.message_input
        field.setPlainText(':heart')
        field.moveCursor(QTextCursor.MoveOperation.End)
        caret = field.textCursor().position()
        self.assertTrue(field.emoji_suggestions.isVisible())
        self.composer.emoji_button.click()
        self.app.processEvents()
        self.assertTrue(picker.isVisible())
        self.assertFalse(field.emoji_suggestions.isVisible())
        self.assertEqual(field.textCursor().position(), caret)
        self.composer.emoji_button.click()
        self.app.processEvents()
        self.assertFalse(picker.isVisible())
        self.assertTrue(field.hasFocus())
        self.assertEqual(field.toPlainText(), ':heart')
        self.composer.toggle_emoji_picker()
        self.composer.close_emoji_picker()
        self.assertFalse(picker.isVisible())

    def test_browser_insertion_replaces_selection_and_ctrl_keeps_the_browser_open(self) -> None:
        """Insert exact multi-code-point emojis without losing the caret or submitting the draft."""
        picker = self.prepare_browser()
        field = self.composer.message_input
        field.setPlainText('Before SELECT after')
        field.moveCursor(QTextCursor.MoveOperation.End)
        cursor = field.textCursor()
        cursor.setPosition(len('Before '))
        cursor.setPosition(len('Before SELECT'), QTextCursor.MoveMode.KeepAnchor)
        field.setTextCursor(cursor)
        self.composer.toggle_emoji_picker()
        with patch.object(QGuiApplication, 'keyboardModifiers', return_value=Qt.KeyboardModifier.ControlModifier):
            picker.selected.emit('👍🏽')
        self.assertEqual(field.toPlainText(), 'Before 👍🏽 after')
        self.assertTrue(picker.isVisible())
        with patch.object(QGuiApplication, 'keyboardModifiers', return_value=Qt.KeyboardModifier.NoModifier):
            picker.selected.emit('😀')
        self.assertEqual(field.toPlainText(), 'Before 👍🏽😀 after')
        self.assertFalse(picker.isVisible())
        self.assertTrue(field.hasFocus())
        self.normal.assert_not_called()
        self.whisper.assert_not_called()

    def test_holding_ctrl_space_opens_the_emoji_browser_once(self) -> None:
        """Open the browser on the first press and preserve the draft during key repeat."""
        picker = self.prepare_browser()
        field  = self.composer.message_input
        field.setPlainText('Draft')
        requests = QSignalSpy(field.emojiRequested)

        QTest.keyClick(field, Qt.Key.Key_Space, Qt.KeyboardModifier.ControlModifier)
        self.assertTrue(picker.isVisible())
        self.assertEqual(requests.count(), 1)

        repeat = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Space, Qt.KeyboardModifier.ControlModifier,
                           ' ', autorep=True)
        repeat.ignore()
        QCoreApplication.sendEvent(field, repeat)
        self.assertTrue(repeat.isAccepted())
        self.assertTrue(picker.isVisible())
        self.assertEqual(requests.count(), 1)
        self.assertEqual(field.toPlainText(), 'Draft')

    def test_tab_focus_opens_the_emoji_browser_with_space(self) -> None:
        """Reach the browser in both directions and restore draft focus on Escape."""
        picker = self.prepare_browser()
        field  = self.composer.message_input
        button = self.composer.emoji_button

        QTest.keyClick(field, Qt.Key.Key_Tab)
        self.assertTrue(button.hasFocus())
        QTest.keyClick(button, Qt.Key.Key_Tab)
        self.assertTrue(self.composer.file_button.hasFocus())
        QTest.keyClick(self.composer.file_button, Qt.Key.Key_Tab, Qt.KeyboardModifier.ShiftModifier)
        self.assertTrue(button.hasFocus())

        QTest.keyClick(button, Qt.Key.Key_Space)
        self.assertTrue(picker.isVisible())
        QTest.keyClick(picker.search, Qt.Key.Key_Escape)
        self.assertFalse(picker.isVisible())
        self.assertTrue(field.hasFocus())

    def test_disabled_input_cannot_open_a_browser_or_insert_an_emoji(self) -> None:
        """Respect conversation availability even when a stale picker action reaches the composer."""
        field = self.composer.message_input
        field.setPlainText('Draft')
        field.moveCursor(QTextCursor.MoveOperation.End)
        field.setEnabled(False)
        self.composer.toggle_emoji_picker()
        self.composer.insert_emoji('😀')
        self.composer.close_emoji_picker()
        self.assertIsNone(self.composer._emoji_picker)
        self.assertEqual(field.toPlainText(), 'Draft')

    def test_suggestion_enter_inserts_without_sending_a_message_or_whisper(self) -> None:
        """Give the visible suggestion list priority over ordinary and Alt submission."""
        field = self.composer.message_input
        for modifiers in (Qt.KeyboardModifier.NoModifier, Qt.KeyboardModifier.AltModifier):
            field.setPlainText(':heart')
            field.moveCursor(QTextCursor.MoveOperation.End)
            self.assertTrue(field.emoji_suggestions.isVisible())
            QTest.keyClick(field, Qt.Key.Key_Return, modifiers)
            self.assertEqual(field.toPlainText(), '😍')
            self.normal.assert_not_called()
            self.whisper.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_composer_has_empty_draft_and_distinct_file_send_actions(self) -> None:
        """The owner receives an empty message field and explicit attachment/Send controls without an initial request."""
        self.assertEqual(self.composer.property('role'), 'panelFill')
        self.assertIsInstance(self.composer.message_input, MessageInput)
        self.assertEqual(self.composer.message_input.toPlainText(), '')
        self.assertEqual(self.composer.file_button.toolTip(), 'Send file')
        self.assertEqual(self.composer.file_button.objectName(), 'attachmentButton')
        self.assertFalse(self.composer.file_button.icon().isNull())
        self.assertEqual(self.composer.send_button.text(), 'Send')
        self.assertEqual(self.composer.send_button.property('role'), 'send')
        self.assertEqual(self.composer.send_button.property('readyToSend'), 'false')
        self.assertEqual(self.composer.send_button.property('sendFlash'), 'false')
        for callback in (self.normal, self.whisper, self.file, self.menu, self.style):
            callback.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_forwarded_draft_remains_literal_until_cleared(self) -> None:
        """Keep command-looking forwarded text marked as message data through edits."""
        field = self.composer.message_input
        field.set_forwarded_text('/exit')
        self.assertEqual(field.toPlainText(), '/exit')
        self.assertTrue(field.is_forwarding_message)
        field.insertPlainText(' appended')
        self.assertTrue(field.is_forwarding_message)
        field.clear()
        self.assertFalse(field.is_forwarding_message)
        field.set_forwarded_text('')
        self.assertFalse(field.is_forwarding_message)
        self.normal.assert_not_called()
        self.whisper.assert_not_called()

    def test_edits_notify_owner_with_exact_current_text_without_sending(self) -> None:
        """Whitespace and markup-looking message contents stay literal and only request availability refresh."""
        draft = '  <b>fixture message</b>  '
        self.composer.message_input.setPlainText(draft)
        self.composer.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.style.assert_called_once_with(draft)
        self.assertEqual(self.composer.message_input.toPlainText(), draft)
        self.composer.message_input.setPlainText(draft)
        self.composer.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.assertEqual(self.style.call_count, 2)
        QTest.keyClick(self.composer.message_input, Qt.Key.Key_End)
        QTest.keyClick(self.composer.message_input, Qt.Key.Key_Backspace)
        self.assertEqual(self.composer.message_input.toPlainText(), draft[:-1])
        self.assertEqual(self.style.call_count, 3)
        self.style.assert_called_with(draft[:-1])
        self.normal.assert_not_called()
        self.whisper.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_alt_return_and_keypad_enter_request_only_one_whisper(self) -> None:
        """Alt submission, including extra modifiers, cannot also invoke ordinary Send or change the draft."""
        draft = '  private fixture message  '
        self.composer.message_input.setPlainText(draft)
        self.composer.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.style.reset_mock()
        for key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            for modifiers in (Qt.KeyboardModifier.AltModifier,
                              Qt.KeyboardModifier(Qt.KeyboardModifier.AltModifier.value
                                                  | Qt.KeyboardModifier.ControlModifier.value)):
                with self.subTest(key=key, modifiers=modifiers):
                    self.whisper.reset_mock()
                    QTest.keyClick(self.composer.message_input, key, modifiers)
                    self.whisper.assert_called_once_with()
                    self.normal.assert_not_called()
                    self.assertEqual(self.composer.message_input.toPlainText(), draft)
        self.style.assert_not_called()

    def test_return_and_send_button_request_only_one_normal_send_each(self) -> None:
        """Ordinary Return/keypad Enter and Send share the owner callback without emitting a whisper."""
        self.composer.message_input.setPlainText('fixture message')
        self.composer.message_input.moveCursor(QTextCursor.MoveOperation.End)
        for key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.normal.reset_mock()
            QTest.keyClick(self.composer.message_input, key)
            self.normal.assert_called_once_with()
            self.whisper.assert_not_called()
        self.normal.reset_mock()
        self.composer.send_button.click()
        self.normal.assert_called_once_with()
        self.whisper.assert_not_called()
        self.assertEqual(self.composer.message_input.toPlainText(), 'fixture message')

    def test_attachment_and_context_menu_route_only_to_their_callbacks(self) -> None:
        """Attachment cannot send a draft; the send-menu callback receives its exact button-local point."""
        self.composer.file_button.click()
        self.file.assert_called_once()
        self.normal.assert_not_called()
        self.whisper.assert_not_called()
        point = QPoint(8, 9)
        event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                 self.composer.send_button.mapToGlobal(point))
        QCoreApplication.sendEvent(self.composer.send_button, event)
        self.menu.assert_called_once_with(point)
        self.normal.assert_not_called()
        self.whisper.assert_not_called()

    def test_draft_context_menu_offers_standard_text_actions(self) -> None:
        """Keep the text-editing actions available when the draft is right-clicked."""
        field = self.composer.message_input
        field.setPlainText('Draft')
        field.selectAll()

        viewport = field.viewport()
        point    = viewport.rect().center()
        event    = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point, viewport.mapToGlobal(point))
        event.ignore()
        QCoreApplication.sendEvent(viewport, event)

        self.assertTrue(event.isAccepted())
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        try:
            labels = [action.text().split('\t')[0].replace('&', '') for action in menu.actions()]
            self.assertIn('Copy', labels)
            self.assertNotIn('Schedule', labels)
        finally:
            menu.close()

        self.assertEqual(field.toPlainText(), 'Draft')
        self.menu.assert_not_called()
        self.normal.assert_not_called()
        self.whisper.assert_not_called()

    def test_independent_composers_do_not_share_drafts_or_send_requests(self) -> None:
        """A second conversation composer cannot inherit the first draft or receive its whisper request."""
        other_callbacks = [Mock() for _ in range(5)]
        other = MessageComposer(*other_callbacks)
        self.addCleanup(other.deleteLater)
        self.composer.message_input.setPlainText('first draft')
        self.composer.message_input.moveCursor(QTextCursor.MoveOperation.End)
        QTest.keyClick(self.composer.message_input, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        self.whisper.assert_called_once_with()
        self.assertEqual(other.message_input.toPlainText(), '')
        for callback in other_callbacks:
            callback.assert_not_called()

    def test_shift_enter_inserts_a_newline_without_sending(self) -> None:
        """Keep multiline drafts editable with both Return and keypad Enter."""
        field = self.composer.message_input
        for key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            with self.subTest(key=key):
                field.setPlainText('First line')
                field.moveCursor(QTextCursor.MoveOperation.End)
                self.style.reset_mock()
                QTest.keyClick(field, key, Qt.KeyboardModifier.ShiftModifier)
                self.assertEqual(field.toPlainText(), 'First line\n')
                self.style.assert_called_once_with('First line\n')
                self.normal.assert_not_called()
                self.whisper.assert_not_called()
