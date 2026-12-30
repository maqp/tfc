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

import unittest

from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QRect, Qt
from PySide6.QtGui import QTextCursor, QFocusEvent, QKeyEvent, QScreen
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLineEdit, QMenu, QWidget

from src.common.emoji_data import emoji_dict
from src.gui.transmitter.main_window.conversation_pane.message_composer import MessageInput


class TestEmojiSuggestions(unittest.TestCase):
    """Use real draft input, suggestion rows, and variant menus with a small search catalog."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for popup input and cleanup."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Put a keyword-only heart match before the preferred main-name match."""
        faces = emoji_dict['Smileys & Emotion']
        groups = {'😘': faces['😘'], '😀': faces['😀'], '😍': faces['😍'],
                  '👍': emoji_dict['People & Body']['👍']}
        catalog = patch('src.gui.transmitter.main_window.conversation_pane.emoji_suggestions.emoji_dict',
                        {'Test category': groups})
        catalog.start()
        self.addCleanup(catalog.stop)
        self.owner = QWidget()
        self.owner.resize(600, 300)
        self.field = MessageInput()
        self.field.setParent(self.owner)
        self.field.setGeometry(20, 180, 400, 32)
        self.suggestions = self.field.emoji_suggestions
        self.addCleanup(self.cleanup_widgets)
        self.owner.show()
        self.owner.activateWindow()
        self.field.setFocus()
        self.assertTrue(QTest.qWaitForWindowActive(self.owner))

    def cleanup_widgets(self) -> None:
        """Close skin tone menus and tooltips before deleting their parent input."""
        self.suggestions.dismiss()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def query(self, text: str) -> None:
        """Install a new draft and return focus to its live suggestion observer."""
        self.owner.activateWindow()
        self.field.setFocus()
        self.assertTrue(QTest.qWaitForWindowActive(self.owner))
        self.field.setPlainText(text)
        self.field.moveCursor(QTextCursor.MoveOperation.End)
        self.suggestions._refresh()
        self.app.processEvents()

    def test_queries_require_two_characters_and_exclude_urls_times_selections_and_partial_words(self) -> None:
        """Recognize complete colon words only at eligible caret boundaries."""
        for text in (':he', 'Before :HE', '(:heart_eyes', ':thumbs-up', ':++', ':12'):
            with self.subTest(text=text):
                self.query(text)
                match = self.suggestions._active_query()
                assert match is not None
                self.assertEqual(match.group(), text[text.rfind(':'):])
        for text in ('', ':', ':h', 'name:he', 'https://host/:he', '10:30', '::he'):
            with self.subTest(text=text):
                self.query(text)
                self.assertIsNone(self.suggestions._active_query())
                self.assertFalse(self.suggestions.isVisible())
        for following in ('a', '_', '+', '-'):
            self.field.setPlainText(':he' + following)
            self.field.moveCursor(QTextCursor.MoveOperation.End)
            cursor = self.field.textCursor()
            cursor.setPosition(len(':he'))
            self.field.setTextCursor(cursor)
            self.assertIsNone(self.suggestions._active_query())
        self.query(':heart')
        self.field.selectAll()
        self.assertIsNone(self.suggestions._active_query())
        cursor = self.field.textCursor()
        cursor.clearSelection()
        self.field.setTextCursor(cursor)
        self.field.setEnabled(False)
        self.assertIsNone(self.suggestions._active_query())

    def test_matching_prefers_main_names_ignores_case_and_limits_broad_queries(self) -> None:
        """Keep descriptive names visible and prefer them over incidental keywords."""
        self.query(':HE')
        self.assertEqual([button.text() for button in self.suggestions._buttons], ['😍', '😘', '😀'])
        item = self.suggestions.item(0)
        assert item is not None
        self.assertEqual(item.data(Qt.ItemDataRole.AccessibleTextRole), 'heart_eyes')
        self.assertEqual(item.toolTip(), 'smiling face with heart-eyes')
        self.query(':heart-eyes')
        self.assertEqual([button.text() for button in self.suggestions._buttons], ['😍'])
        self.query(':nothing_matches_this')
        self.assertFalse(self.suggestions.isVisible())
        with patch('src.gui.transmitter.main_window.conversation_pane.emoji_suggestions.emoji_dict',
                   {'Faces': emoji_dict['Smileys & Emotion']}):
            self.query(':face')
        self.assertEqual(self.suggestions.count(), 20)
        self.assertEqual(self.suggestions._buttons[0].text(), '😂')
        self.assertEqual(self.suggestions.height(), 6 * 52 + 10)

    def test_keyboard_navigation_wraps_and_insertion_keys_never_submit_the_draft(self) -> None:
        """Reserve unmodified arrows and all insertion keys for the visible choices."""
        submitted = QSignalSpy(self.field.returnPressed)
        for index, key in enumerate((Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Tab)):
            self.query(f'{index} :he')
            QTest.keyClick(self.field, Qt.Key.Key_Up)
            self.assertEqual(self.suggestions.currentRow(), 2)
            QTest.keyClick(self.field, Qt.Key.Key_Down)
            self.assertEqual(self.suggestions.currentRow(), 0)
            other = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Up, Qt.KeyboardModifier.ControlModifier)
            self.assertFalse(self.suggestions.eventFilter(self.field, other))
            self.assertEqual(self.suggestions.currentRow(), 0)
            QTest.keyClick(self.field, key)
            self.assertEqual(self.field.toPlainText(), f'{index} 😍')
            self.assertFalse(self.suggestions.isVisible())
        self.assertEqual(submitted.count(), 0)
        self.query(':he')
        QTest.keyClick(self.field, Qt.Key.Key_Escape)
        self.assertFalse(self.suggestions.isVisible())
        self.assertEqual(self.field.toPlainText(), ':he')
        self.suggestions._refresh()
        self.assertFalse(self.suggestions.isVisible())
        self.field.insertPlainText('a')
        self.assertTrue(self.suggestions.isVisible())

    def test_insertion_at_utf16_caret_preserves_surrounding_text_and_undo(self) -> None:
        """Replace the query after a surrogate pair without deleting the suffix or undo history."""
        prefix = '😀 Before '
        self.field.setPlainText(prefix + ' after')
        self.field.moveCursor(QTextCursor.MoveOperation.End)
        cursor = self.field.textCursor()
        cursor.setPosition(len(prefix.encode('utf-16-le')) // 2)
        self.field.setTextCursor(cursor)
        self.field.insertPlainText(':he')
        self.assertTrue(self.suggestions.isVisible())
        self.suggestions._insert('😍')
        self.assertEqual(self.field.toPlainText(), prefix + '😍 after')
        self.field.undo()
        self.assertEqual(self.field.toPlainText(), prefix + ':he after')
        self.field.redo()
        self.assertEqual(self.field.toPlainText(), prefix + '😍 after')
        self.suggestions._insert('😘')
        self.assertEqual(self.field.toPlainText(), prefix + '😍 after')
        self.query(':he')
        self.suggestions.hide()
        self.suggestions._insert('😘')
        self.assertEqual(self.field.toPlainText(), ':he')

    def test_row_clicks_and_variant_buttons_insert_exact_choices_and_reuse_held_buttons(self) -> None:
        """Keep variant menus stable across redundant draft signals and rebuild only changed matches."""
        self.query(':he')
        item = self.suggestions.item(1)
        assert item is not None
        self.suggestions.itemClicked.emit(item)
        self.assertEqual(self.field.toPlainText(), '😘')
        self.query(':th')
        thumb = self.suggestions._buttons[0]
        thumb._open_variants()
        menu = thumb._variant_menu
        assert menu is not None
        self.assertTrue(menu.isVisible())
        with patch.object(QWidget, 'hasFocus', return_value=True):
            self.suggestions._refresh()
        self.assertIs(self.suggestions._buttons[0], thumb)
        self.assertIs(thumb._variant_menu, menu)
        self.assertTrue(menu.isVisible())
        thumb._select_variant('👍🏽')
        self.assertEqual(self.field.toPlainText(), '👍🏽')
        self.assertFalse(self.suggestions.isVisible())
        self.query(':he')
        buttons = self.suggestions._buttons.copy()
        self.query(':heart-eyes')
        self.assertEqual([button.text() for button in self.suggestions._buttons], ['😍'])
        self.assertIsNot(self.suggestions._buttons[0], buttons[0])

    def test_focus_disable_and_window_changes_dismiss_except_for_owned_variant_popups(self) -> None:
        """Preserve variant selection focus while dismissing stale suggestions when input becomes unavailable."""
        self.query(':he')
        self.suggestions.eventFilter(self.field, QFocusEvent(QEvent.Type.FocusIn))
        self.assertTrue(self.suggestions.isVisible())
        other = QLineEdit(self.owner)
        other.show()
        other.setFocus()
        self.suggestions._refresh()
        self.assertFalse(self.suggestions.isVisible())
        self.query(':th')
        thumb = self.suggestions._buttons[0]
        thumb._open_variants()
        menu = thumb._variant_menu
        assert menu is not None
        self.suggestions.eventFilter(self.field, QFocusEvent(QEvent.Type.FocusOut, Qt.FocusReason.OtherFocusReason))
        self.assertTrue(self.suggestions.isVisible())
        self.suggestions.eventFilter(self.owner, QEvent(QEvent.Type.Move))
        self.assertTrue(self.suggestions.isVisible())
        thumb.close_variants()
        self.suggestions.eventFilter(self.field, QFocusEvent(QEvent.Type.FocusOut, Qt.FocusReason.PopupFocusReason))
        self.assertTrue(self.suggestions.isVisible())
        unrelated = QMenu(self.owner)
        with patch.object(QApplication, 'activePopupWidget', return_value=unrelated):
            self.suggestions.eventFilter(self.field, QFocusEvent(QEvent.Type.FocusOut, Qt.FocusReason.OtherFocusReason))
        self.assertFalse(self.suggestions.isVisible())
        unrelated.deleteLater()
        for event_type in (QEvent.Type.Move, QEvent.Type.Resize, QEvent.Type.WindowDeactivate):
            self.query(':he')
            self.suggestions.eventFilter(self.owner, QEvent(event_type))
            self.assertFalse(self.suggestions.isVisible())
        self.query(':he')
        self.assertFalse(self.suggestions.eventFilter(self.owner, QEvent(QEvent.Type.User)))
        self.field.setEnabled(False)
        self.assertFalse(self.suggestions.isVisible())
        self.field.setEnabled(True)
        self.query(':he')
        self.field.hide()
        self.assertFalse(self.suggestions.isVisible())
        self.field.show()
        self.query(':he')
        with patch.object(QApplication, 'activePopupWidget', return_value=None):
            self.suggestions.eventFilter(self.field, QFocusEvent(QEvent.Type.FocusOut, Qt.FocusReason.OtherFocusReason))
        self.assertFalse(self.suggestions.isVisible())

    def test_positioning_moves_below_top_edge_and_clamps_to_small_screen_bounds(self) -> None:
        """Keep the entire list on the input's screen when space above or beside it is insufficient."""
        self.owner.move(0, 0)
        self.field.move(0, 0)
        self.query(':he')
        self.assertGreaterEqual(self.suggestions.y(), self.field.mapToGlobal(QPoint(0, self.field.height())).y())
        screen = Mock(spec=QScreen)
        bounds = QRect(50, 70, 200, 100)
        screen.availableGeometry.return_value = bounds
        with patch.object(QWidget, 'screen', return_value=screen):
            self.suggestions._position_list()
        self.assertEqual(self.suggestions.width(), bounds.width())
        self.assertEqual(self.suggestions.height(), bounds.height())
        self.assertEqual(self.suggestions.pos(), bounds.topLeft())


if __name__ == '__main__':
    unittest.main()
