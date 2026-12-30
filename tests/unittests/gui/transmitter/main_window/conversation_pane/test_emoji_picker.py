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

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, Qt
from PySide6.QtGui import QColor, QContextMenuEvent, QGuiApplication, QKeyEvent, QMouseEvent, QPalette
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QGridLayout, QMenu, QPushButton, QWidget

from src.common.emoji_data import emoji_dict
from src.common.exceptions import ValidationError
from src.gui.transmitter.main_window.conversation_pane.emoji_picker import EmojiButton, EmojiPicker, FavoriteEmojiButton


class TestEmojiPicker(unittest.TestCase):
    """Exercise real browser widgets with a small catalog and explicit backend responses."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for popup input and cleanup."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Use enough generic entries for two batches and a full mixed-tone variant menu."""
        smileys = dict(list(emoji_dict['Smileys & Emotion'].items())[:25])
        people  = {emoji: emoji_dict['People & Body'][emoji] for emoji in ('👍', '🤝', '👀')}
        catalog = patch('src.gui.transmitter.main_window.conversation_pane.emoji_picker.emoji_dict',
                        {'Smileys & Emotion': smileys, 'People & Body': people})
        catalog.start()
        self.addCleanup(catalog.stop)
        self.owner = QWidget()
        self.owner.resize(800, 600)
        self.picker = EmojiPicker(self.owner)
        self.favorites: list[str] = []
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Close all native menus before deleting their owning widgets."""
        self.picker._load_timer.stop()
        for button in self.owner.findChildren(EmojiButton):
            button.close_variants()
        self.picker.close()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def finish_loading(self) -> None:
        """Drain the bounded batches before making assertions about rendered buttons."""
        while self.picker._load_timer.isActive():
            self.picker._load_emoji_batch()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def read_favorites(self) -> list[str]:
        """Return an independent snapshot of backend-confirmed order."""
        return self.favorites.copy()

    def save_favorite(self,
                      emoji    : str,
                      favorite : bool,
                      ) -> bool:
        """Apply a membership request to the saved test list."""
        if favorite:
            self.favorites.append(emoji)
        else:
            self.favorites.remove(emoji)
        return favorite

    def move_favorite(self,
                      emoji : str,
                      index : int,
                      ) -> None:
        """Apply a final record index supplied by the picker."""
        self.favorites.remove(emoji)
        self.favorites.insert(index, emoji)

    def bind_favorites(self) -> None:
        """Attach explicit read, write and move callbacks to the real browser."""
        self.picker.set_favorite_callbacks(self.read_favorites, self.save_favorite, self.move_favorite)
        self.finish_loading()

    def catalog_button(self, emoji: str) -> EmojiButton:
        """Find a generic button outside the independently ordered favorites section."""
        for section in self.picker._sections[1:]:
            for button in section.findChildren(EmojiButton):
                if button.text() == emoji:
                    return button
        raise AssertionError(f'No generic button for {emoji!r}')

    def open_picker(self) -> None:
        """Show the picker as a real popup to exercise its geometry and visibility."""
        self.owner.show()
        self.picker.popup(self.owner.mapToGlobal(QPoint(10, 10)))
        self.app.processEvents()

    @staticmethod
    def mouse_event(button     : EmojiButton,
                    event_type : QEvent.Type,
                    position   : QPoint,
                    mouse      : Qt.MouseButton,
                    held       : Qt.MouseButton,
                    *,
                    modifiers  : Qt.KeyboardModifier = Qt.KeyboardModifier.NoModifier,
                    ) -> QMouseEvent:
        """Construct widget-local pointer input without moving the system cursor."""
        return QMouseEvent(event_type, QPointF(position), QPointF(button.mapToGlobal(position)),
                           mouse, held, modifiers)

    def test_loading_is_batched_and_categories_track_scrolling_and_background_clicks(self) -> None:
        """Prepare one generic button per group and keep the browser open on background clicks."""
        self.assertFalse(self.picker.categories.isEnabled())
        self.picker._load_emoji_batch()
        self.assertEqual(len(self.picker.findChildren(EmojiButton)), 24)
        self.assertTrue(self.picker._load_timer.isActive())
        self.finish_loading()
        self.assertEqual(len(self.picker.findChildren(EmojiButton)), 28)
        self.assertTrue(self.picker.categories.isEnabled())
        self.assertTrue(self.picker._loading_label.isHidden())
        self.assertEqual(self.catalog_button('👍').accessibleName(), 'thumbs up')
        self.picker.emoji_scroll.setFixedHeight(160)
        self.open_picker()
        self.picker._scroll_to_category(-1)
        self.picker.categories.setCurrentRow(2)
        self.assertGreater(self.picker.emoji_scroll.verticalScrollBar().value(), 0)
        self.picker._select_visible_category(0)
        self.assertEqual(self.picker.categories.currentRow(), 0)
        self.picker._select_visible_category(self.picker._sections[-1].y())
        self.assertEqual(self.picker.categories.currentRow(), 2)
        event = self.mouse_event(self.catalog_button('😀'), QEvent.Type.MouseButtonRelease, QPoint(5, 5),
                                 Qt.MouseButton.LeftButton, Qt.MouseButton.NoButton)
        self.picker.mouseReleaseEvent(event)
        self.assertTrue(event.isAccepted())
        self.assertTrue(self.picker.isVisible())
        outside = QMouseEvent(QEvent.Type.MouseButtonRelease, QPointF(-20, -20), QPointF(-20, -20),
                              Qt.MouseButton.LeftButton, Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier)
        self.picker.mouseReleaseEvent(outside)

    def test_generic_click_hold_right_click_and_exact_variant_selection(self) -> None:
        """Emit exact sequences and consume a held selection instead of inserting twice."""
        self.finish_loading()
        simple = self.catalog_button('😀')
        selected = QSignalSpy(self.picker.selected)
        simple.click()
        self.assertEqual(selected.at(0), ['😀'])
        simple._open_variants()
        self.assertIsNone(simple._variant_menu)
        thumbs = self.catalog_button('👍')
        thumbs.setEnabled(False)
        thumbs._open_variants()
        self.assertIsNone(thumbs._variant_menu)
        thumbs.setEnabled(True)
        thumbs._open_held_variants()
        self.assertIsNone(thumbs._variant_menu)
        thumbs.setDown(True)
        thumbs._start_hold()
        self.assertTrue(thumbs._hold_timer.isActive())
        thumbs._open_held_variants()
        menu = thumbs._variant_menu
        assert menu is not None
        thumbs._select_generic()
        self.assertEqual(selected.count(), 1)
        release = self.mouse_event(thumbs, QEvent.Type.MouseButtonRelease, QPoint(10, 10),
                                   Qt.MouseButton.LeftButton, Qt.MouseButton.NoButton)
        thumbs.mouseReleaseEvent(release)
        self.assertTrue(release.isAccepted())
        choices = {button.text(): button for button in menu.findChildren(QPushButton)}
        self.assertEqual(list(choices), ['👍', '👍🏻', '👍🏼', '👍🏽', '👍🏾', '👍🏿'])
        choices['👍🏽'].click()
        self.assertEqual(selected.at(1), ['👍🏽'])
        self.assertFalse(menu.isVisible())
        context = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, QPoint(10, 10),
                                    thumbs.mapToGlobal(QPoint(10, 10)))
        thumbs.contextMenuEvent(context)
        self.assertTrue(context.isAccepted())
        self.assertIs(thumbs._variant_menu, menu)
        self.catalog_button('🤝')._open_variants()
        thumbs.set_favorite_callbacks(self.read_favorites, self.save_favorite)
        self.assertIsNone(thumbs._variant_menu)
        simple._select_variant('😀')
        self.assertEqual(selected.at(2), ['😀'])

    def test_favorites_keep_exact_variants_and_refresh_only_after_confirmed_changes(self) -> None:
        """Show saved order first and retain heading widgets while replacing favorite buttons."""
        self.finish_loading()
        self.favorites = ['👍🏽', '😀']
        self.bind_favorites()
        buttons = self.picker._favorites_section.findChildren(FavoriteEmojiButton)
        self.assertEqual([button.text() for button in buttons], self.favorites)
        self.assertTrue(self.picker._favorites_empty_label.isHidden())
        self.picker.refresh_favorites()
        self.assertEqual(self.picker._favorites_section.findChildren(FavoriteEmojiButton), buttons)
        thumbs = self.catalog_button('👍')
        thumbs._open_variants()
        self.assertEqual(thumbs._favorite_buttons['👍🏽'].text(), '★')
        thumbs._favorite_buttons['👍🏽'].click()
        self.assertEqual(self.favorites, ['😀'])
        self.app.processEvents()
        self.finish_loading()
        self.assertEqual(thumbs._favorite_buttons['👍🏽'].text(), '☆')
        thumbs._favorite_buttons['👍🏽'].click()
        self.app.processEvents()
        self.finish_loading()
        self.assertEqual(self.favorites, ['😀', '👍🏽'])
        self.picker._sort_button.setChecked(True)
        self.favorites.append('👀')
        self.picker.refresh_favorites()
        self.finish_loading()
        self.assertTrue(all(button._sort_mode for button in self.picker._favorites_section.findChildren(FavoriteEmojiButton)))
        self.favorites.clear()
        self.picker.refresh_favorites()
        self.finish_loading()
        self.assertEqual(self.picker._favorites_section.findChildren(FavoriteEmojiButton), [])
        self.assertFalse(self.picker._favorites_empty_label.isHidden())
        self.assertEqual(cast(QGridLayout, self.picker._favorites_section.layout()).count(), 2)

    def test_search_matches_catalog_variants_and_only_exact_saved_tones(self) -> None:
        """Filter categories and compact matches even while the catalog is loading."""
        self.favorites = ['👍🏽', '👍🏾', '😀']
        self.picker.set_favorite_callbacks(self.read_favorites, self.save_favorite, self.move_favorite)
        self.open_picker()
        search = self.picker.search
        search.setText('THUMBS_UP medium-dark')
        self.finish_loading()

        favorites = self.picker._favorites_section.findChildren(FavoriteEmojiButton)
        self.assertEqual([button.text() for button in favorites if not button.isHidden()], ['👍🏾'])
        self.assertFalse(self.catalog_button('👍').isHidden())
        self.assertTrue(self.catalog_button('🤝').isHidden())
        self.assertTrue(self.picker.categories.isRowHidden(1))
        self.assertFalse(self.picker.categories.isRowHidden(2))
        self.assertTrue(favorites[1].property('keyboardSelected'))

        search.setText('no matching emoji')
        self.assertTrue(all(self.picker.categories.isRowHidden(row) for row in range(3)))
        self.assertEqual(self.picker.categories.currentRow(), -1)
        self.assertIsNone(self.picker._keyboard_button)
        selected = QSignalSpy(self.picker.keyboard_selected)
        QTest.keyClick(search, Qt.Key.Key_Down)
        QTest.keyClick(search, Qt.Key.Key_Return)
        self.assertEqual(selected.count(), 0)

        search.clear()
        self.assertTrue(all(not self.picker.categories.isRowHidden(row) for row in range(3)))
        self.assertTrue(favorites[0].property('keyboardSelected'))

    def test_arrow_keys_cross_rows_and_categories_with_search_retaining_focus(self) -> None:
        """Move across visible cells, wrapping across rows and clamping to a short row."""
        self.finish_loading()
        self.open_picker()
        search = self.picker.search
        selected = QSignalSpy(self.picker.keyboard_selected)
        for key, expected in ((Qt.Key.Key_Left, '😀'),
                              (Qt.Key.Key_Right, '😃'),
                              (Qt.Key.Key_Left, '😀'),
                              (Qt.Key.Key_Down, '🙂'),
                              (Qt.Key.Key_Left, '😂'),
                              (Qt.Key.Key_Right, '🙂'),
                              (Qt.Key.Key_Down, '🤩'),
                              (Qt.Key.Key_Down, '😛'),
                              (Qt.Key.Key_Down, '👍'),
                              (Qt.Key.Key_Up, '😛'),
                              (Qt.Key.Key_Left, '😋')):
            with self.subTest(key=key, emoji=expected):
                QTest.keyClick(search, key)
                self.assertTrue(self.catalog_button(expected).property('keyboardSelected'))
                self.assertTrue(search.hasFocus())

        QTest.keyClick(search, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClick(search, Qt.Key.Key_Return,
                       Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
        repeat = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier, '', True)
        self.assertTrue(self.picker.choose_with_key(search, repeat))
        self.assertEqual(selected.count(), 1)
        self.assertEqual(selected.at(0), ['😋', True])

        # Recover when a previously selected cell is hidden before the next navigation event.
        self.catalog_button('😋').hide()
        QTest.keyClick(search, Qt.Key.Key_Down)
        self.assertTrue(self.catalog_button('😀').property('keyboardSelected'))
        QTest.keyClick(search, Qt.Key.Key_Escape)
        self.assertFalse(self.picker.isVisible())

    def test_picker_keys_route_only_while_active_and_redirect_text_to_search(self) -> None:
        """Leave unrelated popups and modified arrows to Qt and resume typing from categories."""
        self.finish_loading()
        search = self.picker.search
        enter  = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
        self.assertFalse(self.picker.choose_with_key(search, enter))

        other = QMenu(self.owner)
        other.addAction('Unrelated action')
        other.popup(self.owner.mapToGlobal(QPoint(10, 10)))
        self.assertIs(QApplication.activePopupWidget(), other)
        self.assertFalse(self.picker.choose_with_key(other, enter))
        other.close()

        self.open_picker()
        alt = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Alt, Qt.KeyboardModifier.AltModifier)
        self.assertTrue(self.picker.choose_with_key(search, alt))
        modified_arrow = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Left, Qt.KeyboardModifier.ControlModifier)
        self.assertFalse(self.picker.choose_with_key(search, modified_arrow))
        categories = self.picker.categories
        categories.setFocus()
        QTest.keyClick(categories, Qt.Key.Key_H)
        self.assertTrue(search.hasFocus())
        self.assertEqual(search.text(), 'h')

    def test_keyboard_selects_skin_tones_and_toggles_exact_favorites(self) -> None:
        """Navigate tones, save one with Shift and insert with either Enter gesture."""
        self.bind_favorites()
        self.open_picker()
        search   = self.picker.search
        selected = QSignalSpy(self.picker.keyboard_selected)
        search.setText('thumbs up')
        QTest.keyClick(search, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
        self.assertEqual(self.favorites, ['👍'])
        self.finish_loading()

        thumb = self.picker._keyboard_button
        assert thumb is not None
        QTest.keyClick(search, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        menu = thumb._variant_menu
        assert menu is not None
        self.assertIs(QApplication.activePopupWidget(), menu)
        self.assertTrue(thumb._variant_buttons[0].hasFocus())
        QTest.keyClick(menu, Qt.Key.Key_Left)
        self.assertTrue(thumb._variant_buttons[-1].hasFocus())
        QTest.keyClick(menu, Qt.Key.Key_Right)
        QTest.keyClick(menu, Qt.Key.Key_Right)
        self.assertTrue(thumb._variant_buttons[1].hasFocus())

        repeat = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier, '', True)
        self.assertTrue(thumb.choose_variant_with_key(repeat))
        QTest.keyClick(menu, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        self.assertEqual(selected.count(), 0)
        QTest.keyClick(menu, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
        self.assertEqual(self.favorites, ['👍', '👍🏻'])
        QTest.keyClick(menu, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(selected.count(), 1)
        self.assertEqual(selected.at(0), ['👍🏻', True])
        self.assertTrue(menu.isVisible())
        QTest.keyClick(menu, Qt.Key.Key_Return)
        self.assertEqual(selected.count(), 2)
        self.assertEqual(selected.at(1), ['👍🏻', False])
        self.assertFalse(menu.isVisible())
        self.assertTrue(search.hasFocus())

        QTest.keyClick(search, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        self.assertTrue(menu.isVisible())
        QTest.keyClick(menu, Qt.Key.Key_Escape)
        self.assertFalse(menu.isVisible())
        self.assertTrue(self.picker.isVisible())
        self.assertEqual(selected.count(), 2)

        self.app.processEvents()
        self.finish_loading()
        search.setText('light skin tone')
        favorite = self.picker._keyboard_button
        assert isinstance(favorite, FavoriteEmojiButton)
        self.assertEqual(favorite.text(), '👍🏻')
        QTest.keyClick(search, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        self.assertTrue(favorite._variant_buttons[1].hasFocus())

    def test_shift_click_updates_favorites_without_inserting_even_during_sorting(self) -> None:
        """Stop a held Shift-click from opening variants and allow removal in sort mode."""
        self.bind_favorites()
        self.open_picker()
        thumb    = self.catalog_button('👍')
        selected = QSignalSpy(self.picker.selected)
        shift    = Qt.KeyboardModifier.ShiftModifier
        left     = Qt.MouseButton.LeftButton
        point    = thumb.rect().center()
        press    = QEvent.Type.MouseButtonPress
        release  = QEvent.Type.MouseButtonRelease
        no_held  = Qt.MouseButton.NoButton
        thumb.mousePressEvent(self.mouse_event(thumb, press, point, left, left, modifiers=shift))
        self.assertTrue(thumb.isDown())
        self.assertFalse(thumb._hold_timer.isActive())
        thumb.mouseReleaseEvent(self.mouse_event(thumb, release, point, left, no_held, modifiers=shift))
        self.assertEqual(self.favorites, ['👍'])
        self.assertFalse(thumb.isDown())
        self.app.processEvents()
        self.finish_loading()

        favorite = self.picker._favorites_section.findChildren(FavoriteEmojiButton)[0]
        point    = favorite.rect().center()
        keyboard = QSignalSpy(self.picker.keyboard_selected)
        favorite.choose_with_key(Qt.KeyboardModifier.NoModifier)
        self.assertEqual(keyboard.count(), 1)
        self.assertEqual(keyboard.at(0), ['👍', False])

        self.picker._sort_button.setChecked(True)
        favorite.choose_with_key(Qt.KeyboardModifier.NoModifier)
        self.assertEqual(keyboard.count(), 1)
        favorite.mousePressEvent(self.mouse_event(favorite, press, point, left, left, modifiers=shift))
        favorite.mouseReleaseEvent(self.mouse_event(favorite, release, point, left, no_held, modifiers=shift))
        self.assertEqual(self.favorites, [])
        self.assertEqual(selected.count(), 0)
        self.assertFalse(favorite.isDown())
        self.assertTrue(self.picker.isVisible())

    def test_shift_favorites_highlights_exact_variants_and_tracks_key_and_application_state(self) -> None:
        """Highlight saved groups while Shift is held without consuming the menu's own events."""
        self.favorites = ['👍🏽']
        self.bind_favorites()
        self.open_picker()
        thumbs = self.catalog_button('👍')
        thumbs._open_variants()
        self.picker.show_favorite_highlights(True)
        self.assertTrue(thumbs.property('favoriteHighlighted'))
        menu = thumbs._variant_menu
        assert menu is not None
        choices = {button.text(): button for button in menu.findChildren(QPushButton) if button.text() in thumbs._variants}
        self.assertTrue(choices['👍🏽'].property('favoriteHighlighted'))
        self.assertFalse(choices['👍'].property('favoriteHighlighted'))
        self.picker.show_favorite_highlights(True)
        with patch.object(QGuiApplication, 'keyboardModifiers', return_value=Qt.KeyboardModifier.ShiftModifier):
            thumbs.click()
            self.assertEqual(self.favorites, ['👍🏽', '👍'])
            thumbs._select_variant('👍🏽')
            self.assertEqual(self.favorites, ['👍'])
        self.catalog_button('😀')._toggle_favorite('😀')
        self.assertEqual(self.favorites, ['👍', '😀'])
        observer = self.picker._favorite_key_filter
        for event_type, highlighted in ((QEvent.Type.KeyRelease, False), (QEvent.Type.KeyPress, True)):
            event = QKeyEvent(event_type, Qt.Key.Key_Shift, Qt.KeyboardModifier.NoModifier)
            self.assertFalse(observer.eventFilter(thumbs, event))
            self.assertEqual(self.picker._highlight_favorites, highlighted)
        repeat = QKeyEvent(QEvent.Type.KeyRelease, Qt.Key.Key_Shift, Qt.KeyboardModifier.NoModifier, '', True)
        observer.eventFilter(thumbs, repeat)
        self.assertTrue(self.picker._highlight_favorites)
        observer.eventFilter(thumbs, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_A, Qt.KeyboardModifier.NoModifier))
        observer.eventFilter(thumbs, QEvent(QEvent.Type.User))
        for state, shift, expected in ((Qt.ApplicationState.ApplicationInactive, Qt.KeyboardModifier.ShiftModifier, False),
                                       (Qt.ApplicationState.ApplicationActive, Qt.KeyboardModifier.ShiftModifier, True),
                                       (Qt.ApplicationState.ApplicationActive, Qt.KeyboardModifier.NoModifier, False)):
            with patch.object(QGuiApplication, 'applicationState', return_value=state), \
                    patch.object(QGuiApplication, 'queryKeyboardModifiers', return_value=shift):
                observer.eventFilter(thumbs, QEvent(QEvent.Type.ApplicationStateChange))
            self.assertEqual(self.picker._highlight_favorites, expected)
        self.picker.close()
        self.assertFalse(self.picker._highlight_favorites)

    def test_callback_errors_preserve_the_last_favorites_view_and_emit_feedback(self) -> None:
        """Keep failed reads, writes and moves inside the Qt boundary without showing success."""
        self.finish_loading()
        thumbs = self.catalog_button('👍')
        thumbs._toggle_favorite('👍')
        thumbs._get_favorites = self.read_favorites
        thumbs._toggle_favorite('👍')
        thumbs._get_favorites = None
        thumbs._set_favorite = self.save_favorite
        thumbs._toggle_favorite('👍')
        self.picker.refresh_favorites()
        self.picker._save_favorite_move('👍', 0)
        self.favorites = ['👍🏽']
        self.bind_favorites()
        errors = QSignalSpy(self.picker.favorite_error)
        initial = self.picker._favorite_order
        for error_type in (OSError, RuntimeError, ValidationError):
            failure = Mock(side_effect=error_type('favorite operation failed'))
            self.picker._get_favorites = failure
            self.picker.refresh_favorites()
            self.assertEqual(self.picker._favorite_order, initial)
            thumbs.set_favorite_callbacks(failure, self.save_favorite)
            thumbs._open_variants()
            self.assertIsNone(thumbs._variant_menu)
            thumbs._toggle_favorite('👍')
            thumbs.set_favorite_callbacks(self.read_favorites, failure)
            thumbs._toggle_favorite('👍')
            self.picker._move_favorite = failure
            self.picker._save_favorite_move('👍🏽', 1)
        self.assertEqual(errors.count(), 15)
        self.assertEqual(self.favorites, ['👍🏽'])

    def test_sort_mode_consumes_clicks_and_emits_only_threshold_crossing_drags(self) -> None:
        """Keep favorites insertable normally and use local pointer gestures only in sort mode."""
        self.favorites = ['👍🏽', '👀']
        self.bind_favorites()
        button, simple = self.picker._favorites_section.findChildren(FavoriteEmojiButton)
        selected = QSignalSpy(self.picker.selected)
        button.click()
        self.assertEqual(selected.at(0), ['👍🏽'])
        button._open_variants()
        button.close_variants()
        simple.set_sort_mode(False)
        event = self.mouse_event(button, QEvent.Type.MouseMove, QPoint(10, 10),
                                 Qt.MouseButton.NoButton, Qt.MouseButton.NoButton)
        button.mouseMoveEvent(event)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.picker._sort_button.setChecked(True)
        self.assertEqual(self.picker._sort_button.toolTip(), 'Finish sorting favorites')
        before = selected.count()
        button.click()
        button._start_hold()
        button._open_variants()
        self.assertEqual(selected.count(), before)
        moved = QSignalSpy(button.drag_moved)
        dropped = QSignalSpy(button.dropped)
        press = self.mouse_event(button, QEvent.Type.MouseButtonPress, QPoint(10, 10),
                                 Qt.MouseButton.RightButton, Qt.MouseButton.RightButton)
        button.mousePressEvent(press)
        self.assertFalse(button.isDown())
        press = self.mouse_event(button, QEvent.Type.MouseButtonPress, QPoint(10, 10),
                                 Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton)
        button.mousePressEvent(press)
        self.assertTrue(button.isDown())
        for position, held in ((QPoint(11, 10), Qt.MouseButton.NoButton),
                                (QPoint(11, 10), Qt.MouseButton.LeftButton),
                                (QPoint(40, 10), Qt.MouseButton.LeftButton),
                                (QPoint(41, 10), Qt.MouseButton.LeftButton)):
            button.mouseMoveEvent(self.mouse_event(button, QEvent.Type.MouseMove, position,
                                                    Qt.MouseButton.NoButton, held))
        self.assertEqual(moved.count(), 2)
        release = self.mouse_event(button, QEvent.Type.MouseButtonRelease, QPoint(41, 10),
                                   Qt.MouseButton.LeftButton, Qt.MouseButton.NoButton)
        button.mouseReleaseEvent(release)
        self.assertEqual(dropped.count(), 1)
        self.assertFalse(button._dragging)
        button.mouseReleaseEvent(release)
        self.assertEqual(dropped.count(), 1)
        self.picker._sort_button.setChecked(False)
        self.assertEqual(button.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        self.assertEqual(self.picker._sort_button.accessibleName(), 'Sort favorites')

    def test_drop_gaps_reorder_forward_and_backward_and_paint_in_the_accent_color(self) -> None:
        """Show gap positions and translate them into the final saved record order."""
        self.favorites = ['😀', '👍🏽', '😍']
        self.bind_favorites()
        self.open_picker()
        self.picker._sort_button.setChecked(True)
        grid = self.picker._favorites_section
        palette = grid.palette()
        palette.setColor(QPalette.ColorRole.WindowText, QColor('#123abc'))
        grid.setPalette(palette)
        first = grid.findChildren(FavoriteEmojiButton)[0]
        before = grid.mapToGlobal(QPoint(first.x(), first.geometry().center().y()))
        grid.preview_drop(before)
        grid.preview_drop(before)
        self.assertEqual(grid._drop_index, 0)
        image = grid.grab().toImage()
        self.assertEqual(image.pixelColor(first.x() - 2, first.geometry().center().y()), QColor('#123abc'))
        last = grid.findChildren(FavoriteEmojiButton)[-1]
        after = grid.mapToGlobal(QPoint(last.geometry().right(), last.geometry().center().y()))
        grid.preview_drop(after)
        self.assertEqual(grid._drop_index, 3)
        image = grid.grab().toImage()
        self.assertEqual(image.pixelColor(last.geometry().right() + 2, last.geometry().center().y()), QColor('#123abc'))
        grid.drop_emoji('😀', after)
        self.app.processEvents()
        self.finish_loading()
        self.assertEqual(self.favorites, ['👍🏽', '😍', '😀'])
        first = grid.findChildren(FavoriteEmojiButton)[0]
        before = grid.mapToGlobal(QPoint(first.x(), first.geometry().center().y()))
        grid.drop_emoji('😀', before)
        self.app.processEvents()
        self.finish_loading()
        self.assertEqual(self.favorites, ['😀', '👍🏽', '😍'])
        grid.drop_emoji('😀', grid.mapToGlobal(QPoint(-20, -20)))
        self.assertIsNone(grid._drop_index)
        self.assertFalse(grid._scroll_timer.isActive())
        self.favorites.clear()
        self.picker.refresh_favorites()
        self.finish_loading()
        grid._drop_index = 0
        grid.grab()
        self.picker.close()
        self.assertIsNone(grid._drop_index)

    def test_drag_scrolls_at_viewport_edges_and_clears_offscreen_feedback(self) -> None:
        """Allow long favorite lists to scroll during a drag without accepting invisible drops."""
        self.favorites = list(self.picker._variants_by_emoji)
        self.bind_favorites()
        self.picker.emoji_scroll.setFixedHeight(160)
        self.open_picker()
        grid = self.picker._favorites_section
        viewport = self.picker.emoji_scroll.viewport()
        bar = self.picker.emoji_scroll.verticalScrollBar()
        self.assertGreater(bar.maximum(), 48)
        bar.setValue(48)
        for point, expected in ((QPoint(10, 1), 24), (QPoint(10, viewport.height() - 1), 48),
                                 (QPoint(10, viewport.height() // 2), 48)):
            position = viewport.mapToGlobal(point)
            with patch('src.gui.transmitter.main_window.conversation_pane.emoji_picker.QCursor.pos', return_value=position):
                grid._scroll_for_drag()
            self.assertEqual(bar.value(), expected)

        # A scroll tick can arrive as soon as the last row becomes visible.
        bottom = grid.mapTo(viewport, grid.rect().bottomLeft()).y()
        bar.setValue(bar.value() + bottom - viewport.rect().bottom() - 5)
        before = bar.value()
        edge   = viewport.mapToGlobal(QPoint(10, viewport.rect().bottom()))
        with patch('src.gui.transmitter.main_window.conversation_pane.emoji_picker.QCursor.pos', return_value=edge):
            grid._scroll_for_drag()
            grid._scroll_for_drag()
        self.assertEqual(bar.value(), before + 5)
        self.assertIsNotNone(grid._drop_index)

        bar.setValue(0)
        grid.preview_drop(grid.mapToGlobal(QPoint(10, grid.height() - 1)))
        self.assertIsNone(grid._drop_index)
        self.assertFalse(grid._scroll_timer.isActive())

    def test_reordering_search_results_keeps_hidden_favorites_in_relative_order(self) -> None:
        """Translate visible drop gaps to saved positions without moving hidden records."""
        for drop_index, expected in ((1, ['👍🏻', '😀', '👍🏽', '😍', '👍🏿']),
                                     (2, ['👍🏻', '😀', '👍🏽', '😍', '👍🏿']),
                                     (0, ['👍🏽', '👍🏻', '😀', '😍', '👍🏿']),
                                     (3, ['👍🏻', '😀', '😍', '👍🏿', '👍🏽'])):
            with self.subTest(gap=drop_index):
                self.favorites = ['👍🏻', '😀', '👍🏽', '😍', '👍🏿']
                self.bind_favorites()
                self.picker.search.setText('thumbs up')
                self.picker._save_favorite_move('👍🏽', drop_index)
                self.finish_loading()
                self.assertEqual(self.favorites, expected)


if __name__ == '__main__':
    unittest.main()
