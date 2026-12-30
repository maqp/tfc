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

from collections.abc import Callable, Iterator
from functools import partial
from typing import Optional as O, cast

from PySide6.QtCore import QEvent, QObject, QPoint, QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import QContextMenuEvent, QCursor, QHideEvent, QKeyEvent, QMouseEvent, QPaintEvent, QPainter, QPen, QShowEvent
from PySide6.QtWidgets import (QApplication, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
                               QPushButton, QScrollArea, QVBoxLayout, QWidget, QWidgetAction)

from src.common.emoji_data import emoji_dict
from src.common.exceptions import ValidationError
from src.gui.common.widgets.buttons import RoundedMenu


# Keep 44px buttons unchanged when their border grows from one to two pixels.
EMOJI_BUTTON_STYLE = ('QPushButton { font-size: 26px; padding: 0; min-height: 42px; }'
                      'QPushButton[favoriteHighlighted="true"] { min-height: 40px; }')

EMOJI_FAVORITE_STYLE  = 'QPushButton { font-size: 18px; padding: 0; min-height: 22px; }'
EMOJI_FAVORITE_ERRORS = (OSError, RuntimeError, ValidationError)
EMOJI_COLUMNS         = 8


def _set_button_highlight(button        : QPushButton,
                          property_name : str,
                          highlighted   : bool,
                          ) -> None:
    """Refresh the button's style when a highlight changes."""
    if bool(button.property(property_name)) == highlighted:
        return
    button.setProperty(property_name, highlighted)
    style = button.style()
    style.unpolish(button)
    style.polish(button)
    button.update()


class EmojiButton(QPushButton):
    """Insert an emoji on click or offer its skin tones on hold or right-click."""

    selected          = Signal(str)
    keyboard_selected = Signal(str, bool)
    favorite_error    = Signal(str)

    def __init__(self,
                 variants : dict[str, tuple[str, str, *tuple[str, ...]]],
                 parent   : QWidget,
                 *,
                 emoji    : O[str] = None,
                 ) -> None:
        """Create a button for a generic emoji or an exact favorite variant."""
        if emoji is None:
            emoji = next(iter(variants))
        super().__init__(emoji, parent)
        self._emoji    = emoji
        self._variants = variants
        self._held     = False

        self._variant_menu     : O[RoundedMenu]                 = None
        self._variant_buttons  : list[QPushButton]              = []
        self._favorite_buttons : dict[str, QPushButton]         = {}
        self._get_favorites    : O[Callable[[], list[str]]]     = None
        self._set_favorite     : O[Callable[[str, bool], bool]] = None

        self.setFixedSize(44, 44)
        # Keep the draft's selection intact on mouse clicks while retaining keyboard access.
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setProperty('role', 'emoji')
        self.setStyleSheet(EMOJI_BUTTON_STYLE)
        self.setAccessibleName(variants[self._emoji][1])
        tooltip = variants[self._emoji][1]
        if len(variants) > 1:
            tooltip += '\nHold or right-click to choose a skin tone'
        self.setToolTip(tooltip)

        self._hold_timer = QTimer(self)
        self._hold_timer.setSingleShot(True)
        self._hold_timer.setInterval(500)
        self._hold_timer.timeout.connect(self._open_held_variants)
        self.pressed.connect(self._start_hold)
        self.released.connect(self._hold_timer.stop)
        self.clicked.connect(self._select_generic)

    def _start_hold(self) -> None:
        """Start variant selection only for emojis with skin tone choices."""
        self._held = False
        if len(self._variants) > 1:
            self._hold_timer.start()

    def _select_generic(self) -> None:
        """Toggle a favorite on Shift-click or insert unless variants already opened."""
        if not self._held:
            if (self._get_favorites is not None
                    and QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier):
                self._toggle_favorite(self._emoji)
            else:
                self.selected.emit(self._emoji)

    def matches_search(self, terms: list[str], *, exact: bool) -> bool:
        """Match the emoji, names or keywords of the applicable skin tones."""
        emojis = (self._emoji,) if exact else tuple(self._variants)
        for emoji in emojis:
            words = ' '.join((emoji, *self._variants[emoji]))
            words = words.casefold().replace('_', ' ').replace('-', ' ')
            if all(term in words for term in terms):
                return True
        return False

    def choose_with_key(self, modifiers: Qt.KeyboardModifier) -> None:
        """Apply an Enter gesture to the current emoji."""
        if modifiers == Qt.KeyboardModifier.AltModifier:
            self._open_variants()
        elif modifiers == Qt.KeyboardModifier.ShiftModifier:
            self._toggle_favorite(self._emoji)
        elif modifiers in (Qt.KeyboardModifier.NoModifier, Qt.KeyboardModifier.ControlModifier):
            self.keyboard_selected.emit(self._emoji, modifiers == Qt.KeyboardModifier.ControlModifier)

    def choose_variant_with_key(self, event: QKeyEvent) -> bool:
        """Navigate skin tones and apply an Enter gesture to the focused tone."""
        menu = self._variant_menu
        assert menu is not None
        key = event.key()
        if key == Qt.Key.Key_Escape:
            menu.close()
            return True
        if key not in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            return False

        buttons = self._variant_buttons
        index   = next((i for i, button in enumerate(buttons) if button.hasFocus()), 0)
        if key in (Qt.Key.Key_Left, Qt.Key.Key_Right):
            step = -1 if key == Qt.Key.Key_Left else 1
            buttons[(index + step) % len(buttons)].setFocus()
            return True
        if event.isAutoRepeat():
            return True

        modifiers = event.modifiers() & ~Qt.KeyboardModifier.KeypadModifier
        emoji     = buttons[index].text()
        if modifiers == Qt.KeyboardModifier.ShiftModifier:
            self._toggle_favorite(emoji)
        elif modifiers in (Qt.KeyboardModifier.NoModifier, Qt.KeyboardModifier.ControlModifier):
            keep_open = modifiers == Qt.KeyboardModifier.ControlModifier
            if not keep_open:
                menu.close()
            self.keyboard_selected.emit(emoji, keep_open)
        return True

    def _open_held_variants(self) -> None:
        """Open skin tone choices only while the left mouse button remains held."""
        if self.isDown():
            self._open_variants()

    def contextMenuEvent(self, event: QContextMenuEvent) -> None:
        """Open skin tone and favorite choices without inserting an emoji."""
        self._open_variants()
        event.accept()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Keep a Shift-click from opening skin tones while the button is held."""
        super().mousePressEvent(event)
        if self._get_favorites is not None and event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
            self._hold_timer.stop()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Complete a favorite click or let Qt complete an ordinary click."""
        if self._held:
            event.accept()
            return
        if not self._release_favorite_click(event):
            super().mouseReleaseEvent(event)

    def _release_favorite_click(self, event: QMouseEvent) -> bool:
        """Toggle a favorite when a Shift-click completes inside the button."""
        if (self._get_favorites is None or not event.modifiers() & Qt.KeyboardModifier.ShiftModifier
                or event.button() != Qt.MouseButton.LeftButton or not self.isDown()
                or not self.hitButton(event.position().toPoint())):
            return False

        self._hold_timer.stop()
        self.setDown(False)
        self._toggle_favorite(self._emoji)
        event.accept()
        return True

    def _open_variants(self) -> None:
        """Show all skin tones and their confirmed favorite status above the button."""
        if not self.isEnabled() or (len(self._variants) == 1 and self._get_favorites is None):
            return
        self._hold_timer.stop()
        self._held = True
        self.setDown(False)

        favorites: list[str] = []
        if self._get_favorites is not None:
            try:
                favorites = self._get_favorites()
            except EMOJI_FAVORITE_ERRORS as error:
                self.favorite_error.emit(str(error))
                return
        menu = self._variant_menu
        if menu is None:
            menu = RoundedMenu(self)

            choices = QWidget(menu)
            layout  = QGridLayout(choices)
            layout.setContentsMargins(8, 8, 8, 8)
            layout.setSpacing(4)

            for index, (emoji, metadata) in enumerate(self._variants.items()):
                row = index // 6
                if self._get_favorites is not None:
                    row *= 2
                button = QPushButton(emoji, choices)
                button.setFixedSize(44, 44)
                button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
                button.setCursor(Qt.CursorShape.PointingHandCursor)
                button.setProperty('role', 'emoji')
                button.setStyleSheet(EMOJI_BUTTON_STYLE)
                button.setToolTip(metadata[1])
                button.setAccessibleName(metadata[1])
                button.clicked.connect(lambda _checked=False, choice=emoji: self._select_variant(choice))
                layout.addWidget(button, row, index % 6)
                self._variant_buttons.append(button)

                if self._get_favorites is not None:
                    favorite_button = QPushButton(choices)
                    favorite_button.setFixedSize(44, 24)
                    favorite_button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
                    favorite_button.setCursor(Qt.CursorShape.PointingHandCursor)
                    favorite_button.setStyleSheet(EMOJI_FAVORITE_STYLE)
                    favorite_button.clicked.connect(lambda _checked=False, choice=emoji: self._toggle_favorite(choice))
                    layout.addWidget(favorite_button, row + 1, index % 6)
                    self._favorite_buttons[emoji] = favorite_button

            action = QWidgetAction(menu)
            action.setDefaultWidget(choices)
            menu.addAction(action)
            self._variant_menu = menu

        for emoji, button in self._favorite_buttons.items():
            self._show_favorite_status(emoji, button, emoji in favorites)
        self.show_favorite_highlights(frozenset(favorites),
                                      bool(QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier))
        menu.adjustSize()
        position = self.mapToGlobal(QPoint(0, -menu.height() - 4))
        menu.popup(position)
        # The menu buttons are built in the same order as the catalog variants.
        index = list(self._variants).index(self._emoji)
        self._variant_buttons[index].setFocus()

    def set_favorite_callbacks(self,
                               get_favorites : Callable[[], list[str]],
                               set_favorite  : Callable[[str, bool], bool],
                               ) -> None:
        """Attach backend requests and rebuild cached choices with favorite controls."""
        self.close_variants()
        if self._variant_menu is not None:
            self._variant_menu.deleteLater()
            self._variant_menu = None
        self._variant_buttons.clear()
        self._favorite_buttons.clear()
        self._get_favorites = get_favorites
        self._set_favorite  = set_favorite

        tooltip = (self._variants[self._emoji][1] + '\nShift-click to add or remove a favorite'
                   + '\nCtrl-click to insert and keep the browser open')
        if len(self._variants) > 1:
            tooltip += '\nHold or right-click to choose a skin tone'
        self.setToolTip(tooltip)

    def show_favorite_highlights(self,
                                 favorites : frozenset[str],
                                 enabled   : bool,
                                 ) -> None:
        """Outline saved groups in the grid and exact saved variants in their popover."""
        group_saved = enabled and any(emoji in favorites for emoji in self._variants)
        _set_button_highlight(self, 'favoriteHighlighted', group_saved)
        for button in self._variant_buttons:
            _set_button_highlight(button, 'favoriteHighlighted', enabled and button.text() in favorites)

    def _toggle_favorite(self, emoji: str) -> None:
        """Save a favorite toggle and refresh its star when variant choices are loaded."""
        if self._get_favorites is None or self._set_favorite is None:
            return

        try:
            saved = self._set_favorite(emoji, emoji not in self._get_favorites())
        except EMOJI_FAVORITE_ERRORS as error:
            self.favorite_error.emit(str(error))
            return
        button = self._favorite_buttons.get(emoji)
        if button is not None:
            self._show_favorite_status(emoji, button, saved)

    def _show_favorite_status(self,
                              emoji    : str,
                              button   : QPushButton,
                              favorite : bool,
                              ) -> None:
        """Display the stored favorite state with a filled or outlined star."""
        action = 'Remove from favorites' if favorite else 'Add to favorites'
        label  = self._variants[emoji][1]
        button.setText('★' if favorite else '☆')
        button.setToolTip(f'{action}: {label}')
        button.setAccessibleName(f'{action}: {label}')

    def _select_variant(self, emoji: str) -> None:
        """Toggle the exact variant on Shift-click or close its menu and insert it."""
        if (self._get_favorites is not None
                and QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier):
            self._toggle_favorite(emoji)
            return
        if self._variant_menu is not None:
            self._variant_menu.close()
        self.selected.emit(emoji)

    def close_variants(self) -> None:
        """Cancel a pending hold and close any open skin tone choices."""
        self._hold_timer.stop()
        self.setDown(False)
        if self._variant_menu is not None:
            self._variant_menu.close()

    def hideEvent(self, event: QHideEvent) -> None:
        """Cancel a pending hold and close variants when the picker disappears."""
        self.close_variants()
        super().hideEvent(event)


class FavoriteEmojiButton(EmojiButton):
    """Insert favorites normally and reserve mouse gestures for sorting when enabled."""

    drag_moved = Signal(QPoint)
    dropped    = Signal(str, QPoint)

    def __init__(self,
                 variants : dict[str, tuple[str, str, *tuple[str, ...]]],
                 parent   : QWidget,
                 *,
                 emoji    : str,
                 ) -> None:
        """Retain normal emoji gestures until the user enables sort mode."""
        super().__init__(variants, parent, emoji=emoji)
        self._press_position : QPoint = QPoint()
        self._sort_mode      : bool   = False
        self._dragging       : bool   = False

    def set_sort_mode(self, enabled: bool) -> None:
        """Cancel pending gestures and switch between insertion and local dragging."""
        self.close_variants()
        self._sort_mode = enabled
        self._dragging  = False
        self._held      = False
        self.setCursor(Qt.CursorShape.OpenHandCursor if enabled else Qt.CursorShape.PointingHandCursor)

        tooltip = self._variants[self._emoji][1]
        if enabled:
            tooltip += '\nDrag to reorder favorites'
        else:
            tooltip += '\nShift-click to add or remove a favorite'
            tooltip += '\nCtrl-click to insert and keep the browser open'
            if len(self._variants) > 1:
                tooltip += '\nHold or right-click to choose a skin tone'
        self.setToolTip(tooltip)

    def _start_hold(self) -> None:
        """Offer held skin tones only while sorting is off."""
        if not self._sort_mode:
            super()._start_hold()

    def _select_generic(self) -> None:
        """Suppress mouse and keyboard insertion while the favorite is being sorted."""
        if not self._sort_mode:
            super()._select_generic()

    def choose_with_key(self, modifiers: Qt.KeyboardModifier) -> None:
        """Keep favorite sorting free of insertion and star changes."""
        if not self._sort_mode:
            super().choose_with_key(modifiers)

    def _open_variants(self) -> None:
        """Keep sorting gestures from opening an inserting skin tone menu."""
        if not self._sort_mode:
            super()._open_variants()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Consume presses in sort mode without starting normal emoji selection."""
        if not self._sort_mode:
            super().mousePressEvent(event)
            return
        self._dragging = False
        if event.button() == Qt.MouseButton.LeftButton:
            self._press_position = event.position().toPoint()
            self.setDown(True)
        event.accept()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Preview a local favorite move after crossing the drag threshold."""
        if not self._sort_mode:
            super().mouseMoveEvent(event)
            return
        distance = (event.position().toPoint() - self._press_position).manhattanLength()
        if event.buttons() & Qt.MouseButton.LeftButton:
            if self._dragging or distance >= QApplication.startDragDistance():
                self._dragging = True
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
                self.drag_moved.emit(event.globalPosition().toPoint())
        event.accept()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Finish a drag or allow Shift-click to remove a favorite during sorting."""
        if not self._sort_mode:
            super().mouseReleaseEvent(event)
            return
        if not self._dragging and self._release_favorite_click(event):
            return
        self.setDown(False)
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        if self._dragging and event.button() == Qt.MouseButton.LeftButton:
            self.dropped.emit(self._emoji, event.globalPosition().toPoint())
        self._dragging = False
        event.accept()

    def hideEvent(self, event: QHideEvent) -> None:
        """Cancel a pending move when the picker closes or this favorite is replaced."""
        self._dragging = False
        super().hideEvent(event)


class FavoritesGrid(QWidget):
    """Preview local favorite moves with a drop marker and edge scrolling."""

    moved = Signal(str, int)

    def __init__(self,
                 scroll_area : QScrollArea,
                 parent      : QWidget,
                 ) -> None:
        """Keep the drop marker and scrolling local to the favorites section."""
        super().__init__(parent)
        self.setProperty('role', 'emojiFavoritesGrid')
        self._scroll_area  : QScrollArea = scroll_area
        self._drop_index   : O[int]      = None
        self._scroll_timer : QTimer      = QTimer(self)
        self._scroll_timer.setInterval(50)
        self._scroll_timer.timeout.connect(self._scroll_for_drag)

    def preview_drop(self, position: QPoint) -> None:
        """Show a gap only while the pointer is over visible favorites."""
        local    = self.mapFromGlobal(position)
        viewport = self._scroll_area.viewport()
        if (not self.rect().contains(local)
                or not viewport.rect().contains(viewport.mapFromGlobal(position))):
            self.clear_drop_position()
            return
        self._show_drop_position(local)
        if not self._scroll_timer.isActive():
            self._scroll_timer.start()

    def _show_drop_position(self, position: QPoint) -> None:
        """Choose a gap in the eight-column grid, including before and after all items."""
        grid = cast(QGridLayout, self.layout())
        item = grid.itemAt(2)
        assert item is not None
        first = item.widget()
        assert first is not None
        spacing = grid.spacing()
        row     = max(0, (position.y() - first.y() + spacing // 2) // (first.height() + spacing))
        column  = max(0, (position.x() - first.x() + first.width() // 2) // (first.width() + spacing))

        self._drop_index = min(row * EMOJI_COLUMNS + min(column, EMOJI_COLUMNS), grid.count() - 2)
        self.update()

    def _scroll_for_drag(self) -> None:
        """Scroll near viewport edges while keeping the final favorite row reachable."""
        viewport = self._scroll_area.viewport()
        position = viewport.mapFromGlobal(QCursor.pos())
        bar      = self._scroll_area.verticalScrollBar()
        if position.y() < 32:
            bar.setValue(bar.value() - 24)
        elif position.y() > viewport.height() - 32:
            bottom    = self.mapTo(viewport, self.rect().bottomLeft()).y()
            remaining = max(0, bottom - viewport.rect().bottom())
            bar.setValue(bar.value() + min(24, remaining))
        self.preview_drop(QCursor.pos())

    def drop_emoji(self,
                   emoji    : str,
                   position : QPoint,
                   ) -> None:
        """Request a saved move on release within favorites, then clear the marker."""
        self.preview_drop(position)
        index = self._drop_index
        self.clear_drop_position()
        if index is not None:
            self.moved.emit(emoji, index)

    def clear_drop_position(self) -> None:
        """Remove transient feedback without changing the favorites list."""
        self._scroll_timer.stop()
        self._drop_index = None
        self.update()

    def hideEvent(self, event: QHideEvent) -> None:
        """Stop drag feedback when the browser is dismissed."""
        self.clear_drop_position()
        super().hideEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        """Paint an insertion line in the gap before or after the target emoji."""
        super().paintEvent(event)
        if self._drop_index is None:
            return
        grid  = cast(QGridLayout, self.layout())
        count = grid.count() - 2
        if count == 0:
            return
        index = min(self._drop_index, count - 1)

        item = grid.itemAt(index + 2)
        assert item is not None

        button = item.widget()
        assert button is not None

        x = button.x() - 2 if self._drop_index < count else button.geometry().right() + 2

        painter = QPainter(self)
        painter.setPen(QPen(self.palette().windowText().color(), 2))
        painter.drawLine(x, button.y(), x, button.geometry().bottom())
        painter.end()


class FavoriteHighlightFilter(QObject):
    """Route browser keys across the main and skin-tone popups."""

    def __init__(self, picker: 'EmojiPicker') -> None:
        """Attach the keyboard observer to the browser's lifetime."""
        super().__init__(picker)
        self._picker = picker

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Track modifiers and route key presses within the popup stack."""
        if event.type() in (QEvent.Type.KeyPress, QEvent.Type.KeyRelease):
            key_event = cast(QKeyEvent, event)
            if key_event.key() == Qt.Key.Key_Shift and not key_event.isAutoRepeat():
                self._picker.show_favorite_highlights(event.type() == QEvent.Type.KeyPress)
            elif self._picker.choose_with_key(watched, key_event):
                key_event.accept()
                return True
        elif event.type() == QEvent.Type.ApplicationStateChange:
            active = QApplication.applicationState() == Qt.ApplicationState.ApplicationActive
            shift  = bool(QApplication.queryKeyboardModifiers() & Qt.KeyboardModifier.ShiftModifier)
            self._picker.show_favorite_highlights(active and shift)
        return False


class EmojiPicker(RoundedMenu):
    """Browse generic emojis in one scrollable grid with category navigation."""

    selected          = Signal(str)
    keyboard_selected = Signal(str, bool)
    favorite_error    = Signal(str)

    def __init__(self, parent: QWidget) -> None:
        """Create category tabs and prepare the generic emoji grid in small batches."""
        super().__init__(parent)
        self.setWindowTitle('Choose an emoji')
        self._favorites_section     : FavoritesGrid
        self._favorites_empty_label : QLabel
        self._sort_button           : QPushButton
        self._highlight_favorites   : bool                                                    = False
        self._sections              : list[QWidget]                                           = []
        self._section_buttons       : dict[QWidget, list[EmojiButton]]                        = {}
        self._keyboard_button       : O[EmojiButton]                                          = None
        self._get_favorites         : O[Callable[[], list[str]]]                              = None
        self._set_favorite          : O[Callable[[str, bool], bool]]                          = None
        self._move_favorite         : O[Callable[[str, int], None]]                           = None
        self._favorite_order        : tuple[str, ...]                                         = ()
        self._favorite_key_filter   : FavoriteHighlightFilter                                 = FavoriteHighlightFilter(self)
        self._pending_favorites     : Iterator[str]                                           = iter(())
        self._variants_by_emoji     : dict[str, dict[str, tuple[str, str, *tuple[str, ...]]]] = {}
        self.aboutToHide.connect(self._clear_favorite_highlights)

        browser = QWidget(self)
        browser.setProperty('role', 'panelFill')
        browser.setFixedSize(640, 460)
        layout = QVBoxLayout(browser)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        grids = QHBoxLayout()
        grids.setSpacing(10)
        layout.addLayout(grids, stretch=1)

        self.categories = QListWidget(browser)
        # Mouse navigation must retain the composer's selected insertion range.
        self.categories.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.categories.setFixedWidth(175)
        self.categories.setAccessibleName('Emoji categories')
        self.categories.setStyleSheet('QListWidget::item { min-height: 28px; padding: 6px 8px; }')
        self.categories.addItems(['Favorites', *emoji_dict])
        self.categories.setCurrentRow(0)
        self.categories.setEnabled(False)
        grids.addWidget(self.categories)

        self.emoji_scroll = QScrollArea(browser)
        self.emoji_scroll.setProperty('role', 'emojiCard')
        self.emoji_scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.emoji_scroll.setWidgetResizable(True)
        self.emoji_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        emojis = QVBoxLayout()
        emojis.addWidget(self.emoji_scroll, stretch=1)
        self._loading_label = QLabel('Loading emojis…', browser)
        self._loading_label.setProperty('role', 'panelFill')
        emojis.addWidget(self._loading_label)
        grids.addLayout(emojis, stretch=1)

        self.search = QLineEdit(browser)
        self.search.setPlaceholderText('Search emojis')
        self.search.setAccessibleName('Search emojis')
        self.search.setClearButtonEnabled(True)
        layout.addWidget(self.search)

        contents = QWidget(self.emoji_scroll)
        sections = QVBoxLayout(contents)
        sections.setContentsMargins(8, 8, 8, 8)
        sections.setSpacing(16)

        pending_emojis: list[tuple[QWidget, dict[str, tuple[str, str, *tuple[str, ...]]]]] = []
        for category in ('Favorites', *emoji_dict):
            section = FavoritesGrid(self.emoji_scroll, contents) if category == 'Favorites' else QWidget(contents)
            grid    = QGridLayout(section)
            grid.setContentsMargins(0, 0, 0, 0)
            grid.setSpacing(4)
            grid.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)

            heading = QLabel(category, section)
            heading.setTextFormat(Qt.TextFormat.PlainText)

            if category == 'Favorites':
                # Leave room for the drop marker before the first and after the last column.
                grid.setContentsMargins(3, 0, 3, 0)
                self._favorites_section = cast(FavoritesGrid, section)
                self._favorites_section.moved.connect(self._save_favorite_move)

                header        = QWidget(section)
                header_layout = QHBoxLayout(header)
                header_layout.setContentsMargins(0, 0, 0, 0)
                header_layout.addWidget(heading)
                header_layout.addStretch()
                self._sort_button = QPushButton('⇄', header)
                self._sort_button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
                self._sort_button.setProperty('role', 'emojiSort')
                self._sort_button.setFixedSize(36, 28)
                self._sort_button.setCheckable(True)
                self._sort_button.setCursor(Qt.CursorShape.PointingHandCursor)
                self._sort_button.setToolTip('Sort favorites')
                self._sort_button.setAccessibleName('Sort favorites')
                self._sort_button.toggled.connect(self._set_sort_mode)
                header_layout.addWidget(self._sort_button)
                grid.addWidget(header, 0, 0, 1, EMOJI_COLUMNS)

                self._favorites_empty_label = QLabel('Mark emojis as favorite by holding Shift.', section)
                grid.addWidget(self._favorites_empty_label, 1, 0, 1, EMOJI_COLUMNS)
            else:
                grid.addWidget(heading, 0, 0, 1, EMOJI_COLUMNS)
                for variants in emoji_dict[category].values():
                    pending_emojis.append((section, variants))
                    for emoji in variants:
                        self._variants_by_emoji[emoji] = variants

            self._sections.append(section)
            self._section_buttons[section] = []
            sections.addWidget(section)

        sections.addStretch()
        self.emoji_scroll.setWidget(contents)
        self.categories.currentRowChanged.connect(self._scroll_to_category)
        self.emoji_scroll.verticalScrollBar().valueChanged.connect(self._select_visible_category)
        self.search.textChanged.connect(self._filter_emojis)

        action = QWidgetAction(self)
        action.setDefaultWidget(browser)
        self.addAction(action)

        self._pending_emojis = iter(pending_emojis)
        self._load_timer     = QTimer(self)
        self._load_timer.setInterval(10)
        self._load_timer.timeout.connect(self._load_emoji_batch)
        self._load_timer.start()

    def _load_emoji_batch(self) -> None:
        """Create a small batch of buttons, leaving time for other GUI events."""
        favorites = frozenset(self._favorite_order)
        terms     = self._search_terms()
        for _ in range(24):
            section : QWidget
            emoji = next(self._pending_favorites, None)
            if emoji is not None:
                section  = self._favorites_section
                variants = self._variants_by_emoji[emoji]
            else:
                entry = next(self._pending_emojis, None)
                if entry is None:
                    self._load_timer.stop()
                    self._loading_label.hide()
                    self.categories.setEnabled(True)
                    break
                section, variants = entry

            button: EmojiButton
            if emoji is not None:
                favorite_button = FavoriteEmojiButton(variants, section, emoji=emoji)
                favorite_button.drag_moved.connect(self._favorites_section.preview_drop)
                favorite_button.dropped.connect(self._favorites_section.drop_emoji)
                button = favorite_button
            else:
                button = EmojiButton(variants, section)
            button.selected.connect(self.selected)
            button.keyboard_selected.connect(self.keyboard_selected)
            button.favorite_error.connect(self.favorite_error)
            if self._get_favorites is not None and self._set_favorite is not None:
                button.set_favorite_callbacks(self._get_favorites, partial(self._save_favorite, self._set_favorite))
            if isinstance(button, FavoriteEmojiButton):
                button.set_sort_mode(self._sort_button.isChecked())
            button.show_favorite_highlights(favorites, self._highlight_favorites)
            self._section_buttons[section].append(button)
            self._place_button(section, button, terms)
            # Prepare font fallback and style metrics before the first popup paint.
            button.ensurePolished()
            button.sizeHint()
        if terms:
            self._show_matching_sections()
            self._select_visible_category(self.emoji_scroll.verticalScrollBar().value())
        if self.isVisible() and self._keyboard_button is None:
            self._select_first_emoji()

    def _search_terms(self) -> list[str]:
        """Use the same word separators as the catalog search names."""
        return self.search.text().casefold().replace('_', ' ').replace('-', ' ').split()

    def _place_button(self,
                      section : QWidget,
                      button  : EmojiButton,
                      terms   : list[str],
                      ) -> None:
        """Append a matching button to the compact grid for its section."""
        favorite = section is self._favorites_section
        visible  = not terms or button.matches_search(terms, exact=favorite)
        if visible:
            grid  = cast(QGridLayout, section.layout())
            index = grid.count() - (2 if favorite else 1)
            grid.addWidget(button, 1 + index // EMOJI_COLUMNS, index % EMOJI_COLUMNS)
        button.setVisible(visible)

    def _filter_emojis(self) -> None:
        """Repack matches into their original sections in catalog and favorite order."""
        self._favorites_section.clear_drop_position()
        terms = self._search_terms()
        for section, buttons in self._section_buttons.items():
            grid = cast(QGridLayout, section.layout())
            for button in buttons:
                grid.removeWidget(button)
            for button in buttons:
                self._place_button(section, button, terms)
        self._show_matching_sections()
        self.emoji_scroll.verticalScrollBar().setValue(0)
        self._select_visible_category(0)
        self._select_first_emoji()

    def _show_matching_sections(self) -> None:
        """Hide empty search sections and their corresponding category entries."""
        searching = bool(self._search_terms())
        for row, section in enumerate(self._sections):
            visible = not searching or any(not button.isHidden() for button in self._section_buttons[section])
            section.setVisible(visible)
            item = cast(O[QListWidgetItem], self.categories.item(row))
            assert item is not None
            item.setHidden(not visible)

    def _select_first_emoji(self) -> None:
        """Highlight the first visible emoji, if there is one."""
        for buttons in self._section_buttons.values():
            first = next((button for button in buttons if not button.isHidden()), None)
            if first is not None:
                self._select_emoji(first)
                return
        self._select_emoji(None)

    def _select_emoji(self, button: O[EmojiButton]) -> None:
        """Show the keyboard selection while leaving text focus in the search box."""
        if button is self._keyboard_button:
            return
        if self._keyboard_button is not None:
            _set_button_highlight(self._keyboard_button, 'keyboardSelected', False)
        self._keyboard_button = button
        if button is not None:
            _set_button_highlight(button, 'keyboardSelected', True)

    def _move_selection(self, key: int) -> None:
        """Move within the visible grid, crossing section boundaries in display order."""
        current = self._keyboard_button
        if current is None:
            self._select_first_emoji()
            return

        rows: list[list[EmojiButton]] = []
        for buttons in self._section_buttons.values():
            visible = [button for button in buttons if not button.isHidden()]
            for index in range(0, len(visible), EMOJI_COLUMNS):
                rows.append(visible[index:index + EMOJI_COLUMNS])
        for row, buttons in enumerate(rows):
            if current in buttons:
                column = buttons.index(current)
                break
        else:
            self._select_first_emoji()
            return

        if key == Qt.Key.Key_Left and column > 0:
            column -= 1
        elif key == Qt.Key.Key_Right and column + 1 < len(rows[row]):
            column += 1
        elif key in (Qt.Key.Key_Left, Qt.Key.Key_Up) and row > 0:
            row -= 1
            if key == Qt.Key.Key_Left:
                column = len(rows[row]) - 1
        elif key in (Qt.Key.Key_Right, Qt.Key.Key_Down) and row + 1 < len(rows):
            row += 1
            if key == Qt.Key.Key_Right:
                column = 0

        button = rows[row][min(column, len(rows[row]) - 1)]
        self._select_emoji(button)
        self.emoji_scroll.ensureWidgetVisible(button)

    def choose_with_key(self, watched: QObject, event: QKeyEvent) -> bool:
        """Handle browser shortcuts and send text input to the search field."""
        popup = QApplication.activePopupWidget()
        if popup is None:
            return False
        parent         = popup.parentWidget()
        variant_button = parent if isinstance(parent, EmojiButton) and parent.window() is self else None
        if popup is not self and variant_button is None:
            return False
        key = event.key()

        # QMenu treats a bare Alt as menu navigation, including the Alt in Alt+Enter.
        if key == Qt.Key.Key_Alt:
            return True
        if event.type() != QEvent.Type.KeyPress:
            return False
        if variant_button is not None:
            handled = variant_button.choose_variant_with_key(event)
            if handled and QApplication.activePopupWidget() is self:
                self.search.setFocus()
            return handled

        modifiers = event.modifiers() & ~Qt.KeyboardModifier.KeypadModifier
        if key == Qt.Key.Key_Escape:
            self.close()
        elif key in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down):
            if modifiers != Qt.KeyboardModifier.NoModifier:
                return False
            self._move_selection(key)
        elif key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            button = self._keyboard_button
            if button is not None and not event.isAutoRepeat():
                self.emoji_scroll.ensureWidgetVisible(button)
                button.choose_with_key(modifiers)
        elif (watched is not self.search and watched is QApplication.focusWidget()
              and (event.text().isprintable() or key == Qt.Key.Key_Backspace)):
            self.search.setFocus()
            QApplication.sendEvent(self.search, event)
        else:
            return False
        return True

    def set_favorite_callbacks(self,
                               get_favorites : Callable[[], list[str]],
                               set_favorite  : Callable[[str, bool], bool],
                               move_favorite : Callable[[str, int], None],
                               ) -> None:
        """Connect both loaded and future emoji buttons to backend favorite requests."""
        self._get_favorites = get_favorites
        self._set_favorite  = set_favorite
        self._move_favorite = move_favorite
        for button in self.findChildren(EmojiButton):
            button.set_favorite_callbacks(get_favorites, partial(self._save_favorite, set_favorite))
        self._set_sort_mode(self._sort_button.isChecked())
        self.refresh_favorites()

    def _set_sort_mode(self, enabled: bool) -> None:
        """Switch loaded favorites between insertion and sorting without closing the picker."""
        self._favorites_section.clear_drop_position()
        action = 'Finish sorting favorites' if enabled else 'Sort favorites'
        self._sort_button.setToolTip(action)
        self._sort_button.setAccessibleName(action)
        for button in self._favorites_section.findChildren(FavoriteEmojiButton):
            button.set_sort_mode(enabled)

    def _save_favorite_move(self,
                            emoji      : str,
                            drop_index : int,
                            ) -> None:
        """Save a drop as a final record index before refreshing the displayed order."""
        if self._move_favorite is None:
            return
        if self._search_terms():
            visible = [button.text() for button in self._section_buttons[self._favorites_section]
                       if not button.isHidden()]
            source = visible.index(emoji)
            if drop_index in (source, source + 1):
                return
            if drop_index < len(visible):
                drop_index = self._favorite_order.index(visible[drop_index])
            else:
                drop_index = self._favorite_order.index(visible[-1]) + 1

        # A drop gap includes the source cell; removing that cell shifts later gaps left.
        original_index = self._favorite_order.index(emoji)
        index          = drop_index - 1 if drop_index > original_index else drop_index
        try:
            self._move_favorite(emoji, index)
        except EMOJI_FAVORITE_ERRORS as error:
            self.favorite_error.emit(str(error))
            return
        QTimer.singleShot(0, self, self.refresh_favorites)

    def refresh_favorites(self) -> None:
        """Display the backend's saved order, keeping the last view if a read fails."""
        if self._get_favorites is None:
            return
        try:
            favorites = tuple(self._get_favorites())
        except EMOJI_FAVORITE_ERRORS as error:
            self.favorite_error.emit(str(error))
            return
        if favorites == self._favorite_order:
            return

        self._favorites_section.clear_drop_position()
        grid    = cast(QGridLayout, self._favorites_section.layout())
        buttons = self._section_buttons[self._favorites_section]
        # Keep the loaded prefix in place when adding favorites from an open skin-tone menu.
        if tuple(button.text() for button in buttons) != favorites[:len(buttons)]:
            if self._keyboard_button in buttons:
                self._select_emoji(None)
            for button in buttons:
                grid.removeWidget(button)
                button.close_variants()
                button.hide()
                button.deleteLater()
            buttons.clear()

        self._favorite_order    = favorites
        self._pending_favorites = iter(favorites[len(buttons):])
        self.show_favorite_highlights(self._highlight_favorites)
        self._favorites_empty_label.setVisible(not favorites)
        if self._search_terms():
            self._show_matching_sections()
        self._loading_label.show()
        self._load_timer.start()

    def _save_favorite(self,
                       set_favorite : Callable[[str, bool], bool],
                       emoji        : str,
                       favorite     : bool,
                       ) -> bool:
        """Save a star change and refresh the grid after its mouse event completes."""
        saved = set_favorite(emoji, favorite)
        QTimer.singleShot(0, self, self.refresh_favorites)
        return saved

    def showEvent(self, event: QShowEvent) -> None:
        """Refresh favorites when opening the prepared browser."""
        self.refresh_favorites()
        self.search.clear()
        self.emoji_scroll.verticalScrollBar().setValue(0)
        self._select_first_emoji()
        app = QApplication.instance()
        assert app is not None
        app.installEventFilter(self._favorite_key_filter)
        self.show_favorite_highlights(bool(QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier))
        super().showEvent(event)
        self.search.setFocus()

    def _clear_favorite_highlights(self) -> None:
        """Clear held-Shift outlines and stop observing keys when the browser closes."""
        app = QApplication.instance()
        assert app is not None
        app.removeEventFilter(self._favorite_key_filter)
        self.show_favorite_highlights(False)

    def show_favorite_highlights(self, enabled: bool) -> None:
        """Apply the current held-Shift state to every loaded grid and variant button."""
        self._highlight_favorites = enabled
        favorites = frozenset(self._favorite_order)
        for button in self.findChildren(EmojiButton):
            button.show_favorite_highlights(favorites, enabled)

    def _scroll_to_category(self, row: int) -> None:
        """Scroll to the category selected in the left navigation."""
        if row >= 0 and not self._sections[row].isHidden():
            self.emoji_scroll.verticalScrollBar().setValue(self._sections[row].y())

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Keep background clicks inside the browser from activating its widget action."""
        if self.rect().contains(event.position().toPoint()):
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def _select_visible_category(self, position: int) -> None:
        """Keep the selected category in sync with manual scrolling."""
        row = -1
        for index, section in enumerate(self._sections):
            if section.isHidden():
                continue
            if row >= 0 and section.y() > position + 8:
                break
            row = index
        with QSignalBlocker(self.categories):
            self.categories.setCurrentRow(row)
