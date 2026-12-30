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

from typing import ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, QRect, Qt
from PySide6.QtGui import QColor, QDrag, QDragEnterEvent, QDragLeaveEvent, QDragMoveEvent, QDropEvent, QFont, QImage, QPainter
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QAbstractItemView, QApplication, QListWidgetItem, QStyle, QStyleOptionViewItem, QWidget

from src.gui.common.theme.colors import ACCENT, accent_palette, BUTTON_CANVAS, BUTTON_CARD, STATUS_OFFLINE, STATUS_ONLINE, TEXT_MUTED, TEXT_NORMAL
from src.gui.transmitter.main_window.navigation_pane.contact_list import ContactList, ProfileListWidget, RecipientListDelegate


class TestRecipientLists(unittest.TestCase):
    """Render real Qt model rows without replacing their painter or selection behavior."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for fonts, native models and input."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Prepare three distinct identities and a mutable live accent provider."""
        self.owner = QWidget()
        self.accent = '#4f8cff'
        self.contacts = ContactList(lambda: self.accent, self.owner)
        self.profiles = ProfileListWidget(lambda: self.accent, self.owner)
        for title, meta, status, uid in (('Alice', 'A:aaaaa', True, 'alice full identity'),
                                         ('Bob', 'B:bbbbb', False, 'bob full identity'),
                                         ('Group', '', None, 'group full identity')):
            item = QListWidgetItem()
            item.setData(RecipientListDelegate.TITLE_ROLE, title)
            item.setData(RecipientListDelegate.META_ROLE, meta)
            item.setData(RecipientListDelegate.STATUS_ROLE, status)
            item.setData(Qt.ItemDataRole.UserRole, uid)
            self.contacts.addItem(item)

    def tearDown(self) -> None:
        """Destroy the lists and any native child widgets with their owner."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def paint_row(self,
                  row            : int  = 0,
                  *,
                  selected       : bool = False,
                  hovered        : bool = False,
                  flashed        : bool = False,
                  default_accent : bool = False,
                  ) -> tuple[QImage, list[tuple[str, str, int, int, QRect]]]:
        """Record actual text inputs while drawing pixels and verify painter state restoration."""
        option = QStyleOptionViewItem()
        option.rect = QRect(0, 0, 420, 56)
        option.state = QStyle.StateFlag.State_Enabled
        if selected:
            option.state |= QStyle.StateFlag.State_Selected
        if hovered:
            option.state |= QStyle.StateFlag.State_MouseOver
        if not default_accent:
            option.widget = self.contacts
        self.contacts.setProperty('contactFlash', 'true' if flashed else 'false')
        image = QImage(420, 56, QImage.Format.Format_ARGB32)
        image.fill(QColor('black'))
        painter = QPainter(image)
        painter.setFont(QFont('Sans Serif', 12))
        original_pen, original_font = painter.pen(), painter.font()
        draws: list[tuple[str, str, int, int, QRect]] = []
        draw_text = painter.drawText

        def record_text(rect  : QRect,
                        flags : int,
                        text  : str,
                        ) -> QRect:
            """Keep real glyph drawing while recording each row's color, font and alignment."""
            draws.append((text, painter.pen().color().name(), painter.font().pointSize(), flags, QRect(rect)))
            return draw_text(rect, flags, text)

        delegate = RecipientListDelegate(self.owner) if default_accent else self.contacts.itemDelegate()
        try:
            with patch.object(painter, 'drawText', side_effect=record_text):
                delegate.paint(painter, option, self.contacts.model().index(row, 0))
                self.assertEqual(painter.pen(), original_pen)
                self.assertEqual(painter.font(), original_font)
        finally:
            painter.end()
        return image, draws

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_lists_install_recipient_rendering_and_profile_column_limits(self) -> None:
        """Both columns support hover/context menus while profiles retain their compact bounds."""
        for widget in (self.contacts, self.profiles):
            self.assertIsInstance(widget.itemDelegate(), RecipientListDelegate)
            self.assertEqual(widget.property('contactFlash'), 'false')
            self.assertTrue(widget.hasMouseTracking())
            self.assertEqual(widget.contextMenuPolicy(), Qt.ContextMenuPolicy.CustomContextMenu)
            self.assertEqual(widget.itemDelegate().sizeHint(QStyleOptionViewItem(), self.contacts.model().index(0, 0)).height(), 56)
        self.assertEqual(self.profiles.minimumWidth(), 132)
        self.assertEqual(self.profiles.maximumWidth(), 158)
        self.assertEqual(self.profiles.property('role'), 'profileList')

    def test_row_identity_status_and_contrast_follow_the_selected_row(self) -> None:
        """Names, accounts and online/offline dots cannot leak from adjacent identities across hover/flash states."""
        accent, highlight, muted = accent_palette(self.accent)
        for row, status in enumerate((STATUS_ONLINE, STATUS_OFFLINE, None)):
            for selected, hovered, flashed in ((False, False, False), (False, True, False),
                                               (True, False, False), (True, True, False), (True, False, True)):
                with self.subTest(row=row, selected=selected, hovered=hovered, flashed=flashed):
                    image, draws = self.paint_row(row, selected=selected, hovered=hovered, flashed=flashed)
                    expected_text = [('Alice', 'A:aaaaa'), ('Bob', 'B:bbbbb'), ('Group',)][row]
                    self.assertEqual([draw[0] for draw in draws], list(expected_text))
                    background = highlight if flashed else accent if selected and hovered else muted if selected else BUTTON_CARD if hovered else BUTTON_CANVAS
                    self.assertEqual(image.pixelColor(4, 28).name(), QColor(background).name())
                    self.assertEqual(image.pixelColor(404, 27).name(), QColor(status or background).name())
                    if row != 2:
                        meta_color = TEXT_NORMAL if selected and (hovered or flashed) else accent if selected else TEXT_MUTED
                        self.assertEqual(draws[1][1:3], (meta_color, 11))
                        self.assertTrue(draws[1][3] & Qt.AlignmentFlag.AlignBottom)
                    else:
                        self.assertTrue(draws[0][3] & Qt.AlignmentFlag.AlignVCenter)

    def test_draft_address_centers_metadata_and_empty_row_has_no_stale_identity(self) -> None:
        """A draft without a nickname uses muted centered metadata; absent roles cannot reuse the previous row."""
        item = self.contacts.item(0)
        item.setData(RecipientListDelegate.TITLE_ROLE, '')
        _, draws = self.paint_row(selected=True, hovered=True)
        self.assertEqual([draw[0] for draw in draws], ['', 'A:aaaaa'])
        self.assertEqual(draws[1][1], TEXT_MUTED)
        self.assertTrue(draws[1][3] & Qt.AlignmentFlag.AlignVCenter)
        self.contacts.addItem(QListWidgetItem())
        image, draws = self.paint_row(3, default_accent=True, selected=True)
        self.assertEqual([draw[0] for draw in draws], [''])
        self.assertEqual(image.pixelColor(4, 28).name(), QColor(accent_palette(ACCENT)[2]).name())

    def test_paint_reads_latest_accent_and_highlights_only_matched_glyphs(self) -> None:
        """Search matches use the same row's title and live accent, including selected hover/flash contrast."""
        item = self.contacts.item(0)
        item.setData(RecipientListDelegate.TITLE_HIGHLIGHT_ROLE, (0, 1, 2))
        self.accent = '#e53b56'
        for selected, hovered, flashed in ((False, False, False), (True, True, False), (True, False, True)):
            with self.subTest(selected=selected, hovered=hovered, flashed=flashed):
                image, draws = self.paint_row(selected=selected, hovered=hovered, flashed=flashed)
                expected = accent_palette(self.accent)[1 if selected else 0]
                matches = [(x, y) for x in range(12, 90) for y in range(8, 35)
                           if image.pixelColor(x, y).name() == expected]
                self.assertTrue(matches)
                self.assertGreater(max(y for _, y in matches) - min(y for _, y in matches), 8)
                self.assertEqual([draw[0] for draw in draws], ['Alice', 'Alice', 'A:aaaaa'])
                self.assertEqual(draws[1][1], TEXT_NORMAL)
                self.assertTrue(any(image.pixelColor(x, y).red() > 190
                                    and image.pixelColor(x, y).green() > 190
                                    and image.pixelColor(x, y).blue() > 190
                                    for x in range(12, 90) for y in range(8, 35)))

    def test_highlight_ranges_merge_neighbors_and_ignore_outside_text(self) -> None:
        """Disjoint fuzzy matches keep distinct spans and cannot extend past the supplied title."""
        self.assertEqual(RecipientListDelegate._contiguous_ranges((4, 1, 2, 1, -1, 99), 5), ((1, 3), (4, 5)))
        self.assertEqual(RecipientListDelegate._contiguous_ranges((), 5), ())
        self.assertEqual(RecipientListDelegate._contiguous_ranges((0,), 0), ())

    def test_highlight_alignment_clips_long_titles_to_the_text_lane(self) -> None:
        """Centered, top and bottom highlights draw inside the row, skipping glyphs beyond its right edge."""
        image = QImage(100, 80, QImage.Format.Format_ARGB32)
        painter = QPainter(image)
        painter.setFont(QFont('Sans Serif', 12))
        try:
            for alignment in (Qt.AlignmentFlag.AlignTop, Qt.AlignmentFlag.AlignBottom, Qt.AlignmentFlag.AlignVCenter):
                image.fill(QColor('black'))
                RecipientListDelegate._draw_search_highlights(painter, QRect(10, 10, 30, 50), alignment,
                                                              'Alice has a long name', (0, 1, 2, 19, 20), self.accent)
                self.assertEqual(image.pixelColor(9, 30).name(), '#000000')
                self.assertEqual(image.pixelColor(40, 30).name(), '#000000')
                self.assertTrue(any(image.pixelColor(x, y).name() == self.accent
                                    for x in range(10, 40) for y in range(10, 60)))
        finally:
            painter.end()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_click_and_keyboard_select_exact_full_identity_once(self) -> None:
        """Actual input selects Bob and then Group without replacing stored identifiers by rendered short labels."""
        self.owner.show()
        self.contacts.resize(420, 250)
        self.contacts.show()
        self.contacts.setCurrentRow(0)
        self.app.processEvents()
        changed = QSignalSpy(self.contacts.currentRowChanged)
        QTest.mouseClick(self.contacts.viewport(), Qt.MouseButton.LeftButton,
                         pos=self.contacts.visualItemRect(self.contacts.item(1)).center())
        self.assertEqual(self.contacts.currentRow(), 1)
        self.assertEqual(changed.count(), 1)
        self.assertEqual(self.contacts.currentItem().data(Qt.ItemDataRole.UserRole), 'bob full identity')
        QTest.keyClick(self.contacts, Qt.Key.Key_Down)
        self.assertEqual(changed.count(), 2)
        self.assertEqual(self.contacts.currentItem().data(Qt.ItemDataRole.UserRole), 'group full identity')

    def test_pinned_rows_show_a_pin_before_both_text_lanes_and_separate_the_sections(self) -> None:
        """Draw a muted divider only after the last pin, with its icon preceding either title layout."""
        for row in range(self.contacts.count()):
            self.contacts.item(row).setData(RecipientListDelegate.PINNED_ROLE, row < 2)
        for row in (0, 1, 2):
            with self.subTest(row=row):
                image, _ = self.paint_row(row)
                expected = TEXT_MUTED if row == 1 else 'black'
                self.assertEqual(image.pixelColor(100, 54).name(), QColor(expected).name())
        for row in (0, 2):
            with self.subTest(pinned_row=row):
                self.contacts.item(row).setData(RecipientListDelegate.PINNED_ROLE, True)
                with patch('src.gui.transmitter.main_window.navigation_pane.contact_list.pin_icon') as pin:
                    _, draws = self.paint_row(row)
                pin.return_value.paint.assert_called_once()
                self.assertEqual(pin.return_value.paint.call_args.args[1].left(), 12)
                self.assertEqual(draws[0][4].left(), 34)
                if row == 0:
                    self.assertEqual(draws[1][4].left(), 34)

    def test_drag_gap_has_an_accent_outline_extra_height_and_no_identity_or_status(self) -> None:
        """Show an empty destination instead of duplicating the floating conversation's contents."""
        self.contacts.item(0).setData(RecipientListDelegate.DRAGGING_ROLE, True)
        image, draws = self.paint_row(selected=True, hovered=True)
        self.assertEqual(draws, [])
        self.assertEqual(image.pixelColor(100, 28).name(), QColor(BUTTON_CANVAS).name())
        self.assertEqual(image.pixelColor(100, 2).name(), QColor(self.accent).name())
        self.assertEqual(self.contacts.itemDelegate().sizeHint(
            QStyleOptionViewItem(), self.contacts.model().index(0, 0)).height(), 72)

    def prepare_drag(self) -> None:
        """Show the recipient list and allow its rows to be reordered."""
        self.owner.resize(440, 360)
        self.contacts.resize(420, 320)
        self.contacts.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.contacts.setDropIndicatorShown(False)
        for row in range(self.contacts.count()):
            item = self.contacts.item(row)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsDragEnabled)
            item.setData(RecipientListDelegate.PINNED_ROLE, False)
        self.owner.show()
        self.contacts.show()
        self.app.processEvents()

    def test_drag_does_not_start_without_an_enabled_current_row(self) -> None:
        """Keep empty selection and non-draggable placeholders from opening a native drag loop."""
        with patch('src.gui.transmitter.main_window.navigation_pane.contact_list.QDrag') as drag:
            self.contacts.setCurrentRow(-1)
            self.contacts.startDrag(Qt.DropAction.MoveAction)
            item = self.contacts.item(0)
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsDragEnabled)
            self.contacts.setCurrentItem(item)
            self.contacts.startDrag(Qt.DropAction.MoveAction)
            drag.assert_not_called()

    def test_unpinned_drag_floats_the_row_moves_the_gap_and_emits_a_section_index(self) -> None:
        """Move Group before Bob without crossing a pin or counting a non-draggable draft."""
        self.prepare_drag()
        self.contacts.item(0).setData(RecipientListDelegate.PINNED_ROLE, True)
        draft = QListWidgetItem('Draft')
        draft.setFlags(draft.flags() & ~Qt.ItemFlag.ItemIsDragEnabled)
        self.contacts.insertItem(0, draft)
        item = self.contacts.item(3)
        self.contacts.setCurrentItem(item)
        press = self.contacts.visualItemRect(item).center()
        QTest.mouseClick(self.contacts.viewport(), Qt.MouseButton.LeftButton, pos=press)
        self.assertEqual(self.contacts._drag_position, press)
        moved   = QSignalSpy(self.contacts.conversation_moved)
        changed = QSignalSpy(self.contacts.currentRowChanged)

        def drag_loop(_actions: Qt.DropAction) -> Qt.DropAction:
            """Deliver internal drag events while the floating row and destination gap are visible."""
            self.assertIs(self.contacts._dragged_item, item)
            self.assertTrue(self.contacts._drag_preview.isVisible())
            self.assertTrue(item.data(RecipientListDelegate.DRAGGING_ROLE))
            mime = self.contacts.mimeData([item])
            position = self.contacts.visualItemRect(self.contacts.item(2)).center() - QPoint(0, 1)
            enter = QDragEnterEvent(position, Qt.DropAction.MoveAction, mime,
                                    Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
            with patch.object(QDropEvent, 'source', return_value=self.contacts):
                self.contacts.dragEnterEvent(enter)
            event = QDragMoveEvent(position, Qt.DropAction.MoveAction, mime,
                                   Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
            with patch.object(QDropEvent, 'source', return_value=self.contacts):
                self.contacts.dragMoveEvent(event)
            self.assertTrue(event.isAccepted())
            self.assertEqual(self.contacts.row(item), 2)
            self.assertEqual(self.contacts.currentItem(), item)
            self.assertEqual(self.contacts._drag_preview.pos(),
                             self.contacts.viewport().mapTo(self.contacts, position - self.contacts._drag_offset))
            leave = QDragLeaveEvent()
            self.contacts.dragLeaveEvent(leave)
            self.assertFalse(self.contacts._drag_preview.isVisible())
            drop = QDropEvent(QPointF(position), Qt.DropAction.MoveAction, mime,
                              Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
            with patch.object(QDropEvent, 'source', return_value=self.contacts):
                self.contacts.dropEvent(drop)
            self.assertTrue(drop.isAccepted())
            self.assertEqual(drop.dropAction(), Qt.DropAction.MoveAction)
            return Qt.DropAction.MoveAction

        with patch.object(QDrag, 'exec', side_effect=drag_loop):
            self.contacts.startDrag(Qt.DropAction.MoveAction)
        self.assertEqual(moved.count(), 1)
        self.assertEqual(moved.at(0), ['group full identity', 0])
        self.assertEqual(changed.count(), 0)
        self.assertIsNone(self.contacts._dragged_item)
        self.assertFalse(item.data(RecipientListDelegate.DRAGGING_ROLE))
        self.assertFalse(self.contacts._drag_preview.isVisible())
        self.assertTrue(self.contacts._drag_preview.pixmap().isNull())

    def test_pinned_drag_stays_in_its_section_and_excludes_the_divider_from_the_preview(self) -> None:
        """Move Bob above Alice in the pinned section without changing the unpinned group."""
        self.prepare_drag()
        for row in (0, 1):
            self.contacts.item(row).setData(RecipientListDelegate.PINNED_ROLE, True)
        item = self.contacts.item(1)
        self.contacts.setCurrentItem(item)
        original_height = self.contacts.visualItemRect(item).height()
        moved = QSignalSpy(self.contacts.conversation_moved)

        def drag_loop(_actions: Qt.DropAction) -> Qt.DropAction:
            """Drive the pointer beyond the unpinned rows and then above the pinned section."""
            self.assertEqual(self.contacts._drag_preview.pixmap().height(), original_height - 2)
            mime = self.contacts.mimeData([item])
            for position, expected_row in ((QPoint(20, 310), 1), (QPoint(20, 0), 0)):
                event = QDragMoveEvent(position, Qt.DropAction.MoveAction, mime,
                                       Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
                with patch.object(QDropEvent, 'source', return_value=self.contacts):
                    self.contacts.dragMoveEvent(event)
                self.assertEqual(self.contacts.row(item), expected_row)
            return Qt.DropAction.MoveAction

        with patch.object(QDrag, 'exec', side_effect=drag_loop):
            self.contacts.startDrag(Qt.DropAction.MoveAction)
        self.assertEqual(moved.count(), 1)
        self.assertEqual(moved.at(0), ['bob full identity', 0])
        self.assertEqual(self.contacts.item(2).data(Qt.ItemDataRole.UserRole), 'group full identity')

    def test_cancelled_drag_restores_the_original_row_and_unchanged_drop_sends_nothing(self) -> None:
        """Discard canceled previews and avoid syncing a successful drop at its original position."""
        self.prepare_drag()
        item = self.contacts.item(0)
        self.contacts.setCurrentItem(item)
        moved = QSignalSpy(self.contacts.conversation_moved)

        def cancel_drag(_actions: Qt.DropAction) -> Qt.DropAction:
            """Preview a different gap before cancelling the native drag."""
            self.contacts._move_dragged_row(2)
            return Qt.DropAction.IgnoreAction

        with patch.object(QDrag, 'exec', side_effect=cancel_drag):
            self.contacts.startDrag(Qt.DropAction.MoveAction)
        self.assertEqual(self.contacts.row(item), 0)
        self.assertFalse(item.data(RecipientListDelegate.DRAGGING_ROLE))
        with patch.object(QDrag, 'exec', return_value=Qt.DropAction.MoveAction):
            self.contacts.startDrag(Qt.DropAction.MoveAction)
        self.assertEqual(moved.count(), 0)
        self.assertFalse(self.contacts._drag_preview.isVisible())
        self.contacts._move_dragged_row(2)
        self.assertEqual(self.contacts.row(item), 0)

    def test_refresh_during_a_drag_cancels_the_preview_without_using_the_deleted_item(self) -> None:
        """Cancel the native drag when refreshed rows replace its underlying Qt item."""
        self.prepare_drag()
        self.contacts.setCurrentRow(0)
        moved = QSignalSpy(self.contacts.conversation_moved)

        def refresh_rows(_actions: Qt.DropAction) -> Qt.DropAction:
            """Replace all rows while Qt's drag loop still owns the old selection."""
            self.contacts.clear()
            return Qt.DropAction.MoveAction

        with patch.object(QDrag, 'exec', side_effect=refresh_rows), patch.object(QDrag, 'cancel') as cancel:
            self.contacts.startDrag(Qt.DropAction.MoveAction)
            cancel.assert_called_once_with()
        self.assertEqual(self.contacts.count(), 0)
        self.assertEqual(moved.count(), 0)
        self.assertIsNone(self.contacts._dragged_item)
        self.assertFalse(self.contacts._drag_preview.isVisible())
        self.contacts.clear()

    def test_external_and_inactive_drag_events_are_ignored(self) -> None:
        """Reject drops and gap changes unless this list owns a currently dragged conversation."""
        item = self.contacts.item(0)
        mime = self.contacts.mimeData([item])
        for source, active in ((self.owner, True), (self.contacts, False)):
            self.contacts._dragged_item = item if active else None
            events = [QDragEnterEvent(QPoint(20, 20), Qt.DropAction.MoveAction, mime,
                                      Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier),
                      QDragMoveEvent(QPoint(20, 20), Qt.DropAction.MoveAction, mime,
                                     Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier),
                      QDropEvent(QPointF(20, 20), Qt.DropAction.MoveAction, mime,
                                 Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)]
            for event in events:
                with self.subTest(event=type(event).__name__, active=active), \
                        patch.object(QDropEvent, 'source', return_value=source):
                    event.accept()
                    if isinstance(event, QDragEnterEvent):
                        self.contacts.dragEnterEvent(event)
                    elif isinstance(event, QDragMoveEvent):
                        self.contacts.dragMoveEvent(event)
                    else:
                        self.contacts.dropEvent(event)
                    self.assertFalse(event.isAccepted())
        self.contacts._dragged_item = None

    def test_traffic_masking_icon_follows_the_name_and_keeps_clear_of_online_status(self) -> None:
        """Elide long masked titles while retaining identity and space for status."""
        for row in (0, 2):
            for title in ('Short', 'A very long conversation title ' * 10):
                with self.subTest(row=row, title=title):
                    item     = self.contacts.item(row)
                    identity = item.data(Qt.ItemDataRole.UserRole)
                    item.setData(RecipientListDelegate.TITLE_ROLE, title)
                    item.setData(RecipientListDelegate.TRAFFIC_MASKING_ROLE, True)
                    with patch('src.gui.transmitter.main_window.navigation_pane.contact_list.traffic_masking_icon') as icon:
                        _, draws = self.paint_row(row)
                    icon.return_value.paint.assert_called_once()
                    icon_rect = icon.return_value.paint.call_args.args[1]
                    text_rect = draws[0][4]
                    self.assertGreater(icon_rect.left(), text_rect.left())
                    self.assertLessEqual(icon_rect.right(), text_rect.right() - (22 if row == 0 else 0))
                    if title == 'Short':
                        self.assertEqual(draws[0][0], title)
                    else:
                        self.assertTrue(draws[0][0].endswith('…'))
                    if row == 2:
                        self.assertEqual(icon_rect.top(), text_rect.center().y() - 8)
                    self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), title)
                    self.assertEqual(item.data(Qt.ItemDataRole.UserRole), identity)
