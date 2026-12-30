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


from typing import Callable, cast, Optional as O

from PySide6.QtCore import QModelIndex, QObject, QPersistentModelIndex, QPoint, QRect, QRectF, QSignalBlocker, QSize, Qt, Signal
from PySide6.QtGui import QColor, QDrag, QDragEnterEvent, QDragLeaveEvent, QDragMoveEvent, QDropEvent, QMouseEvent, QPainter, QPixmap
from PySide6.QtWidgets import QLabel, QListWidget, QListWidgetItem, QStyle, QStyledItemDelegate, QStyleOptionViewItem, QWidget

from src.gui.common.theme.colors import ACCENT, accent_palette, BUTTON_CANVAS, BUTTON_CARD, STATUS_OFFLINE, STATUS_ONLINE, TEXT_MUTED, TEXT_NORMAL
from src.gui.common.widgets.icons import pin_icon, traffic_masking_icon


class RecipientListDelegate(QStyledItemDelegate):
    """Render contact and group rows with a muted secondary identifier."""

    TITLE_ROLE           = Qt.ItemDataRole.UserRole + 1
    META_ROLE            = Qt.ItemDataRole.UserRole + 2
    STATUS_ROLE          = Qt.ItemDataRole.UserRole + 3
    TITLE_HIGHLIGHT_ROLE = Qt.ItemDataRole.UserRole + 4
    DRAGGING_ROLE        = Qt.ItemDataRole.UserRole + 5
    PINNED_ROLE          = Qt.ItemDataRole.UserRole + 6
    TRAFFIC_MASKING_ROLE = Qt.ItemDataRole.UserRole + 7
    DIVIDER_PADDING      = 3

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent                : O[QObject]           = None,
                 accent_color_provider : O[Callable[[], str]] = None,
                 ) -> None:
        """Create a recipient row delegate."""
        super().__init__(parent)
        self._accent_color_provider = accent_color_provider

    @staticmethod
    def _meta_text_color(accent      : str,
                         selected    : bool,
                         highlighted : bool,
                         ) -> str:
        """Keep secondary identifiers legible over highlighted accent rows."""
        if selected and highlighted:
            return TEXT_NORMAL
        return accent if selected else TEXT_MUTED

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient Row Painting                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def paint(self,
              painter : QPainter,
              option  : QStyleOptionViewItem,
              index   : QModelIndex | QPersistentModelIndex,
              ) -> None:
        """Draw one recipient row."""
        painter.save()
        rect     = option.rect.adjusted(2, 2, -2, -2)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered  = bool(option.state & QStyle.StateFlag.State_MouseOver)
        widget   = cast(O[QWidget], option.widget)
        flashed  = bool(widget is not None and widget.property('contactFlash') == 'true' and selected)

        accent, accent_highlight, accent_muted = accent_palette(
            self._accent_color_provider() if self._accent_color_provider is not None else ACCENT)

        # Reserve equal space between the divider and both neighboring row backgrounds.
        following = index.sibling(index.row() + 1, index.column())
        if index.data(self.PINNED_ROLE) and following.data(self.PINNED_ROLE) is False:
            rect.adjust(0, 0, 0, -self.DIVIDER_PADDING)
            painter.fillRect(QRect(option.rect.left() + 12, option.rect.bottom() - 1, option.rect.width() - 24, 1),
                             QColor(TEXT_MUTED))

        # Mark the empty destination independently of the floating conversation.
        if index.data(self.DRAGGING_ROLE):
            painter.setPen(QColor(accent))
            painter.setBrush(QColor(BUTTON_CANVAS))
            painter.drawRoundedRect(QRectF(rect), 6, 6)
            painter.restore()
            return

        # Resolve the row background from selection, hover, and short click feedback.
        if flashed:                background = accent_highlight
        elif selected and hovered: background = accent
        elif selected:             background = accent_muted
        elif hovered:              background = BUTTON_CARD
        else:                      background = BUTTON_CANVAS

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(background))
        painter.drawRoundedRect(QRectF(rect), 6, 6)

        title     = str(index.data(self.TITLE_ROLE) or '')
        meta      = str(index.data(self.META_ROLE) or '')
        text_rect = rect.adjusted(10, 6, -10, -6)

        # Draw the primary identity first so matched glyphs can be overpainted precisely.
        painter.setPen(QColor(TEXT_NORMAL))

        title_alignment = (Qt.AlignmentFlag.AlignLeft
                           | (Qt.AlignmentFlag.AlignTop if meta else Qt.AlignmentFlag.AlignVCenter))
        if index.data(self.PINNED_ROLE):
            # Put the pin before the identity and align both text lanes after it.
            metrics = painter.fontMetrics()
            pin_y   = (text_rect.top() + (metrics.height() - 16) // 2 if meta
                       else text_rect.center().y() - 8)
            pin_icon().paint(painter, QRect(text_rect.left(), pin_y, 16, 16))
            text_rect.adjust(22, 0, 0, 0)

        if index.data(self.TRAFFIC_MASKING_ROLE):
            # Keep the indicator visible after long names and clear of the profile status dot.
            metrics    = painter.fontMetrics()
            title_rect = text_rect.adjusted(0, 0, -22 if index.data(self.STATUS_ROLE) is not None else 0, 0)
            title      = metrics.elidedText(title, Qt.TextElideMode.ElideRight, max(0, title_rect.width() - 22))

            icon_x = title_rect.left() + metrics.horizontalAdvance(title) + 6
            icon_y = (text_rect.top() + (metrics.height() - 16) // 2 if meta else text_rect.center().y() - 8)
            traffic_masking_icon().paint(painter, QRect(icon_x, icon_y, 16, 16))
        painter.drawText(text_rect, title_alignment, title)

        # ShareContactDialog supplies character indexes; ordinary rows have no highlights.
        title_highlights: tuple[int, ...] = index.data(self.TITLE_HIGHLIGHT_ROLE) or ()
        highlight_accent = accent_highlight if selected and (hovered or flashed) else accent
        self._draw_search_highlights(painter,
                                     text_rect,
                                     title_alignment,
                                     title,
                                     title_highlights,
                                     highlight_accent)

        # Secondary address or group identifiers occupy the lower text lane.
        if meta:
            muted_font = painter.font()
            muted_font.setPointSize(max(8, muted_font.pointSize() - 1))
            painter.setFont(muted_font)
            meta_color = TEXT_MUTED if not title else self._meta_text_color(accent, selected, hovered or flashed)
            painter.setPen(QColor(meta_color))
            vertical_alignment = (Qt.AlignmentFlag.AlignVCenter if not title else Qt.AlignmentFlag.AlignBottom)
            painter.drawText(text_rect, Qt.AlignmentFlag.AlignLeft | vertical_alignment, meta)

        # Show whether the profile was last requested online or offline.
        status = index.data(self.STATUS_ROLE)
        if status is not None:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(STATUS_ONLINE if bool(status) else STATUS_OFFLINE))
            painter.drawEllipse(rect.right() - 18, rect.center().y() - 5, 10, 10)

        painter.restore()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Search Highlight Geometry                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _draw_search_highlights(painter   : QPainter,
                                text_rect : QRect,
                                alignment : Qt.AlignmentFlag,
                                text      : str,
                                indices   : tuple[int, ...],
                                accent    : str,
                                ) -> None:
        """Draw matched glyphs as white text on an accent selection."""
        ranges = RecipientListDelegate._contiguous_ranges(indices, len(text))
        if not ranges:
            return

        metrics = painter.fontMetrics()
        if alignment & Qt.AlignmentFlag.AlignTop:
            line_top = text_rect.top()
        elif alignment & Qt.AlignmentFlag.AlignBottom:
            line_top = text_rect.bottom() - metrics.height() + 1
        else:
            line_top = text_rect.top() + (text_rect.height() - metrics.height()) // 2

        for start, end in ranges:
            start_x = text_rect.left() + metrics.horizontalAdvance(text[:start])
            end_x   = text_rect.left() + metrics.horizontalAdvance(text[:end])
            if start_x > text_rect.right():
                continue
            end_x = min(end_x, text_rect.right())

            highlight_rect = QRectF(start_x,
                                    line_top,
                                    max(1, end_x - start_x),
                                    metrics.height())

            painter.fillRect(highlight_rect, QColor(accent))

            painter.save()
            painter.setClipRect(highlight_rect)
            painter.setPen(QColor(TEXT_NORMAL))
            painter.drawText(text_rect, alignment, text)
            painter.restore()

    @staticmethod
    def _contiguous_ranges(indices: tuple[int, ...], text_length: int) -> tuple[tuple[int, int], ...]:
        """Return half-open contiguous ranges for valid character indexes."""
        valid_indices = sorted(set(index for index in indices if 0 <= index < text_length))
        if not valid_indices:
            return ()

        ranges: list[tuple[int, int]] = []
        start = previous = valid_indices[0]
        for index in valid_indices[1:]:
            if index == previous + 1:
                previous = index
                continue
            ranges.append((start, previous + 1))
            start = previous = index

        ranges.append((start, previous + 1))
        return tuple(ranges)

    def sizeHint(self,
                 option : QStyleOptionViewItem,
                 index  : QModelIndex | QPersistentModelIndex,
                 ) -> QSize:
        """Reserve two lines, extra room for dragging, and the pinned divider's padding."""
        height = 72 if index.data(self.DRAGGING_ROLE) else 56

        following = index.sibling(index.row() + 1, index.column())
        if index.data(self.PINNED_ROLE) and following.data(self.PINNED_ROLE) is False:
            height += self.DIVIDER_PADDING
        return QSize(super().sizeHint(option, index).width(), height)


class ContactList(QListWidget):
    """Contact and group recipient list."""

    conversation_moved = Signal(str, int)

    def __init__(self,
                 accent_color_provider : Callable[[], str],
                 parent                : O[QWidget] = None,
                 ) -> None:
        """Create the recipient list with transmitter row rendering."""
        super().__init__(parent)
        self._dragged_item  : O[QListWidgetItem] = None
        self._drag_position : QPoint             = QPoint()
        self._drag_offset   : QPoint             = QPoint()

        # Keep the floating row stationary when the viewport scrolls beneath it.
        self._drag_preview = QLabel(self)
        self._drag_preview.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._drag_preview.hide()

        self.setProperty('contactFlash', 'false')
        self.setItemDelegate(RecipientListDelegate(self, accent_color_provider))
        self.setMouseTracking(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Remember where the row was grabbed before the drag threshold is crossed."""
        self._drag_position = event.position().toPoint()
        super().mousePressEvent(event)

    def startDrag(self, supported_actions: Qt.DropAction) -> None:
        """Float the grabbed row and persist its final position only on drop."""
        item = cast(O[QListWidgetItem], self.currentItem())
        if item is None or not item.flags() & Qt.ItemFlag.ItemIsDragEnabled:
            return
        mime_data = self.mimeData([item])

        original_row = self.row(item)
        rect         = self.visualItemRect(item)
        drag         = QDrag(self)
        drag.setMimeData(mime_data)

        # Draw the floating row ourselves; native drag images can disappear on some platforms.
        self._drag_offset = self._drag_position - rect.topLeft()
        # Leave the pinned section's divider in the list instead of copying it into the preview.
        preview_rect = rect.adjusted(0, 0, 0, -2) if item.data(RecipientListDelegate.PINNED_ROLE) else rect
        self._drag_preview.setPixmap(self.viewport().grab(preview_rect))
        self._drag_preview.resize(preview_rect.size())
        self._drag_preview.move(self.viewport().mapTo(self, rect.topLeft()))
        self._drag_preview.show()
        self._drag_preview.raise_()

        # Keep the native drag image transparent so it cannot duplicate our floating row.
        native_pixmap = QPixmap(1, 1)
        native_pixmap.fill(Qt.GlobalColor.transparent)
        drag.setPixmap(native_pixmap)
        drag.setHotSpot(QPoint())

        self._dragged_item = item
        item.setData(RecipientListDelegate.DRAGGING_ROLE, True)
        self.doItemsLayout()
        try:
            action = drag.exec(Qt.DropAction.MoveAction)
        finally:
            self._drag_preview.hide()
            self._drag_preview.clear()
            drag.deleteLater()

        # A backend refresh can replace the list while Qt's drag loop is running.
        if self._dragged_item is None:
            return
        if action != Qt.DropAction.MoveAction:
            self._move_dragged_row(original_row)

        final_row = self.row(item)
        selector  = str(item.data(Qt.ItemDataRole.UserRole))

        self._dragged_item = None
        item.setData(RecipientListDelegate.DRAGGING_ROLE, False)
        self.doItemsLayout()
        if action == Qt.DropAction.MoveAction and final_row != original_row:
            # Send an index within the dragged conversation's own section.
            pinned = bool(item.data(RecipientListDelegate.PINNED_ROLE))
            index  = sum(bool(self.item(row).flags() & Qt.ItemFlag.ItemIsDragEnabled)
                         and bool(self.item(row).data(RecipientListDelegate.PINNED_ROLE)) == pinned
                         for row in range(final_row))
            self.conversation_moved.emit(selector, index)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        """Accept only a conversation being dragged within this list."""
        if event.source() is self and self._dragged_item is not None:
            super().dragEnterEvent(event)
        else:
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        """Hide the floating row while the pointer is outside the conversation list."""
        self._drag_preview.hide()
        super().dragLeaveEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        """Place the empty drop slot between the neighboring conversation centers."""
        item = self._dragged_item
        if event.source() is not self or item is None:
            event.ignore()
            return

        # Retain Qt's edge scrolling while supplying our own live row placement.
        super().dragMoveEvent(event)
        position = event.position().toPoint()

        self._drag_preview.move(self.viewport().mapTo(self, position - self._drag_offset))
        self._drag_preview.show()

        # Only neighbors in the same section determine where the gap can land.
        pinned = bool(item.data(RecipientListDelegate.PINNED_ROLE))

        drop_row = next(row for row in range(self.count())
                        if self.item(row).flags() & Qt.ItemFlag.ItemIsDragEnabled
                        and bool(self.item(row).data(RecipientListDelegate.PINNED_ROLE)) == pinned)
        for row in range(self.count()):
            neighbor = self.item(row)
            if neighbor is item or not neighbor.flags() & Qt.ItemFlag.ItemIsDragEnabled:
                continue
            if bool(neighbor.data(RecipientListDelegate.PINNED_ROLE)) != pinned:
                continue
            if position.y() < self.visualItemRect(neighbor).center().y():
                break
            drop_row += 1
        self._move_dragged_row(drop_row)

        event.setDropAction(Qt.DropAction.MoveAction)
        event.accept()

    def dropEvent(self, event: QDropEvent) -> None:
        """Keep the previewed position without Qt moving the row a second time."""
        if event.source() is self and self._dragged_item is not None:
            event.setDropAction(Qt.DropAction.MoveAction)
            event.accept()
        else:
            event.ignore()

    def _move_dragged_row(self, row: int) -> None:
        """Move the gap without selecting another conversation in the backend."""
        item = self._dragged_item
        if item is None or self.row(item) == row:
            return

        selected = self.currentItem()
        with QSignalBlocker(self):
            self.takeItem(self.row(item))
            self.insertItem(row, item)
            self.setCurrentItem(selected)
        self.doItemsLayout()

    def clear(self) -> None:
        """Cancel a floating row before a refresh deletes its underlying item."""
        if self._dragged_item is not None:
            self._drag_preview.hide()
            self._drag_preview.clear()
            QDrag.cancel()
            self._dragged_item = None
        super().clear()


class ProfileListWidget(ContactList):
    """Compact profile selector using the same two-line navigation style."""

    def __init__(self,
                 accent_color_provider : Callable[[], str],
                 parent                : O[QWidget] = None,
                 ) -> None:
        """Build the constrained Source-profile column with shared recipient rendering."""
        super().__init__(accent_color_provider, parent)
        self.setMinimumWidth(132)
        self.setMaximumWidth(158)
        self.setProperty('role', 'profileList')
