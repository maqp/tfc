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

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QPoint, QRect, QRectF, QSignalBlocker, QSize, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QKeyEvent, QMouseEvent, QPainter
from PySide6.QtWidgets import QListWidget, QListWidgetItem, QStyle, QStyledItemDelegate, QStyleOptionViewItem

from src.gui.common.theme.colors import ACCENT, accent_palette, BUTTON_CANVAS, BUTTON_CARD, TEXT_MUTED, TEXT_NORMAL
from src.gui.common.widgets.icons import pin_icon
from src.gui.receiver.backend_and_state.display_models import ReceiverProfileDisplay
from src.gui.receiver.common import CONTACT_OFFLINE_COLOR, CONTACT_ONLINE_COLOR


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class PassiveListWidget(QListWidget):
    """List widget that shows programmatic selection but ignores user selection."""
    managed_notice_requested = Signal(object, QPoint)

    def __init__(self) -> None:
        """Create a passive list with click-triggered management notices."""
        super().__init__()
        self.setMouseTracking(True)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Ignore mouse selection."""
        event.accept()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Ignore drag selection, including drags that start in another widget."""
        event.accept()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Explain passive ownership when a visible row is clicked."""
        point = event.position().toPoint()
        item  = self.itemAt(point)
        if event.button() == Qt.MouseButton.LeftButton and item is not None:
            self.managed_notice_requested.emit(self.viewport(), point)
        event.accept()

    def mouseDoubleClickEvent(self, event: QMouseEvent) -> None:
        """Ignore double-click selection."""
        event.accept()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Ignore keyboard selection."""
        event.accept()


class ReceiverConversationList(PassiveListWidget):
    """Passive contact and group conversation list."""

    def __init__(self) -> None:
        """Create the configured Receiver conversation list."""
        super().__init__()
        self._conversation_delegate = ReceiverProfileListDelegate(self, show_status_indicator=False)
        self.setItemDelegate(self._conversation_delegate)
        self.setProperty('role', 'passiveContactList')
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    def set_accent_color(self, accent_color: str) -> None:
        """Refresh conversation-row rendering after an accent update."""
        self._conversation_delegate.set_accent_color(accent_color)
        self.viewport().update()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverProfileListDelegate(QStyledItemDelegate):
    """Render Receiver navigation rows like the Transmitter's two-line rows."""
    TITLE_ROLE  = Qt.ItemDataRole.UserRole + 1
    META_ROLE   = Qt.ItemDataRole.UserRole + 2
    STATUS_ROLE = Qt.ItemDataRole.UserRole + 3
    PINNED_ROLE = Qt.ItemDataRole.UserRole + 4

    def __init__(self,
                 parent                : QListWidget,
                 accent_color          : str = ACCENT,
                 show_status_indicator : bool = True,
                 ) -> None:
        """Configure the two-line profile-row delegate."""
        super().__init__(parent)
        self._accent_color = accent_color
        self._show_status_indicator = show_status_indicator

    def set_accent_color(self, accent_color: str) -> None:
        """Use the latest replicated Transmitter accent for secondary text."""
        self._accent_color = accent_palette(accent_color)[0]

    def _meta_text_color(self, selected: bool, highlighted: bool = False) -> str:
        """Return legible secondary text for the current row state."""
        if selected and highlighted:
            return TEXT_NORMAL
        return accent_palette(self._accent_color)[0] if selected else TEXT_MUTED

    @staticmethod
    def _meta_point_size(base_point_size: int) -> int:
        """Match the smaller Transmitter secondary-line typography."""
        return max(8, base_point_size - 1)

    def paint(self,
              painter : QPainter,
              option  : QStyleOptionViewItem,
              index   : QModelIndex | QPersistentModelIndex,
              ) -> None:
        """Draw the trusted name, smaller address line, and observed status."""
        painter.save()

        # Paint selection and hover state without changing the Source-controlled selection.
        rect = option.rect.adjusted(2, 2, -2, -2)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        accent, _accent_highlight, accent_muted = accent_palette(self._accent_color)
        if selected:
            background = accent      if hovered else accent_muted
        else:
            background = BUTTON_CARD if hovered else BUTTON_CANVAS

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(background))
        painter.drawRoundedRect(QRectF(rect), 6, 6)

        # Separate the authenticated pinned subset from the normal conversation order.
        following = index.sibling(index.row() + 1, index.column())
        if index.data(self.PINNED_ROLE) and following.data(self.PINNED_ROLE) is False:
            painter.fillRect(QRect(option.rect.left() + 12, option.rect.bottom() - 1, option.rect.width() - 24, 1),
                             QColor(TEXT_MUTED))

        # Draw the trusted display name and optional secondary address identifier.
        title     = str(index.data(self.TITLE_ROLE) or '')
        meta      = str(index.data(self.META_ROLE) or '')
        text_rect = rect.adjusted(10, 6, -28, -6)
        painter.setPen(QColor(TEXT_NORMAL))
        title_alignment = Qt.AlignmentFlag.AlignLeft | (Qt.AlignmentFlag.AlignTop
                                                         if meta else Qt.AlignmentFlag.AlignVCenter)
        if index.data(self.PINNED_ROLE):
            metrics = painter.fontMetrics()
            pin_y   = (text_rect.top() + (metrics.height() - 16) // 2 if meta
                       else text_rect.center().y() - 8)
            pin_icon().paint(painter, QRect(text_rect.left(), pin_y, 16, 16))
            text_rect.adjust(22, 0, 0, 0)
        painter.drawText(text_rect, title_alignment, title)

        if meta:
            meta_font = painter.font()
            meta_font.setPointSize(self._meta_point_size(meta_font.pointSize()))
            painter.setFont(meta_font)
            painter.setPen(QColor(self._meta_text_color(selected, hovered)))
            painter.drawText(text_rect, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignBottom, meta)

        # Distinguish Relay-observed profile state from contact online/offline icons.
        if self._show_status_indicator:
            status       = index.data(self.STATUS_ROLE)
            status_color = (CONTACT_ONLINE_COLOR if status is True
                            else CONTACT_OFFLINE_COLOR if status is False
                            else TEXT_MUTED)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(status_color))
            painter.drawEllipse(rect.right() - 18, rect.center().y() - 5, 10, 10)
        else:
            icon = index.data(Qt.ItemDataRole.DecorationRole)
            if isinstance(icon, QIcon) and not icon.isNull():
                icon.paint(painter,
                           rect.right() - 24,
                           rect.center().y() - 8,
                           16,
                           16,
                           Qt.AlignmentFlag.AlignCenter)
        painter.restore()

    def sizeHint(self,
                 option : QStyleOptionViewItem,
                 index  : QModelIndex | QPersistentModelIndex,
                 ) -> QSize:
        """Match the Transmitter profile row height and two-line spacing."""
        return QSize(super().sizeHint(option, index).width(), 56)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverProfileList(PassiveListWidget):
    """Passive profile list whose selection follows encrypted Source commands."""

    def __init__(self) -> None:
        """Configure the passive profile list and its row delegate."""
        super().__init__()
        self._show_truncated_address = True
        self._profile_delegate       = ReceiverProfileListDelegate(self)
        self.setItemDelegate(self._profile_delegate)
        self.setProperty('role', 'passiveProfileList')
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setMinimumWidth(132)
        self.setMaximumWidth(158)

    def set_accent_color(self, accent_color: str) -> None:
        """Refresh address-line rendering after an accent update."""
        self._profile_delegate.set_accent_color(accent_color)
        self.viewport().update()

    def set_show_truncated_address(self, show: bool) -> None:
        """Set whether profile rows include their truncated address line."""
        self._show_truncated_address = show

    def set_profiles(self, profiles: list[ReceiverProfileDisplay]) -> None:
        """Replace profile rows and select the Source-authoritative active row."""
        # Rebuild the passive snapshot while suppressing local selection callbacks.
        with QSignalBlocker(self):
            self.clear()
            active_row = -1
            for row, profile in enumerate(profiles):
                unread = f' ({profile.unread_count})' if profile.unread_count else ''

                item = QListWidgetItem()
                item.setData(Qt.ItemDataRole.UserRole, profile.profile_pub_key)
                item.setData(ReceiverProfileListDelegate.TITLE_ROLE, f'{profile.name}{unread}')
                item.setData(ReceiverProfileListDelegate.PINNED_ROLE, profile.order_no_pinned > 0)

                meta = profile.truncated_address if self._show_truncated_address else ''
                item.setData(ReceiverProfileListDelegate.META_ROLE, meta)
                state = ('online' if profile.observed_online is True
                         else 'offline' if profile.observed_online is False
                         else 'unknown')

                accessible_text = (f'{profile.name}{unread}, {profile.truncated_address}, Relay-observed state {state}'
                                   if meta else f'{profile.name}{unread}, Relay-observed state {state}')
                item.setData(Qt.ItemDataRole.AccessibleTextRole, accessible_text)
                item.setToolTip(f'Relay-observed state: {state}')
                item.setData(ReceiverProfileListDelegate.STATUS_ROLE, profile.observed_online)

                self.addItem(item)
                if profile.active:
                    active_row = row

            # Apply the authenticated active profile only after every row is complete.
            self.setCurrentRow(active_row)
