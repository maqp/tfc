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
from typing import cast, Optional as O

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QResizeEvent
from PySide6.QtWidgets import QAbstractItemView, QHBoxLayout, QHeaderView, QPushButton, QSizePolicy, QTableView, QWidget

from src.common.packet_tracking import PacketTrackingEvent
from src.gui.common.packet_tracking.models import DEFAULT_PACKET_HISTORY_LIMIT, group_packet_errors, packet_tracking_row_from_event, PacketTrackingRow
from src.gui.common.theme.colors import ACCENT, mix_color, TEXT_CAUTION, TEXT_ERROR, TEXT_MUTED, TEXT_NORMAL, ZEBRA_DARK, ZEBRA_LIGHT


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class PacketTrackingTableModel(QAbstractTableModel):
    """Table model for packet-tracking rows."""

    RESEND_HEADER = 'Resend'

    def __init__(self,
                 rows           : list[PacketTrackingRow],
                 *,
                 show_resend    : bool = False,
                 show_nick      : bool = True,
                 src_dst_header : str  = 'Src/Dst',
                 max_rows       : int  = DEFAULT_PACKET_HISTORY_LIMIT,
                 ) -> None:
        """Create the model."""
        super().__init__()
        self._rows                : list[PacketTrackingRow] = rows[-max_rows:]
        self._row_correlation_ids : list[O[bytes]]          = [None] * len(self._rows)
        self._max_rows            : int                     = max_rows
        self._show_resend         : bool                    = show_resend
        self._columns             : list[str]               = _table_columns(show_nick, show_resend)
        self._headers             : tuple[str, ...]         = tuple(_column_header(column, src_dst_header) for column in self._columns)
        self._accent_color        : str                     = ACCENT
        self._highlighted_row     : O[int]                  = None
        self._live_events_started : bool                    = False
        self._packet_index        : dict[int, int]          = {}
        self._correlation_index   : dict[bytes, int]        = {}
        self._display_rows        : list[PacketTrackingRow] = []
        self._rebuild_display_rows()

    @property
    def status_column(self) -> int:
        """Return the status column index."""
        return self._columns.index('status')

    @property
    def src_dst_column(self) -> int:
        """Return the source/destination column index."""
        return self._columns.index('src_dst')

    @property
    def resend_column(self) -> O[int]:
        """Return the resend column index when present."""
        if not self._show_resend:
            return None
        return self._columns.index('resend')

    def row_at(self, row: int) -> O[PacketTrackingRow]:
        """Return a row object by model row number."""
        if 0 <= row < len(self._display_rows):
            return self._display_rows[row]
        return None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_rows(self, rows: list[PacketTrackingRow]) -> None:
        """Replace table rows."""
        self.beginResetModel()
        self._rows                = rows[-self._max_rows:]
        self._row_correlation_ids = [None] * len(self._rows)
        self._highlighted_row     = None
        self._live_events_started = False

        self._packet_index.clear()
        self._correlation_index.clear()
        self._rebuild_display_rows()
        self.endResetModel()

    def set_live_rows(self, rows: list[PacketTrackingRow]) -> None:
        """Replace table rows with restored live packet history."""
        self.beginResetModel()
        self._rows                = rows[-self._max_rows:]
        self._row_correlation_ids = [None] * len(self._rows)
        self._highlighted_row     = None
        self._live_events_started = bool(rows)
        self._rebuild_indices()
        self._rebuild_display_rows()
        self.endResetModel()

    def has_live_events(self) -> bool:
        """Return True if the model has received events or restored history."""
        return self._live_events_started

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_events(self, events: list[PacketTrackingEvent]) -> None:
        """Apply a packet-tracking event batch."""
        if not events:
            return

        # Reset the Qt model once for the complete event batch.
        self.beginResetModel()
        if not self._live_events_started:
            self._rows                = []
            self._row_correlation_ids = []
            self._highlighted_row     = None
            self._packet_index.clear()
            self._correlation_index.clear()
            self._live_events_started = True

        for event in events:
            self._apply_event(event)

        self._trim_rows()
        self._rebuild_indices()
        self._rebuild_display_rows()
        self.endResetModel()

    def first_blocking_row(self) -> O[int]:
        """Return the first row that blocks later packet processing."""
        for row_index, row in enumerate(self._display_rows):
            if row.blocks_later_packets:
                return row_index
        return None

    def blocking_packet_keys(self) -> set[str]:
        """Return stable keys for rows that block later packet processing."""
        keys: set[str] = set()
        for row_index, row in enumerate(self._rows):
            if not row.blocks_later_packets:
                continue

            correlation_id = self._row_correlation_ids[row_index]
            if correlation_id is not None:
                keys.add(f'correlation:{correlation_id.hex()}')
                continue

            if row.packet_id is not None:
                keys.add(f'packet:{row.packet_id}')
                continue

            keys.add(f'row:{row.status}:{row.timestamp.isoformat()}')
        return keys

    def set_highlighted_row(self, row_index: O[int]) -> None:
        """Highlight one row as the active blocker."""
        if self._highlighted_row == row_index:
            return

        previous_row = self._highlighted_row
        self._highlighted_row = row_index
        self._emit_background_changed(previous_row)
        self._emit_background_changed(row_index)

    def set_accent_color(self, accent_color: str) -> None:
        """Set the active accent color used for active status text."""
        self._accent_color = accent_color
        if self._rows:
            top_left     = self.index(0, self.status_column)
            bottom_right = self.index(len(self._display_rows) - 1, self.status_column)
            self.dataChanged.emit(top_left, bottom_right, [Qt.ItemDataRole.ForegroundRole])

    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:
        """Return the number of rows."""
        if parent.isValid():
            return 0
        return len(self._display_rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:
        """Return the number of columns."""
        if parent.isValid():
            return 0
        return len(self._headers)

    def headerData(self,
                   section     : int,
                   orientation : Qt.Orientation,
                   role        : int = Qt.ItemDataRole.DisplayRole,
                   ) -> object:
        """Return header data."""
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self._headers[section]
        return None

    def data(self,
             index : QModelIndex | QPersistentModelIndex,
             role  : int = Qt.ItemDataRole.DisplayRole,
             ) -> object:
        """Return table data."""
        if not index.isValid():
            return None

        row = self.row_at(index.row())
        if row is None:
            return None

        # Supply the plain table text requested by Qt.
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display_value(row, index.column())

        if role == Qt.ItemDataRole.ToolTipRole and row.observations >= 3:
            return (f'{row.observations:,} packet observations\n'
                    f'First observed: {row.timestamp.isoformat(sep=" ")}\n'
                    f'Last observed: {row.timestamp_end}')

        # Color blocking, error, active, and alternating rows by their user meaning.
        if role == Qt.ItemDataRole.BackgroundRole:
            if index.row() == self._highlighted_row:
                zebra = ZEBRA_DARK if index.row() % 2 == 0 else ZEBRA_LIGHT
                return QColor(mix_color(zebra, TEXT_CAUTION, 0.5))
            return QColor(ZEBRA_DARK if index.row() % 2 == 0 else ZEBRA_LIGHT)

        if role == Qt.ItemDataRole.ForegroundRole:
            if index.column() == self.status_column:
                if row.is_error:
                    return QColor(TEXT_ERROR)
                if row.is_blocked:
                    return QColor(TEXT_CAUTION)
                if row.is_active:
                    return QColor(self._accent_color)
            if row.shadow_row:
                return QColor(TEXT_MUTED)
            return QColor(TEXT_NORMAL)

        # Emphasize active status text and center compact numeric columns.
        is_active_status = index.column() == self.status_column and row.is_active
        if role == Qt.ItemDataRole.FontRole and is_active_status:
            font = QFont()
            font.setBold(True)
            return font

        if role == Qt.ItemDataRole.TextAlignmentRole:
            column = self._columns[index.column()]
            if column in ('packet_id', 'direction', 'progress'):
                return Qt.AlignmentFlag.AlignCenter
            return Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft

        return None

    def _display_value(self, row: PacketTrackingRow, column: int) -> str:
        """Return one display value."""
        field = self._columns[column]
        if field == 'packet_id':
            if row.observations >= 3:
                if row.packet_id is None:
                    return f'Unknown ({row.observations:,})'
                return f'{row.packet_id}\u2013{row.packet_id_end}'
            return '' if row.packet_id is None else str(row.packet_id)
        if field == 'timestamp':
            if row.shadow_row:
                return ''
            return row.timestamp.strftime('%y-%m-%d %H:%M:%S.%f')[:-3]
        if field == 'packet_type': return row.packet_type
        if field == 'direction':   return row.direction
        if field == 'nick':        return row.nick
        if field == 'src_dst':     return row.src_dst
        if field == 'status':      return row.status
        if field == 'progress':    return row.progress
        return ''

    def _emit_background_changed(self, row_index: O[int]) -> None:
        """Emit background-role updates for one row."""
        if row_index is None or not 0 <= row_index < len(self._display_rows):
            return

        self.dataChanged.emit(self.index(row_index, 0),
                              self.index(row_index, len(self._columns) - 1),
                              [Qt.ItemDataRole.BackgroundRole])

    def _apply_event(self, event: PacketTrackingEvent) -> None:
        """Merge one event into the live row history."""
        row_index = self._row_index_for_event(event)
        if row_index is None:
            self._rows.append(packet_tracking_row_from_event(event))
            self._row_correlation_ids.append(event.correlation_id)
            self._index_row(len(self._rows) - 1)
            return

        self._rows[row_index] = packet_tracking_row_from_event(event, self._rows[row_index])
        if event.correlation_id is not None:
            self._row_correlation_ids[row_index] = event.correlation_id
        self._index_row(row_index)

    def _row_index_for_event(self, event: PacketTrackingEvent) -> O[int]:
        """Return the existing row index for an event."""
        if event.packet_id is not None:
            row_index = self._packet_index.get(event.packet_id)
            if row_index is not None:
                return row_index

        if event.correlation_id is not None:
            row_index = self._correlation_index.get(event.correlation_id)
            if row_index is not None:
                return row_index

        return None

    def _trim_rows(self) -> None:
        """Keep the live row history bounded."""
        overflow = len(self._rows) - self._max_rows
        if overflow <= 0:
            return

        self._rows = self._rows[overflow:]
        self._row_correlation_ids = self._row_correlation_ids[overflow:]
        if self._highlighted_row is not None:
            self._highlighted_row = max(0, self._highlighted_row - overflow)

    def _rebuild_indices(self) -> None:
        """Rebuild row lookup maps after a reset or trim."""
        self._packet_index.clear()
        self._correlation_index.clear()
        for row_index, row in enumerate(self._rows):
            self._index_row(row_index)

    def _rebuild_display_rows(self) -> None:
        """Group receive errors while retaining individual records for late updates."""
        self._display_rows = self._rows if self._show_resend else group_packet_errors(self._rows)
        if self._highlighted_row is not None:
            self._highlighted_row = self.first_blocking_row()

    def _index_row(self, row_index: int) -> None:
        """Index one row by packet ID and correlation ID."""
        row = self._rows[row_index]
        if row.packet_id is not None:
            self._packet_index[row.packet_id] = row_index
        correlation_id = self._row_correlation_ids[row_index]
        if correlation_id is not None:
            self._correlation_index[correlation_id] = row_index


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class PacketTrackingTable(QTableView):
    """Shared table view for packet tracking."""

    AUTO_SCROLL_ROW_THRESHOLD = 5

    # Preserve unsigned 64-bit IDs instead of converting elements to signed Qt integers.
    selected_resend_packet_ids_changed = Signal(object)

    def __init__(self,
                 rows           : list[PacketTrackingRow],
                 *,
                 show_resend    : bool                     = False,
                 show_nick      : bool                     = True,
                 src_dst_header : str                      = 'Src/Dst',
                 max_rows       : int                      = DEFAULT_PACKET_HISTORY_LIMIT,
                 resend_handler : O[Callable[[int], None]] = None,
                 ) -> None:
        """Create a packet tracking table."""
        super().__init__()
        self._model = PacketTrackingTableModel(rows,
                                               show_resend    = show_resend,
                                               show_nick      = show_nick,
                                               src_dst_header = src_dst_header,
                                               max_rows       = max_rows)

        self._resend_handler         = resend_handler
        self._manual_resends_enabled = True
        self._auto_scroll_enabled    = False

        self._resend_button_rows  : set[int] = set()

        self._configure_table(show_resend)
        self._configure_header(show_resend)
        self._install_resend_buttons()
        self.selectionModel().selectionChanged.connect(self._emit_selected_resend_packet_ids)

    def _configure_table(self, show_resend: bool) -> None:
        """Configure row behavior and scrolling for the packet table."""
        self.setProperty('role', 'packetTracking')
        self.setObjectName('packetTrackingTable')
        self.setModel(self._model)
        self.setAlternatingRowColors(False)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        if show_resend:
            self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        else:
            self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerItem)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(30)
        self.verticalScrollBar().actionTriggered.connect(self._handle_user_scroll_action)
        self.verticalScrollBar().valueChanged.connect(self._install_resend_buttons)

    def _configure_header(self, show_resend: bool) -> None:
        """Size the packet columns and optional resend control."""
        header = self.horizontalHeader()
        header.setStretchLastSection(not show_resend)
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        # Bound cell measurements during layout, including while the table is hidden.
        header.setResizeContentsPrecision(32)
        header.setFixedHeight(28)
        header.setSectionResizeMode(self._model.src_dst_column, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(self._model.status_column, QHeaderView.ResizeMode.Fixed)
        self.setColumnWidth(self._model.status_column, 148)
        resend_column = self._model.resend_column
        if resend_column is not None:
            header.setSectionResizeMode(resend_column, QHeaderView.ResizeMode.Fixed)
            self.setColumnWidth(resend_column, 88)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to the table."""
        self._model.set_accent_color(accent_color)
        self.viewport().update()

    def set_rows(self, rows: list[PacketTrackingRow]) -> None:
        """Replace table rows."""
        self._model.set_rows(rows)
        self._resend_button_rows.clear()
        self._install_resend_buttons()
        self._emit_selected_resend_packet_ids()
        self.scroll_to_bottom_if_following()

    def set_live_rows(self, rows: list[PacketTrackingRow]) -> None:
        """Display restored packet history."""
        self._model.set_live_rows(rows)
        self._resend_button_rows.clear()
        self._install_resend_buttons()
        self._emit_selected_resend_packet_ids()
        self.scroll_to_bottom_if_following()

    def has_live_events(self) -> bool:
        """Return True if the table has received events or restored history."""
        return self._model.has_live_events()

    def apply_events(self, events: list[PacketTrackingEvent]) -> None:
        """Apply live packet-tracking events to this table."""
        self._model.apply_events(events)
        self._resend_button_rows.clear()
        self._install_resend_buttons()
        self._emit_selected_resend_packet_ids()
        self.scroll_to_bottom_if_following()

    def activate_auto_scroll(self) -> None:
        """Follow the newest packets, resetting any earlier user pause."""
        self._auto_scroll_enabled = True
        self.scroll_to_bottom_if_following()

    def deactivate_auto_scroll(self) -> None:
        """Stop following rows while the packet view is closed."""
        self._auto_scroll_enabled = False

    def scroll_to_bottom_if_following(self) -> None:
        """Scroll to the newest row after Qt has updated the table layout."""
        if self._auto_scroll_enabled:
            QTimer.singleShot(0, self._scroll_to_bottom_if_following)

    def _scroll_to_bottom_if_following(self) -> None:
        """Complete a queued auto-scroll if following is still enabled."""
        if self._auto_scroll_enabled:
            self.scrollToBottom()

    def _handle_user_scroll_action(self, _action: int) -> None:
        """Pause following once a user scroll action moves over five rows up."""
        QTimer.singleShot(0, self._pause_auto_scroll_if_far_from_bottom)

    def _pause_auto_scroll_if_far_from_bottom(self) -> None:
        """Pause auto-scrolling when the user is reading older packet rows."""
        scrollbar = self.verticalScrollBar()
        if scrollbar.maximum() - scrollbar.value() > self.AUTO_SCROLL_ROW_THRESHOLD:
            self._auto_scroll_enabled = False

    def has_blocking_packet(self) -> bool:
        """Return True when the table contains a packet that blocks later rows."""
        return self._model.first_blocking_row() is not None

    def blocking_packet_keys(self) -> set[str]:
        """Return stable keys for packets that block later rows."""
        return self._model.blocking_packet_keys()

    def focus_first_blocking_packet(self) -> bool:
        """Scroll to and highlight the first blocking packet."""
        row_index = self._model.first_blocking_row()
        if row_index is None:
            self._model.set_highlighted_row(None)
            return False

        self._model.set_highlighted_row(row_index)
        focus_index = self._model.index(row_index, 0)
        self.scrollTo(focus_index, QAbstractItemView.ScrollHint.PositionAtCenter)
        self.setCurrentIndex(focus_index)
        self.selectionModel().clearSelection()
        return True

    def selected_resend_packet_ids(self) -> list[int]:
        """Return selected packet IDs that can be resent from this table."""
        selection_model = self.selectionModel()

        packet_ids: list[int] = []
        selected_rows = sorted(selection_model.selectedRows(),
                               key=lambda selected_index: selected_index.row())
        for index in selected_rows:
            row = cast(PacketTrackingRow, self._model.row_at(index.row()))
            if row.packet_id is None or not row.can_resend:
                continue
            packet_ids.append(row.packet_id)

        return packet_ids

    def _emit_selected_resend_packet_ids(self) -> None:
        """Emit the current selected resendable packet IDs."""
        self.selected_resend_packet_ids_changed.emit(self.selected_resend_packet_ids())

    def set_manual_resends_enabled(self, enabled: bool) -> None:
        """Enable manual resends for existing and newly visible packet rows."""
        self._manual_resends_enabled = enabled
        resend_column = self._model.resend_column
        if resend_column is None:
            return
        for row_index in self._resend_button_rows:
            cell = cast(O[QWidget], self.indexWidget(self._model.index(row_index, resend_column)))
            if cell is not None:
                cell.setEnabled(enabled)

    def _install_resend_buttons(self) -> None:
        """Install resend buttons only for visible Transmitter rows."""
        resend_column = self._model.resend_column
        if resend_column is None:
            return

        first_row = max(0, self.rowAt(0))

        visible_count = self.viewport().height() // self.verticalHeader().defaultSectionSize() + 2
        visible_rows  = set(range(first_row, min(self._model.rowCount(), first_row + visible_count)))
        for row_index in self._resend_button_rows - visible_rows:
            # Qt removes the index widget for None; PySide's stub omits that overload.
            self.setIndexWidget(self._model.index(row_index, resend_column), None)  # type: ignore[arg-type]

        for row_index in sorted(visible_rows - self._resend_button_rows):
            row  = cast(PacketTrackingRow, self._model.row_at(row_index))
            cell = QWidget()
            cell.setEnabled(self._manual_resends_enabled)
            cell.setProperty('role', 'packetResendCell')
            layout = QHBoxLayout(cell)
            layout.setContentsMargins(4, 3, 4, 3)
            layout.setSpacing(0)

            button = QPushButton('Resend')
            button.setProperty('role', 'packetResend')
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setEnabled(row.can_resend)
            button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            button.clicked.connect(
                lambda _checked=False, packet_id=row.packet_id: self._resend(packet_id))
            layout.addWidget(button)
            self.setIndexWidget(self._model.index(row_index, resend_column), cell)
        self._resend_button_rows = visible_rows

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Refresh visible resend buttons when the viewport size changes."""
        super().resizeEvent(event)
        self._install_resend_buttons()

    def _resend(self, packet_id: O[int]) -> None:
        """Call the optional resend handler for a packet id."""
        if not self._manual_resends_enabled or packet_id is None or self._resend_handler is None:
            return

        self._resend_handler(packet_id)


def _column_header(column: str, src_dst_header: str) -> str:
    """Return the human-readable header for one table column."""
    return {'packet_id'   : 'ID',
            'timestamp'   : 'Timestamp',
            'packet_type' : 'Type',
            'direction'   : 'Dir',
            'nick'        : 'Nick',
            'src_dst'     : src_dst_header,
            'status'      : 'Status',
            'progress'    : 'Redundancy',
            'resend'      : 'Resend',
            }[column]


def _table_columns(show_nick   : bool,
                   show_resend : bool,
                   ) -> list[str]:
    """Return the visible model fields for one packet table."""
    columns = ['packet_id', 'timestamp', 'packet_type', 'direction']
    if show_nick:
        columns.append('nick')
    columns.extend(['src_dst', 'status', 'progress'])
    if show_resend:
        columns.append('resend')
    return columns
