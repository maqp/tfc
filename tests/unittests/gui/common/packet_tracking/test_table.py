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

from dataclasses import replace
from typing import cast, Optional as O

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from datetime import datetime

from PySide6.QtCore import QCoreApplication, QEvent, QItemSelectionModel, QModelIndex, Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QAbstractSlider, QApplication, QPushButton

from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.gui.common.packet_tracking.models import PacketTrackingRow
from src.gui.common.packet_tracking.table import PacketTrackingTable, PacketTrackingTableModel
from src.gui.common.theme.colors import mix_color, TEXT_CAUTION, TEXT_ERROR, TEXT_MUTED, TEXT_NORMAL, ZEBRA_DARK, ZEBRA_LIGHT
from tests.unittests.gui.common.packet_tracking.fixtures import mock_packet_rows


class TestPacketTrackingTableModel(unittest.TestCase):
    """Verify live packet-tracking rows without constructing the full page."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt alive for active-status font data."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_queued_row_updates_to_known_packet_id_after_sending(self) -> None:
        """A queued logical row should become the physical packet row after send starts."""
        model = PacketTrackingTableModel([])
        correlation_id = b'logical-message-1'

        model.apply_events([
            _event(PacketStatus.QUEUED, correlation_id=correlation_id),
            _event(PacketStatus.SENDING,
                   packet_id=42,
                   correlation_id=correlation_id,
                   progress_current=1,
                   progress_total=1),
        ])

        row = cast(PacketTrackingRow, model.row_at(0))
        self.assertIsNotNone(row)
        self.assertEqual(model.rowCount(), 1)
        self.assertEqual(row.packet_id, 42)
        self.assertEqual(row.status, 'Sending')
        self.assertEqual(row.progress, '1/1')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_progress_values_render_as_redundancy_text(self) -> None:
        """Progress should be kept in #/# form for redundancy display."""
        model = PacketTrackingTableModel([])

        model.apply_events([
            _event(PacketStatus.SENDING, packet_id=1, progress_current=1, progress_total=1),
            _event(PacketStatus.SENDING, packet_id=2, progress_current=2, progress_total=3),
            _event(PacketStatus.SENT, packet_id=3, progress_current=3, progress_total=3),
        ])

        progress_column = _column(model, 'Redundancy')
        self.assertEqual(model.data(model.index(0, progress_column)), '1/1')
        self.assertEqual(model.data(model.index(1, progress_column)), '2/3')
        self.assertEqual(model.data(model.index(2, progress_column)), '3/3')

    def test_active_status_gets_accent_foreground_and_bold_font(self) -> None:
        """Sending and Resending are visually active statuses."""
        model = PacketTrackingTableModel([])
        accent = '#456789'
        model.apply_events([_event(PacketStatus.SENDING, packet_id=10)])
        model.set_accent_color(accent)

        status_index = model.index(0, model.status_column)
        font = cast(QFont, model.data(status_index, Qt.ItemDataRole.FontRole))

        self.assertEqual(model.data(status_index, Qt.ItemDataRole.ForegroundRole), QColor(accent))
        self.assertTrue(font.bold())

    def test_missed_and_corrupt_statuses_get_danger_foreground(self) -> None:
        """Error statuses should be red in the Status column."""
        model = PacketTrackingTableModel([])

        model.apply_events([
            _event(PacketStatus.MISSED, packet_id=20),
            _event(PacketStatus.CORRUPT, packet_id=21),
        ])

        self.assertEqual(_status_foreground(model, 0), QColor(TEXT_ERROR))
        self.assertEqual(_status_foreground(model, 1), QColor(TEXT_ERROR))

    def test_blocked_status_gets_caution_foreground(self) -> None:
        """Blocked-by rows should use the caution color in the Status column."""
        model = PacketTrackingTableModel([])

        model.apply_events([
            _event(PacketStatus.BLOCKED, packet_id=31, blocked_by_packet_id=30),
        ])

        self.assertEqual(_status_foreground(model, 0), QColor(TEXT_CAUTION))
        self.assertEqual(model.data(model.index(0, model.status_column)), 'Blocked by 30')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_missing_row_updates_to_received_with_metadata(self) -> None:
        """A late replayed packet should replace the MISSED shadow row."""
        model = PacketTrackingTableModel([])

        model.apply_events([
            _event(PacketStatus.MISSED, packet_id=44),
            _event(PacketStatus.RECEIVED,
                   packet_id=44,
                   metadata=PacketTrackingMetadata(PacketType.COMMAND,
                                                   PacketTrafficDirection.FROM,
                                                   src_dst='Source')),
        ])

        row = cast(PacketTrackingRow, model.row_at(0))
        self.assertIsNotNone(row)
        self.assertEqual(model.rowCount(), 1)
        self.assertEqual(row.status, 'Received')
        self.assertEqual(row.packet_type, 'Command')
        self.assertEqual(row.direction, 'From')
        self.assertEqual(row.src_dst, 'Source')

    def test_rolling_history_preserves_packet_and_correlation_lookup(self) -> None:
        """Lookup maps should remain valid after the model trims old rows."""
        model = PacketTrackingTableModel([], max_rows=3)

        model.apply_events([
            _event(PacketStatus.QUEUED, correlation_id=b'old'),
            _event(PacketStatus.QUEUED, correlation_id=b'kept'),
            _event(PacketStatus.QUEUED, correlation_id=b'other'),
            _event(PacketStatus.QUEUED, correlation_id=b'newest'),
        ])
        model.apply_events([
            _event(PacketStatus.SENDING,
                   packet_id=55,
                   correlation_id=b'kept',
                   progress_current=1,
                   progress_total=2),
        ])
        model.apply_events([
            _event(PacketStatus.SENT, packet_id=55, progress_current=2, progress_total=2),
        ])

        rows = [cast(PacketTrackingRow, model.row_at(index)) for index in range(model.rowCount())]
        self.assertEqual(model.rowCount(), 3)
        self.assertEqual([row.packet_id for row in rows], [55, None, None])
        self.assertEqual(rows[0].status, 'Sent')
        self.assertEqual(rows[0].progress, '2/2')


def _event(status: PacketStatus,
           *,
           packet_id: O[int]                   = None,
           metadata: O[PacketTrackingMetadata] = None,
           progress_current: O[int]            = None,
           progress_total: O[int]              = None,
           correlation_id: O[bytes]            = None,
           blocked_by_packet_id: O[int]        = None,
           ) -> PacketTrackingEvent:
    """Create one packet-tracking event for model tests."""
    return PacketTrackingEvent(direction=PacketDirection.TX_TO_RELAY,
                               status=status,
                               timestamp=datetime(2026, 7, 8, 12),
                               packet_id=packet_id,
                               metadata=metadata,
                               progress_current=progress_current,
                               progress_total=progress_total,
                               correlation_id=correlation_id,
                               blocked_by_packet_id=blocked_by_packet_id)


def _column(model: PacketTrackingTableModel, header: str) -> int:
    """Return a column index by display header."""
    for column in range(model.columnCount()):
        if model.headerData(column, Qt.Orientation.Horizontal) == header:
            return column
    raise AssertionError(f'Missing column {header!r}.')


def _status_foreground(model: PacketTrackingTableModel, row: int) -> QColor:
    """Return the foreground color for a status cell."""
    return cast(QColor, model.data(model.index(row, model.status_column), Qt.ItemDataRole.ForegroundRole))


class TestPacketTrackingTable(unittest.TestCase):
    """Exercise real views, selection, painting, and event merges without a complete application shell."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt through view creation and painting."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own each table and flush queued deletion after its last use."""
        self.tables = []
        self.addCleanup(self.cleanup_tables)

    def cleanup_tables(self) -> None:
        """Dispose views and their index widgets deterministically."""
        for table in self.tables:
            table.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def table(self, **kwargs) -> PacketTrackingTable:
        """Create a visible, owned view whose model is accessible through Qt's public API."""
        table = PacketTrackingTable(kwargs.pop('rows', []), **kwargs)
        self.tables.append(table)
        table.resize(1000, 240)
        table.show()
        self.flush()
        return table

    def flush(self) -> None:
        """Process scroll callbacks after Qt has updated the view geometry."""
        self.app.processEvents()
        self.app.processEvents()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_columns_display_fields_and_reject_non_display_header_roles(self) -> None:
        """Optional Nick/Resend columns do not shift metadata into the wrong header."""
        row = mock_packet_rows(41, count=1)[0]
        for nick in (True, False):
            for resend in (True, False):
                with self.subTest(nick=nick, resend=resend):
                    model = PacketTrackingTableModel([row], show_nick=nick, show_resend=resend, src_dst_header='Destination')
                    headers = [model.headerData(i, Qt.Orientation.Horizontal) for i in range(model.columnCount())]
                    values = [model.data(model.index(0, i)) for i in range(model.columnCount())]
                    displayed = dict(zip(headers, values))
                    self.assertEqual(displayed['ID'], '41')
                    self.assertEqual(displayed['Timestamp'], row.timestamp.strftime('%y-%m-%d %H:%M:%S.%f')[:-3])
                    self.assertEqual(displayed['Type'], row.packet_type)
                    self.assertEqual(displayed['Dir'], row.direction)
                    self.assertEqual(displayed['Destination'], row.src_dst)
                    self.assertEqual(displayed['Status'], row.status)
                    self.assertEqual(displayed['Redundancy'], row.progress)
                    self.assertEqual('Nick' in displayed, nick)
                    self.assertEqual('Resend' in displayed, resend)
                    if nick:
                        self.assertEqual(displayed['Nick'], row.nick)
                    if resend:
                        self.assertEqual(displayed['Resend'], '')
                    self.assertIsNone(model.headerData(0, Qt.Orientation.Vertical))
                    self.assertIsNone(model.headerData(0, Qt.Orientation.Horizontal, Qt.ItemDataRole.ToolTipRole))
                    self.assertEqual(model.rowCount(model.index(0, 0)), 0)
                    self.assertEqual(model.columnCount(model.index(0, 0)), 0)
                    self.assertIsNone(model.data(QModelIndex()))
                    self.assertIsNone(model.row_at(-1))
                    self.assertIsNone(model.row_at(1))

    def test_roles_distinguish_shadow_normal_blocking_and_highlighted_rows(self) -> None:
        """Error shadows hide timestamps; a blocker highlight does not change other rows' colors."""
        model = PacketTrackingTableModel([])
        model.apply_events([_event(PacketStatus.MISSED, packet_id=1), _event(PacketStatus.RECEIVED, packet_id=2)])
        self.assertEqual(model.data(model.index(0, 1)), '')
        self.assertEqual(model.data(model.index(0, 2), Qt.ItemDataRole.ForegroundRole), QColor(TEXT_MUTED))
        self.assertEqual(model.data(model.index(1, 2), Qt.ItemDataRole.ForegroundRole), QColor(TEXT_NORMAL))
        self.assertIsNone(model.data(model.index(1, model.status_column), Qt.ItemDataRole.FontRole))
        self.assertIsNone(model.data(model.index(0, 0), Qt.ItemDataRole.ToolTipRole))
        self.assertEqual(model.data(model.index(0, 0), Qt.ItemDataRole.TextAlignmentRole), Qt.AlignmentFlag.AlignCenter)
        self.assertEqual(model.data(model.index(0, 1), Qt.ItemDataRole.TextAlignmentRole),
                         Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        changed = QSignalSpy(model.dataChanged)
        for index, zebra in ((0, ZEBRA_DARK), (1, ZEBRA_LIGHT)):
            model.set_highlighted_row(index)
            self.assertEqual(model.data(model.index(index, 0), Qt.ItemDataRole.BackgroundRole),
                             QColor(mix_color(zebra, TEXT_CAUTION, .5)))
            before = changed.count()
            model.set_highlighted_row(index)
            self.assertEqual(changed.count(), before)
        model.set_highlighted_row(None)
        self.assertEqual(model.data(model.index(0, 0), Qt.ItemDataRole.BackgroundRole), QColor(ZEBRA_DARK))
        self.assertEqual(model.data(model.index(1, 0), Qt.ItemDataRole.BackgroundRole), QColor(ZEBRA_LIGHT))
        old_index = model.index(1, 0)
        model.set_rows([])
        self.assertIsNone(model.data(old_index))
        model.set_accent_color('#123456')

    def test_grouped_errors_display_packet_ranges_and_observation_tooltips(self) -> None:
        """Distinguish numbered error ranges from repeated observations with unknown IDs."""
        timestamp = datetime(2026, 7, 8, 12)
        for packet_id, count, expected_id in ((41, 3, '41–43'), (None, 1000, 'Unknown (1,000)')):
            with self.subTest(packet_id=packet_id):
                rows = [PacketTrackingRow(None if packet_id is None else packet_id + index,
                                          timestamp.replace(microsecond=index), 'Message', status='CORRUPT')
                        for index in range(count)]
                model = PacketTrackingTableModel(rows)
                self.assertEqual(model.rowCount(), 1)
                self.assertEqual(model.data(model.index(0, 0)), expected_id)
                self.assertEqual(model.data(model.index(0, 0), Qt.ItemDataRole.ToolTipRole),
                                 f'{count:,} packet observations\n'
                                 f'First observed: {timestamp.isoformat(sep=" ")}\n'
                                 f'Last observed: {rows[-1].timestamp}')

    def test_data_ignores_valid_index_after_its_row_is_removed(self) -> None:
        """Return no data for an old index whose row disappeared in a model reset."""
        model = PacketTrackingTableModel(mock_packet_rows(1, count=2))
        index = model.index(1, 0)
        self.assertTrue(index.isValid())
        model.set_rows([])
        self.assertTrue(index.isValid())
        self.assertIsNone(model.data(index))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_following_pauses_only_after_more_than_five_rows_and_can_resume(self) -> None:
        """User scrolling controls whether subsequent batches move the viewport."""
        table = self.table(rows=mock_packet_rows(1, count=40))
        bar = table.verticalScrollBar()
        table.activate_auto_scroll()
        self.flush()
        self.assertEqual(bar.value(), bar.maximum())
        for amount, count in ((5, 41), (6, 42)):
            for _ in range(amount):
                bar.triggerAction(QAbstractSlider.SliderAction.SliderSingleStepSub)
            self.flush()
            self.assertEqual(bar.maximum() - bar.value(), amount)
            table.set_live_rows(mock_packet_rows(1, count=count))
            self.flush()
            self.assertEqual(bar.value() == bar.maximum(), amount == 5)
        table.deactivate_auto_scroll()
        table.activate_auto_scroll()
        self.flush()
        self.assertEqual(bar.value(), bar.maximum())
        bar.setValue(0)
        table.activate_auto_scroll()
        table.deactivate_auto_scroll()
        self.flush()
        self.assertEqual(bar.value(), 0)

    def test_resend_selection_and_buttons_capture_each_eligible_packet_once(self) -> None:
        """Selecting or clicking Bob's packet must not send Alice's or Charlie's packet ID."""
        calls = []
        rows = mock_packet_rows(41, count=3)
        rows[1] = replace(rows[1], packet_id=52, status='CORRUPT')
        rows[2] = replace(rows[2], packet_id=63, status='Sent')
        table = self.table(rows=rows, show_resend=True, resend_handler=calls.append)
        model = cast(PacketTrackingTableModel, table.model())
        selected = QSignalSpy(table.selected_resend_packet_ids_changed)
        flags = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
        for index in (2, 1, 0):
            table.selectionModel().select(model.index(index, 0), flags)
        self.assertEqual(table.selected_resend_packet_ids(), [41, 63])
        self.assertGreater(selected.count(), 0)
        self.assertEqual(selected.at(selected.count() - 1)[0], [41, 63])
        for index in (2, 1, 0):
            cell = table.indexWidget(model.index(index, cast(int, model.resend_column)))
            button = cell.findChildren(QPushButton)[0]
            self.assertEqual(button.isEnabled(), index != 1)
            button.click()
        self.assertEqual(calls, [63, 41])
        table.set_rows([replace(rows[0], packet_id=None, status='Queued')])
        table.selectRow(0)
        self.assertEqual(table.selected_resend_packet_ids(), [])
        self.assertEqual(calls, [63, 41])
        unhandled = self.table(rows=[rows[0]], show_resend=True)
        unhandled.findChildren(QPushButton)[0].click()
        self.assertEqual(calls, [63, 41])

    def test_manual_resend_policy_applies_to_visible_and_new_buttons(self) -> None:
        """Disable existing and scrolled-in resends, then restore only eligible rows."""
        calls: list[int] = []

        rows = mock_packet_rows(1, count=40)
        rows[0] = replace(rows[0], status='CORRUPT')
        table = self.table(rows=rows, show_resend=True, resend_handler=calls.append)
        table.set_manual_resends_enabled(False)
        self.assertTrue(table.findChildren(QPushButton))
        self.assertFalse(any(button.isEnabled() for button in table.findChildren(QPushButton)))
        table._resend(2)
        self.assertEqual(calls, [])

        table.verticalScrollBar().setValue(table.verticalScrollBar().maximum())
        self.flush()
        model = cast(PacketTrackingTableModel, table.model())
        cell = table.indexWidget(model.index(39, cast(int, model.resend_column)))
        self.assertIsNotNone(cell)
        button = cast(QPushButton, cell.findChild(QPushButton))
        self.assertFalse(button.isEnabled())
        button.click()
        self.assertEqual(calls, [])
        table.set_manual_resends_enabled(True)
        self.assertTrue(button.isEnabled())
        button.click()
        self.assertEqual(calls, [40])

        table.verticalScrollBar().setValue(0)
        self.flush()
        cell = table.indexWidget(model.index(0, cast(int, model.resend_column)))
        self.assertFalse(cast(QPushButton, cell.findChild(QPushButton)).isEnabled())

    def test_manual_resend_policy_tolerates_absent_cells_and_receive_only_tables(self) -> None:
        """Allow policy changes when Qt has removed a cell or no resend column exists."""
        table = self.table(rows=mock_packet_rows(1, count=1), show_resend=True)
        model = cast(PacketTrackingTableModel, table.model())
        index = model.index(0, cast(int, model.resend_column))
        # Qt accepts None to remove an index widget; PySide's stub omits that overload.
        table.setIndexWidget(index, None)  # type: ignore[arg-type]
        table.set_manual_resends_enabled(False)
        self.assertIsNone(table.indexWidget(index))
        receiver = self.table(rows=mock_packet_rows(1, count=1), show_resend=False)
        receiver.set_manual_resends_enabled(False)
        receiver.set_manual_resends_enabled(True)
        self.assertEqual(receiver.findChildren(QPushButton), [])

    def test_scrolling_replaces_resend_buttons_with_visible_packet_ids(self) -> None:
        """Remove offscreen index widgets and bind new buttons to the newly visible packets."""
        calls: list[int] = []

        table  = self.table(rows=mock_packet_rows(1, count=40), show_resend=True, resend_handler=calls.append)
        model  = cast(PacketTrackingTableModel, table.model())
        column = cast(int, model.resend_column)
        self.assertIsNotNone(table.indexWidget(model.index(0, column)))
        table.verticalScrollBar().setValue(table.verticalScrollBar().maximum())
        self.flush()
        self.assertIsNone(table.indexWidget(model.index(0, column)))
        cell = table.indexWidget(model.index(39, column))
        self.assertIsNotNone(cell)
        cast(QPushButton, cell.findChild(QPushButton)).click()
        self.assertEqual(calls, [40])
        table.verticalScrollBar().setValue(0)
        self.flush()
        self.assertIsNone(table.indexWidget(model.index(39, column)))
        cell = table.indexWidget(model.index(0, column))
        self.assertIsNotNone(cell)
        cast(QPushButton, cell.findChild(QPushButton)).click()
        self.assertEqual(calls, [40, 1])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_blockers_use_correlation_packet_or_unknown_row_keys_and_clear_focus(self) -> None:
        """The first blocking row is highlighted without retaining resend selection."""
        table = self.table(show_resend=True)
        table.apply_events([_event(PacketStatus.RECEIVED, packet_id=40),
                            _event(PacketStatus.MISSED, correlation_id=b'alice'),
                            _event(PacketStatus.CORRUPT, packet_id=52),
                            _event(PacketStatus.CORRUPT)])
        self.assertTrue(table.has_live_events())
        self.assertTrue(table.has_blocking_packet())
        self.assertEqual(table.blocking_packet_keys(), {'correlation:616c696365', 'packet:52',
                                                        'row:PacketStatus.CORRUPT:2026-07-08T12:00:00'})
        self.assertTrue(table.focus_first_blocking_packet())
        self.assertEqual(table.currentIndex().row(), 1)
        self.assertEqual(table.selectionModel().selectedRows(), [])
        table.set_rows([])
        self.assertFalse(table.has_live_events())
        self.assertFalse(table.has_blocking_packet())
        self.assertFalse(table.focus_first_blocking_packet())

    def test_live_restore_preserves_history_and_mock_replacement_is_explicit(self) -> None:
        """Restored history survives empty batches and keeps its packet lookup on later events."""
        table = self.table(rows=mock_packet_rows(1, count=2))
        table.apply_events([])
        self.assertFalse(table.has_live_events())
        table.set_live_rows(mock_packet_rows(41, count=1))
        self.assertTrue(table.has_live_events())
        table.apply_events([_event(PacketStatus.SENT, packet_id=41)])
        self.assertEqual(cast(PacketTrackingTableModel, table.model()).rowCount(), 1)
        table.set_live_rows([])
        self.assertFalse(table.has_live_events())

    def test_trimming_and_merges_keep_distinct_metadata(self) -> None:
        """Correlation-only and packet-only updates cannot modify another retained participant's row."""
        table = self.table(max_rows=3)
        table.set_accent_color('#123456')

        def event(packet_id   : O[int],
                  correlation : O[bytes],
                  name        : str,
                  ) -> PacketTrackingEvent:
            """Create distinct metadata for each physical or queued packet."""
            return replace(_event(PacketStatus.SENT, packet_id=packet_id, correlation_id=correlation),
                           metadata=PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.TO, nick=name))

        table.apply_events([event(1, b'a', 'Alice'), event(2, b'b', 'Bob'), event(None, b'c', 'Charlie')])
        model = cast(PacketTrackingTableModel, table.model())
        model.set_highlighted_row(1)
        table.apply_events([event(3, b'c', 'Charlie'), event(4, b'd', 'Diana')])
        self.assertEqual([cast(PacketTrackingRow, model.row_at(i)).nick for i in range(3)], ['Bob', 'Charlie', 'Diana'])
        self.assertEqual([cast(PacketTrackingRow, model.row_at(i)).packet_id for i in range(3)], [2, 3, 4])
        table.apply_events([event(None, b'b', 'Bob updated'), event(4, None, 'Diana updated')])
        self.assertEqual([cast(PacketTrackingRow, model.row_at(i)).nick for i in range(3)], ['Bob updated', 'Charlie', 'Diana updated'])


if __name__ == '__main__':
    unittest.main()
