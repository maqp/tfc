"""Test packet-page stream routing, resend actions, and history deletion.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from datetime import datetime
from typing import cast
from unittest.mock import call, Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QItemSelectionModel, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QAbstractSlider, QApplication, QLabel, QTabWidget, QWidget

from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.gui.common.packet_tracking.models import PacketTrackingRow
from src.gui.common.packet_tracking.page import PacketHistoryDeletePopover, PacketRangeResendPopover, PacketTrackingPage
from src.gui.common.packet_tracking.table import PacketTrackingTable, PacketTrackingTableModel
from src.gui.common.widgets.buttons import ActionButton

NOW = datetime(2026, 9, 22, 15, 30)


class TestPacketTrackingPage(unittest.TestCase):
    """Exercise real page controls and tables up to the backend callback boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt alive for all page factories and cleanup."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own pages and confirmation popovers in one isolated window."""
        self.owner = QWidget()
        self.owner.resize(1200, 600)
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Delete owned pages and flush deferred confirmation deletion."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def show_page(self, page: PacketTrackingPage) -> PacketTrackingPage:
        """Lay out a page so selection, tab switching, and anchoring use real geometry."""
        page.setParent(self.owner)
        page.resize(1200, 600)
        self.owner.show()
        page.show()
        self.flush_events()
        return page

    def flush_events(self) -> None:
        """Process layout delivery and the page's queued scrolling callbacks."""
        self.app.processEvents()
        self.app.processEvents()

    @staticmethod
    def model(table: PacketTrackingTable) -> PacketTrackingTableModel:
        """Narrow the concrete model installed by the shared packet table."""
        return cast(PacketTrackingTableModel, table.model())

    def rows(self, table: PacketTrackingTable) -> list[PacketTrackingRow]:
        """Read display rows through the table model's public accessor."""
        model = self.model(table)
        return [cast(PacketTrackingRow, model.row_at(i)) for i in range(model.rowCount())]

    @staticmethod
    def tables(page: PacketTrackingPage) -> list[PacketTrackingTable]:
        """Read tables in visible tab order; stacked widgets can reorder QObject children."""
        tabs = page.findChild(QTabWidget)
        if tabs is None:
            return page.findChildren(PacketTrackingTable)
        return [cast(PacketTrackingTable, cast(QWidget, tabs.widget(i)).findChild(PacketTrackingTable))
                for i in range(tabs.count())]

    @staticmethod
    def event(direction : PacketDirection,
              packet_id : int,
              nick      : str,
              status    : PacketStatus = PacketStatus.RECEIVED,
              ) -> PacketTrackingEvent:
        """Use deliberately distinct display identities in each event stream."""
        metadata = PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.FROM, nick, nick.lower())
        return PacketTrackingEvent(direction, status, NOW, packet_id, metadata, 1, 3)

    def button(self, widget: QWidget, text: str) -> ActionButton:
        """Find an action by its user-facing label and verify it exists."""
        buttons = [button for button in widget.findChildren(ActionButton) if button.text() == text]
        self.assertEqual(len(buttons), 1)
        return buttons[0]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_factories_use_program_titles_and_expected_table_columns(self) -> None:
        """Program packet pages open empty with the columns and actions for each stream."""
        for factory, title, headers in (
                (PacketTrackingPage.for_transmitter, 'Transmitter Packets',
                 [['ID', 'Timestamp', 'Type', 'Dir', 'Nick', 'Receiver', 'Status', 'Redundancy', 'Resend']]),
                (PacketTrackingPage.for_relay, 'Relay Packets',
                 [['ID', 'Timestamp', 'Type', 'Dir', 'Receiver', 'Status', 'Redundancy'],
                  ['ID', 'Timestamp', 'Type', 'Dir', 'Sender', 'Status', 'Redundancy']]),
                (PacketTrackingPage.for_receiver, 'Receiver Packets',
                 [['ID', 'Timestamp', 'Type', 'Dir', 'Nick', 'Sender', 'Status', 'Redundancy']])):
            with self.subTest(title=title):
                page = self.show_page(factory())
                label = cast(QLabel, page.findChild(QLabel, 'pageTitle'))
                self.assertEqual(label.text(), title)
                tables = self.tables(page)
                self.assertEqual(len(tables), len(headers))
                for table, expected in zip(tables, headers):
                    model = self.model(table)
                    self.assertEqual(model.rowCount(), 0)
                    self.assertEqual([model.headerData(i, Qt.Orientation.Horizontal) for i in range(model.columnCount())], expected)
                self.assertTrue(self.button(page, 'Configure Data Diode').isEnabled())
                if title == 'Transmitter Packets':
                    self.assertIs(page.clear_histories_button, self.button(page, 'Clear Histories'))
                    self.assertFalse(self.button(page, 'Resend Selected').isEnabled())
                else:
                    self.assertIsNone(page.clear_histories_button)
                if len(tables) == 2:
                    tabs = cast(QTabWidget, page.findChild(QTabWidget))
                    self.assertEqual([tabs.tabText(i) for i in range(tabs.count())], ['From Source', 'To Destination'])

    def test_confirmation_warns_about_all_programs_and_marks_delete_destructive(self) -> None:
        """The confirmation must explain the loss of resend history and distinguish the destructive action."""
        surface = PacketHistoryDeletePopover(self.owner)
        self.assertEqual(surface.windowTitle(), 'Delete Packet History')
        self.assertEqual(surface.objectName(), 'packetHistoryDeletePopover')
        self.assertGreaterEqual(surface.minimumWidth(), 390)
        label = cast(QLabel, surface.findChild(QLabel, 'pageSubtitle'))
        self.assertEqual(label.text(), 'Clear packet history and cached transfer data on all programs? '
                                      'Press "Delete" when your transfers have finished.')
        self.assertTrue(label.wordWrap())
        self.assertEqual(self.button(surface, 'Cancel').property('role'), 'neutralAction')
        self.assertEqual(self.button(surface, 'Delete').property('role'), 'danger')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_header_actions_emit_once_without_initialization_actions(self) -> None:
        """Configure Data Diode and Close each reach only their own page signal."""
        page = self.show_page(PacketTrackingPage.for_receiver())
        close = QSignalSpy(page.close_requested)
        details = QSignalSpy(page.configure_diode_requested)
        self.assertEqual(close.count(), 0)
        self.assertEqual(details.count(), 0)
        QTest.mouseClick(self.button(page, 'Configure Data Diode'), Qt.MouseButton.LeftButton)
        self.assertEqual(details.count(), 1)
        self.assertEqual(close.count(), 0)
        QTest.mouseClick(self.button(page, 'Close'), Qt.MouseButton.LeftButton)
        self.assertEqual(close.count(), 1)
        self.assertEqual(details.count(), 1)

    def test_clear_confirmation_cancel_toggle_and_resize_do_not_delete_history(self) -> None:
        """Opening, repositioning, toggling closed, and canceling must never request deletion."""
        page = self.show_page(PacketTrackingPage.for_transmitter())
        cleared = QSignalSpy(page.clear_histories_requested)
        QTest.mouseClick(cast(ActionButton, page.clear_histories_button), Qt.MouseButton.LeftButton)
        surface = cast(PacketHistoryDeletePopover, page.findChild(PacketHistoryDeletePopover))
        self.assertTrue(surface.isVisible())
        page.resize(1300, 650)
        self.flush_events()
        self.assertTrue(page.rect().contains(surface.geometry()))
        page.toggle_clear_histories_confirmation()
        self.assertFalse(surface.isVisible())
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        page.toggle_clear_histories_confirmation()
        surface = cast(PacketHistoryDeletePopover, page.findChild(PacketHistoryDeletePopover))
        QTest.mouseClick(self.button(surface, 'Cancel'), Qt.MouseButton.LeftButton)
        self.assertEqual(cleared.count(), 0)
        receiver = self.show_page(PacketTrackingPage.for_receiver())
        receiver.toggle_clear_histories_confirmation()
        self.assertIsNone(receiver.findChild(PacketHistoryDeletePopover))

    def test_auto_scroll_follows_each_tab_and_can_be_deactivated(self) -> None:
        """Page-level following affects both Relay tables and resumes the selected tab at its newest row."""
        page = self.show_page(PacketTrackingPage.for_relay())
        for direction in (PacketDirection.RELAY_FROM_SOURCE, PacketDirection.RELAY_TO_DESTINATION):
            page.apply_events([self.event(direction, packet_id, 'Alice') for packet_id in range(1, 41)])
        tables = self.tables(page)
        tabs = cast(QTabWidget, page.findChild(QTabWidget))
        page.activate_auto_scroll()
        self.flush_events()
        first = tables[0].verticalScrollBar()
        first.triggerAction(QAbstractSlider.SliderAction.SliderSingleStepSub)
        self.flush_events()
        self.assertLess(first.value(), first.maximum())
        tabs.setCurrentIndex(1)
        self.flush_events()
        self.assertEqual(tables[1].verticalScrollBar().value(), tables[1].verticalScrollBar().maximum())
        tabs.setCurrentIndex(0)
        self.flush_events()
        self.assertEqual(first.value(), first.maximum())
        page.deactivate_auto_scroll()
        first.triggerAction(QAbstractSlider.SliderAction.SliderSingleStepSub)
        self.flush_events()
        paused_value = first.value()
        tabs.setCurrentIndex(1)
        tabs.setCurrentIndex(0)
        self.flush_events()
        self.assertEqual(first.value(), paused_value)
        # QTabWidget emits -1 after its last tab is removed; this must not index another table.
        tabs.removeTab(1)
        tabs.removeTab(0)
        self.flush_events()
        self.assertEqual(first.value(), paused_value)

    def test_resend_range_validates_order_and_six_digit_endpoints(self) -> None:
        """Accept inclusive positive ranges while rejecting malformed or overflowing input."""
        resend  = Mock()
        surface = PacketRangeResendPopover(self.owner, resend)
        ok      = self.button(surface, 'OK')
        message = surface.findChildren(QLabel)[-1]
        self.assertFalse(ok.isEnabled())
        self.assertEqual(surface.lowest_packet_number.maxLength(), 7)
        self.assertEqual(surface.highest_packet_number.maxLength(), 7)
        self.assertEqual(message.text(), 'Enter the first and last packet numbers, inclusive.')

        for lowest, highest, expected in (
                ('', '2', None),
                ('1', '', None),
                ('abc', '2', None),
                ('1', 'abc', None),
                ('١', '2', None),
                ('1', '２', None),
                ('0', '2', None),
                ('2', '1', None),
                ('1', str(2 ** 64), None),
                (str(2 ** 64), str(2 ** 64), None),
                ('1', '1', (1, 1)),
                ('2', '42', (2, 42)),
                ('1', '999999', (1, 999999))):
            with self.subTest(lowest=lowest, highest=highest):
                # setText bypasses the keystroke validator to exercise the submission boundary.
                surface.lowest_packet_number.setText(lowest)
                surface.highest_packet_number.setText(highest)
                self.assertEqual(surface._packet_range(), expected)
                self.assertEqual(ok.isEnabled(), expected is not None)
                if expected is None:
                    self.assertEqual(message.text(),
                                     'Enter packet numbers from 1 to 999999, with the lowest number first.')
                    surface._resend_range()
                else:
                    first, last = expected
                    count       = last - first + 1
                    unit        = 'packet' if count == 1 else 'packets'
                    self.assertEqual(message.text(), f'Resend {count} {unit}: {first}–{last} (inclusive).')
        resend.assert_not_called()

    def test_resend_range_submits_from_ok_or_either_endpoint(self) -> None:
        """Submit exactly the entered inclusive endpoints through each explicit action."""
        for action in ('OK', 'lowest', 'highest'):
            with self.subTest(action=action):
                resend = Mock()
                page   = self.show_page(PacketTrackingPage.for_transmitter(resend_range_handler=resend))
                QTest.mouseClick(self.button(page, 'Resend Range'), Qt.MouseButton.LeftButton)
                surface  = cast(PacketRangeResendPopover, page.findChild(PacketRangeResendPopover))
                accepted = QSignalSpy(surface.accepted)
                surface.lowest_packet_number.setText('41')
                surface.highest_packet_number.setText('52')
                if action == 'OK':
                    QTest.mouseClick(self.button(surface, 'OK'), Qt.MouseButton.LeftButton)
                else:
                    field = surface.lowest_packet_number if action == 'lowest' else surface.highest_packet_number
                    QTest.keyClick(field, Qt.Key.Key_Return)
                resend.assert_called_once_with(41, 52)
                self.assertEqual(accepted.count(), 1)
                self.assertFalse(surface.isVisible())

    def test_resend_range_toggle_cancel_and_page_close_do_not_submit(self) -> None:
        """Keep the range popover anchored and dismiss it without requesting resends."""
        resend = Mock()
        page   = self.show_page(PacketTrackingPage.for_transmitter(resend_range_handler=resend))
        for action in ('toggle', 'Cancel', 'deactivate'):
            with self.subTest(action=action):
                page.toggle_resend_range()
                surface = cast(PacketRangeResendPopover, page.findChild(PacketRangeResendPopover))
                self.assertTrue(surface.isVisible())
                page.resize(page.width() + 20, page.height() + 20)
                self.flush_events()
                self.assertTrue(page.rect().contains(surface.geometry()))
                if action == 'toggle':
                    page.toggle_resend_range()
                elif action == 'Cancel':
                    QTest.mouseClick(self.button(surface, 'Cancel'), Qt.MouseButton.LeftButton)
                else:
                    page.deactivate_auto_scroll()
                self.assertFalse(surface.isVisible())
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        resend.assert_not_called()

    def test_resend_range_without_handler_stays_unavailable(self) -> None:
        """Leave range resend disabled when the page has no backend callback."""
        page = self.show_page(PacketTrackingPage.for_transmitter())
        self.assertFalse(self.button(page, 'Resend Range').isEnabled())
        page.toggle_resend_range()
        self.assertIsNone(page.findChild(PacketRangeResendPopover))

    def test_manual_resends_pause_and_resume_without_losing_selection(self) -> None:
        """Block selected and range resends during traffic masking, then restore both."""
        resend       = Mock()
        resend_range = Mock()

        page  = self.show_page(PacketTrackingPage.for_transmitter(resend, resend_range_handler=resend_range))
        table = self.tables(page)[0]
        page.apply_events([self.event(PacketDirection.TX_TO_RELAY, 41, 'Alice', PacketStatus.SENT)])
        table.selectRow(0)
        bulk = self.button(page, 'Resend Selected')
        range_button = self.button(page, 'Resend Range')
        self.assertTrue(bulk.isEnabled())
        page.toggle_resend_range()
        surface = cast(PacketRangeResendPopover, page.findChild(PacketRangeResendPopover))
        self.assertTrue(surface.isVisible())

        page.set_manual_resends_enabled(False)
        page.set_manual_resends_enabled(False)
        self.assertFalse(bulk.isEnabled())
        self.assertFalse(range_button.isEnabled())
        self.assertFalse(surface.isVisible())
        page._resend_selected_packets()
        page.toggle_resend_range()
        resend.assert_not_called()
        resend_range.assert_not_called()
        self.assertEqual(table.selected_resend_packet_ids(), [41])

        page.set_manual_resends_enabled(True)
        self.assertTrue(bulk.isEnabled())
        self.assertTrue(range_button.isEnabled())
        QTest.mouseClick(bulk, Qt.MouseButton.LeftButton)
        resend.assert_called_once_with(41)
        page.toggle_resend_range()
        self.assertTrue(page._resend_range_popover.is_open_for(range_button))

    def test_manual_resend_policy_preserves_unavailable_actions(self) -> None:
        """Keep range resend unavailable without a handler and support receive-only pages."""
        transmitter = self.show_page(PacketTrackingPage.for_transmitter())
        receiver    = self.show_page(PacketTrackingPage.for_receiver())
        for page in (transmitter, receiver):
            with self.subTest(page=page):
                page.set_manual_resends_enabled(False)
                page.set_manual_resends_enabled(True)
                page.set_manual_resends_enabled(True)
        self.assertFalse(self.button(transmitter, 'Resend Range').isEnabled())
        self.assertIsNone(receiver.findChild(PacketRangeResendPopover))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_event_batch_routes_same_packet_id_to_its_own_stream_only(self) -> None:
        """Equal IDs in different Relay directions must retain different contacts and states."""
        page = self.show_page(PacketTrackingPage.for_relay())
        source, destination = self.tables(page)
        page.apply_events([])
        self.assertFalse(page.has_live_events())
        page.apply_events([self.event(PacketDirection.TX_TO_RELAY, 41, 'Charlie')])
        self.assertFalse(page.has_live_events())
        page.apply_events([self.event(PacketDirection.RELAY_FROM_SOURCE, 41, 'Alice'),
                           self.event(PacketDirection.RELAY_TO_DESTINATION, 41, 'Bob', PacketStatus.SENDING)])
        self.assertEqual([(row.packet_id, row.nick, row.status) for row in self.rows(source)], [(41, 'Alice', 'Received')])
        self.assertEqual([(row.packet_id, row.nick, row.status) for row in self.rows(destination)], [(41, 'Bob', 'Sending')])
        self.assertTrue(page.has_live_events())
        page.set_accent_color('#123456')
        model = self.model(destination)
        self.assertEqual(model.data(model.index(0, model.status_column), Qt.ItemDataRole.ForegroundRole), QColor('#123456'))
        page.apply_events([self.event(PacketDirection.RELAY_FROM_SOURCE, 41, 'Alice', PacketStatus.SENDING)])
        model = self.model(source)
        self.assertEqual(model.data(model.index(0, model.status_column), Qt.ItemDataRole.ForegroundRole), QColor('#123456'))

    def test_only_explicit_delete_requests_history_clear_once(self) -> None:
        """The destructive callback must not run on open, cancel, or construction."""
        page = self.show_page(PacketTrackingPage.for_transmitter())
        cleared = QSignalSpy(page.clear_histories_requested)
        self.assertEqual(cleared.count(), 0)
        page.toggle_clear_histories_confirmation()
        surface = cast(PacketHistoryDeletePopover, page.findChild(PacketHistoryDeletePopover))
        QTest.mouseClick(self.button(surface, 'Delete'), Qt.MouseButton.LeftButton)
        self.assertEqual(cleared.count(), 1)
        self.assertFalse(surface.isVisible())

    def test_clear_handler_routes_to_authentication_boundary_without_automatic_confirmation(self) -> None:
        """A supplied shell handler runs once and decides when authentication/confirmation may proceed."""
        handler = Mock()
        page = self.show_page(PacketTrackingPage.for_transmitter(clear_histories_handler=handler))
        handler.assert_not_called()
        QTest.mouseClick(cast(ActionButton, page.clear_histories_button), Qt.MouseButton.LeftButton)
        handler.assert_called_once_with()
        self.assertIsNone(page.findChild(PacketHistoryDeletePopover))

    def test_bulk_resend_sends_selected_numbered_packets_once_and_skips_errors(self) -> None:
        """Selecting Bob and Alice must resend exactly their IDs without resending a missed packet."""
        resend = Mock()
        page = self.show_page(PacketTrackingPage.for_transmitter(resend_handler=resend))
        resend.assert_not_called()
        table = self.tables(page)[0]
        page.apply_events([self.event(PacketDirection.TX_TO_RELAY, 41, 'Alice', PacketStatus.SENT),
                           self.event(PacketDirection.TX_TO_RELAY, 42, 'Bob', PacketStatus.SENT),
                           self.event(PacketDirection.TX_TO_RELAY, 43, 'Charlie', PacketStatus.MISSED)])
        bulk = self.button(page, 'Resend Selected')
        self.assertFalse(bulk.isEnabled())
        model = self.model(table)
        selection = table.selectionModel()
        flags = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
        for row_index in (1, 0, 2):
            selection.select(model.index(row_index, 0), flags)
        self.assertTrue(bulk.isEnabled())
        QTest.mouseClick(bulk, Qt.MouseButton.LeftButton)
        self.assertEqual(resend.call_args_list, [call(41), call(42)])
        page.clear_history()
        self.assertEqual(model.rowCount(), 0)
        self.assertFalse(bulk.isEnabled())
        QTest.mouseClick(bulk, Qt.MouseButton.LeftButton)
        self.assertEqual(resend.call_count, 2)
        self.assertFalse(page.has_live_events())

    def test_resend_without_handler_is_safe_and_receiver_history_can_be_cleared(self) -> None:
        """Resend without a backend callback leaves history intact."""
        page = self.show_page(PacketTrackingPage.for_transmitter())
        table = self.tables(page)[0]
        page.apply_events([self.event(PacketDirection.TX_TO_RELAY, 41, 'Alice', PacketStatus.SENT)])
        table.selectRow(0)
        self.assertTrue(self.button(page, 'Resend Selected').isEnabled())
        QTest.mouseClick(self.button(page, 'Resend Selected'), Qt.MouseButton.LeftButton)
        self.assertEqual([(row.packet_id, row.status) for row in self.rows(table)], [(41, 'Sent')])
        receiver = self.show_page(PacketTrackingPage.for_receiver())
        receiver.apply_events([self.event(PacketDirection.RECEIVER_FROM_RELAY, 42, 'Bob')])
        receiver.clear_history()
        self.assertEqual(self.model(self.tables(receiver)[0]).rowCount(), 0)

    def test_persisted_rows_are_loaded_for_exact_namespace_and_direction(self) -> None:
        """Restore only the saved direction and leave the other table empty."""
        page = self.show_page(PacketTrackingPage.for_relay())
        source, destination = self.tables(page)
        stored = PacketTrackingRow(41, NOW, 'Message', 'From', 'Bob', 'bob', status='Received')
        with patch('src.gui.common.packet_tracking.page.load_persisted_packet_tracking_rows', side_effect=[[], [stored]]) as load:
            page.load_persisted_rows('bob-profile')
        self.assertEqual(load.call_args_list, [call('bob-profile', PacketDirection.RELAY_FROM_SOURCE, buffer_key=None),
                                              call('bob-profile', PacketDirection.RELAY_TO_DESTINATION, buffer_key=None)])
        self.assertFalse(source.has_live_events())
        self.assertEqual(self.rows(source), [])
        self.assertTrue(destination.has_live_events())
        self.assertEqual([(row.packet_id, row.nick) for row in self.rows(destination)], [(41, 'Bob')])

    def test_blocker_focus_selects_tab_with_live_missed_packet(self) -> None:
        """Focus the missed destination packet when the source stream has no blocker."""
        page = self.show_page(PacketTrackingPage.for_relay())
        self.assertFalse(page.has_blocking_packets())
        self.assertEqual(page.blocking_packet_keys(), set())
        self.assertFalse(page.focus_first_blocking_packet())
        page.apply_events([self.event(PacketDirection.RELAY_FROM_SOURCE, 41, 'Alice'),
                           self.event(PacketDirection.RELAY_TO_DESTINATION, 42, 'Bob', PacketStatus.MISSED)])
        self.assertTrue(page.has_blocking_packets())
        self.assertEqual(page.blocking_packet_keys(), {'packet:42'})
        self.assertTrue(page.focus_first_blocking_packet())
        tabs = cast(QTabWidget, page.findChild(QTabWidget))
        self.assertEqual(tabs.currentIndex(), 1)
        destination = self.tables(page)[1]
        self.assertEqual(destination.currentIndex().row(), 0)
        receiver = self.show_page(PacketTrackingPage.for_receiver())
        receiver.apply_events([self.event(PacketDirection.RECEIVER_FROM_RELAY, 43, 'Charlie', PacketStatus.CORRUPT)])
        self.assertTrue(receiver.focus_first_blocking_packet())
        self.assertEqual(receiver.blocking_packet_keys(), {'packet:43'})


if __name__ == '__main__':
    unittest.main()
