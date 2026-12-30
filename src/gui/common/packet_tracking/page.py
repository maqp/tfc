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
from dataclasses import dataclass
from typing import Optional as O, TypeAlias

from PySide6.QtCore import QRegularExpression, Signal
from PySide6.QtGui import QRegularExpressionValidator, QResizeEvent
from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLabel, QLineEdit, QTabWidget, QVBoxLayout, QWidget

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.packet_tracking import PacketDirection, PacketTrackingEvent
from src.gui.common.packet_tracking.persistence import load_persisted_packet_tracking_rows
from src.gui.common.packet_tracking.table import PacketTrackingTable
from src.gui.common.theme.colors import ACCENT, BG_DIALOG_INPUT, TEXT_DISABLED, TEXT_NORMAL
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle
from src.gui.common.widgets.chrome import Page
from src.gui.common.widgets.popover import PopoverBase


TRANSMITTER_PACKETS_TITLE = 'Transmitter Packets'
RELAY_PACKETS_TITLE       = 'Relay Packets'
RECEIVER_PACKETS_TITLE    = 'Receiver Packets'

PacketResendHandler      : TypeAlias = Callable[[int],      None]
PacketRangeResendHandler : TypeAlias = Callable[[int, int], None]
ClearHistoriesHandler    : TypeAlias = Callable[[],         None]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘


class PacketRangeResendPopover(PopoverBase):
    """Request an inclusive range of Source-to-Relay packet numbers."""

    def __init__(self,
                 parent         : QWidget,
                 resend_handler : PacketRangeResendHandler,
                 ) -> None:
        """Create bounded packet-number fields and explicit OK/Cancel actions."""
        super().__init__(parent, title='Resend Range', object_name='packetRangeResendPopover')
        self._resend_handler = resend_handler
        self.setMinimumWidth(390)
        self.setStyleSheet(f'''
            QWidget#packetRangeResendPopover {{
                background: transparent;
            }}
            QWidget#packetRangeResendPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#packetRangeResendPopover QLineEdit {{
                background: {BG_DIALOG_INPUT};
                color: {TEXT_NORMAL};
                border: 0;
                border-radius: 4px;
                padding: 6px;
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 18, 20, 18)
        layout.setSpacing(12)
        title = QLabel('Resend Range')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        self.lowest_packet_number  = QLineEdit()
        self.highest_packet_number = QLineEdit()
        self.lowest_packet_number.setObjectName('lowestPacketNumber')
        self.highest_packet_number.setObjectName('highestPacketNumber')
        for field in (self.lowest_packet_number, self.highest_packet_number):
            # Keep an overflow character so clipping cannot produce a valid six-digit bound.
            field.setMaxLength(7)
            field.setValidator(QRegularExpressionValidator(QRegularExpression('[0-9]{1,7}'), field))
            field.textChanged.connect(self._validate_range)
            field.returnPressed.connect(self._resend_range)

        form = QFormLayout()
        form.addRow('Lowest Packet No.', self.lowest_packet_number)
        form.addRow('Highest Packet No.', self.highest_packet_number)
        layout.addLayout(form)

        self._range_error = QLabel('Enter the first and last packet numbers, inclusive.')
        self._range_error.setWordWrap(True)
        layout.addWidget(self._range_error)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = ActionButton('Cancel')
        cancel.clicked.connect(self.reject)
        buttons.addWidget(cancel)
        self._ok_button = ActionButton('OK')
        self._ok_button.setEnabled(False)
        self._ok_button.clicked.connect(self._resend_range)
        buttons.addWidget(self._ok_button)
        layout.addLayout(buttons)

    def _packet_range(self) -> O[tuple[int, int]]:
        """Return positive, ordered packet numbers up to 999999."""
        lowest  = self.lowest_packet_number.text()
        highest = self.highest_packet_number.text()
        if len(lowest) > 6 or len(highest) > 6:
            return None
        if not (lowest.isascii() and lowest.isdecimal() and highest.isascii() and highest.isdecimal()):
            return None
        first = int(lowest)
        last  = int(highest)
        return (first, last) if 1 <= first <= last <= 999_999 else None

    def _validate_range(self) -> None:
        """Enable OK only for a positive, ordered packet-number range."""
        packet_range = self._packet_range()
        self._ok_button.setEnabled(packet_range is not None)
        if packet_range is None:
            self._range_error.setText('Enter packet numbers from 1 to 999999, with the lowest number first.')
            return

        first, last = packet_range
        count       = last - first + 1
        unit        = 'packet' if count == 1 else 'packets'
        self._range_error.setText(f'Resend {count} {unit}: {first}–{last} (inclusive).')

    def _resend_range(self) -> None:
        """Submit a valid range through the Transmitter callback."""
        packet_range = self._packet_range()
        if packet_range is None:
            return
        self._resend_handler(*packet_range)
        self.accept()


class PacketHistoryDeletePopover(PopoverBase):
    """Ask the user to confirm clearing packet history from every TFC program."""

    def __init__(self, parent: QWidget) -> None:
        """Create the packet-history deletion confirmation."""
        super().__init__(parent,
                         title       = 'Delete Packet History',
                         object_name = 'packetHistoryDeletePopover',
                         arrow_tip_x = 0)
        self.setMinimumWidth(390)
        self.setStyleSheet(f'''
            QWidget#packetHistoryDeletePopover,
            QWidget#packetHistoryDeletePopover QWidget[role="deletePopoverActions"] {{
                background: transparent;
            }}
            QWidget#packetHistoryDeletePopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#packetHistoryDeletePopover QLabel#pageSubtitle {{
                color: {TEXT_DISABLED};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 18, 20, 18)
        layout.setSpacing(12)

        title_label = QLabel('Delete Packet History')
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)

        message_label = QLabel(
            'Clear packet history and cached transfer data on all programs? '
            'Press "Delete" when your transfers have finished.')
        message_label.setObjectName('pageSubtitle')
        message_label.setWordWrap(True)
        layout.addWidget(message_label)

        buttons = QWidget()
        buttons.setProperty('role', 'deletePopoverActions')
        button_layout = QHBoxLayout(buttons)
        button_layout.setContentsMargins(0, 0, 0, 0)
        button_layout.setSpacing(8)
        button_layout.addStretch(1)

        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.close)
        button_layout.addWidget(cancel_button)

        delete_button = ActionButton('Delete', ButtonStyle.DESTRUCTIVE)
        delete_button.clicked.connect(self.accept)
        button_layout.addWidget(delete_button)
        layout.addWidget(buttons)


@dataclass(frozen=True, slots=True)
class PacketTrackingView:
    """Display and event-stream configuration for one packet table."""

    label           : str
    show_resend     : bool
    show_nick       : bool
    src_dst_header  : str
    event_direction : PacketDirection


class PacketTrackingPage(Page):
    """Shared whole-window packet tracking page."""

    close_requested = Signal()
    configure_diode_requested = Signal()
    clear_histories_requested = Signal()

    def __init__(self,
                 title                   : str,
                 views                   : list[PacketTrackingView],
                 *,
                 resend_handler          : O[PacketResendHandler]      = None,
                 clear_histories_handler : O[ClearHistoriesHandler]    = None,
                 resend_range_handler    : O[PacketRangeResendHandler] = None,
                 ) -> None:
        """Create a packet tracking page."""
        super().__init__()
        self._tables                  : list[PacketTrackingTable]   = []
        self._views                   : list[PacketTrackingView]    = views
        self._tab_widget              : O[QTabWidget]               = None
        self._resend_handler          : O[PacketResendHandler]      = resend_handler
        self._resend_selected_button  : O[ActionButton]             = None
        self._clear_histories_button  : O[ActionButton]             = None
        self._clear_histories_popover : AnchoredPopoverHandle       = AnchoredPopoverHandle(self)
        self._resend_range_handler    : O[PacketRangeResendHandler] = resend_range_handler
        self._resend_range_button     : O[ActionButton]             = None
        self._resend_range_popover    : AnchoredPopoverHandle       = AnchoredPopoverHandle(self)

        self._manual_resends_enabled = True

        header = self._create_header(title, views, clear_histories_handler)

        self._page_layout.addWidget(header)
        self._build_body(views, resend_handler)

    def _create_header(self,
                       title                   : str,
                       views                   : list[PacketTrackingView],
                       clear_histories_handler : O[ClearHistoriesHandler],
                       ) -> QWidget:
        """Create the page title and available packet actions."""

        header = QWidget()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(10)

        title_label = QLabel(title)
        title_label.setObjectName('pageTitle')
        header_layout.addWidget(title_label)
        header_layout.addStretch(1)

        configure_button = ActionButton('Configure Data Diode')
        configure_button.clicked.connect(self.configure_diode_requested.emit)
        header_layout.addWidget(configure_button)

        if any(view.show_resend for view in views):
            resend_button = ActionButton('Resend Selected')
            resend_button.setEnabled(False)
            resend_button.clicked.connect(self._resend_selected_packets)
            self._resend_selected_button = resend_button
            header_layout.addWidget(resend_button)

            range_button = ActionButton('Resend Range')
            range_button.setEnabled(self._resend_range_handler is not None)
            range_button.clicked.connect(self.toggle_resend_range)
            self._resend_range_button = range_button
            header_layout.addWidget(range_button)

            clear_histories_button = ActionButton('Clear Histories')
            clear_histories_button.clicked.connect(
                clear_histories_handler or self.toggle_clear_histories_confirmation)
            self._clear_histories_button = clear_histories_button
            header_layout.addWidget(clear_histories_button)

        close_button = ActionButton('Close')
        close_button.clicked.connect(self.close_requested.emit)
        header_layout.addWidget(close_button)
        return header

    @classmethod
    def for_transmitter(cls,
                        resend_handler          : O[PacketResendHandler]      = None,
                        clear_histories_handler : O[ClearHistoriesHandler]    = None,
                        *,
                        resend_range_handler    : O[PacketRangeResendHandler] = None,
                        ) -> 'PacketTrackingPage':
        """Return the Transmitter packet tracking page."""
        outgoing_view = PacketTrackingView(
            label           = 'Outgoing',
            show_resend     = True,
            show_nick       = True,
            src_dst_header  = 'Receiver',
            event_direction = PacketDirection.TX_TO_RELAY)

        return cls(TRANSMITTER_PACKETS_TITLE,
                   [outgoing_view],
                   resend_handler          = resend_handler,
                   clear_histories_handler = clear_histories_handler,
                   resend_range_handler    = resend_range_handler)

    @classmethod
    def for_relay(cls) -> 'PacketTrackingPage':
        """Return the Relay packet tracking page."""
        source_view = PacketTrackingView(
            label           = 'From Source',
            show_resend     = False,
            show_nick       = False,
            src_dst_header  = 'Receiver',
            event_direction = PacketDirection.RELAY_FROM_SOURCE)
        destination_view = PacketTrackingView(
            label           = 'To Destination',
            show_resend     = False,
            show_nick       = False,
            src_dst_header  = 'Sender',
            event_direction = PacketDirection.RELAY_TO_DESTINATION)
        return cls(RELAY_PACKETS_TITLE, [source_view, destination_view])

    @classmethod
    def for_receiver(cls) -> 'PacketTrackingPage':
        """Return the Receiver packet tracking page."""
        incoming_view = PacketTrackingView(
            label           = 'Incoming',
            show_resend     = False,
            show_nick       = True,
            src_dst_header  = 'Sender',
            event_direction = PacketDirection.RECEIVER_FROM_RELAY)
        return cls(RECEIVER_PACKETS_TITLE, [incoming_view])

    @property
    def clear_histories_button(self) -> O[ActionButton]:
        """Return the packet-history clear button when this page provides one."""
        return self._clear_histories_button

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def clear_history(self) -> None:
        """Clear all visible packet rows."""
        for table in self._tables:
            table.set_live_rows([])
        self._sync_resend_selected_button()

    def toggle_clear_histories_confirmation(self) -> None:
        """Toggle the packet-history deletion confirmation popover."""
        if self._clear_histories_button is None:
            return
        popover = self._clear_histories_popover.toggle(lambda: PacketHistoryDeletePopover(self),
                                                       self._clear_histories_button)
        if isinstance(popover, PacketHistoryDeletePopover):
            popover.accepted.connect(self.clear_histories_requested.emit)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the packet-history confirmation anchored while the page resizes."""
        super().resizeEvent(event)
        self._clear_histories_popover.position()
        self._resend_range_popover.position()

    def toggle_resend_range(self) -> None:
        """Open or close the Transmitter-only range resend popover."""
        handler = self._resend_range_handler
        if not self._manual_resends_enabled or handler is None or self._resend_range_button is None:
            return
        if self._resend_range_popover.is_open_for(self._resend_range_button):
            self._resend_range_popover.close()
            return
        self._resend_range_popover.open(PacketRangeResendPopover(self, handler), self._resend_range_button)

    def set_accent_color(self, accent_color: str = ACCENT) -> None:
        """Apply the active accent color to child tables."""
        for table in self._tables:
            table.set_accent_color(accent_color)

    def activate_auto_scroll(self) -> None:
        """Start every packet view at its newest row and follow new packets."""
        for table in self._tables:
            table.activate_auto_scroll()

    def deactivate_auto_scroll(self) -> None:
        """Stop following packets while this page is closed."""
        for table in self._tables:
            table.deactivate_auto_scroll()
        self._resend_range_popover.close()

    def set_manual_resends_enabled(self, enabled: bool) -> None:
        """Disable manual resend controls while Transmitter traffic masking is active."""
        if self._manual_resends_enabled == enabled:
            return
        self._manual_resends_enabled = enabled
        for table in self._tables:
            table.set_manual_resends_enabled(enabled)
        self._sync_resend_selected_button()
        if self._resend_range_button is not None:
            self._resend_range_button.setEnabled(enabled and self._resend_range_handler is not None)
        if not enabled:
            self._resend_range_popover.close()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_events(self, events: list[PacketTrackingEvent]) -> None:
        """Apply packet-tracking events to their matching page tables."""
        if not events:
            return

        for view, table in zip(self._views, self._tables):
            view_events = [event for event in events if event.direction is view.event_direction]
            if view_events:
                table.apply_events(view_events)

    def load_persisted_rows(self,
                            namespace  : str,
                            buffer_key : O[BufferKey] = None,
                            ) -> None:
        """Restore packet history for each direction with saved rows."""
        for view, table in zip(self._views, self._tables):
            rows = load_persisted_packet_tracking_rows(namespace, view.event_direction, buffer_key=buffer_key)
            if rows:
                table.set_live_rows(rows)

    def has_blocking_packets(self) -> bool:
        """Return True when any table contains a blocking missing/corrupt packet."""
        return bool(self.blocking_packet_keys())

    def blocking_packet_keys(self) -> set[str]:
        """Return keys for live packets that currently block later processing."""
        keys: set[str] = set()
        for table in self._tables:
            if table.has_live_events():
                keys.update(table.blocking_packet_keys())
        return keys

    def has_live_events(self) -> bool:
        """Return True if any table has received events or restored history."""
        return any(table.has_live_events() for table in self._tables)

    def focus_first_blocking_packet(self) -> bool:
        """Switch to, scroll to, and highlight the first blocking packet."""
        for table_index, table in enumerate(self._tables):
            if not table.has_live_events() or not table.has_blocking_packet():
                continue

            if self._tab_widget is not None:
                self._tab_widget.setCurrentIndex(table_index)
            return table.focus_first_blocking_packet()

        return False

    def _selected_resend_packet_ids(self) -> list[int]:
        """Return selected resendable packet IDs from all page tables."""
        packet_ids: list[int] = []
        for table in self._tables:
            packet_ids.extend(table.selected_resend_packet_ids())
        return packet_ids

    def _sync_resend_selected_button(self) -> None:
        """Enable the bulk resend button only when resendable packets are selected."""
        if self._resend_selected_button is None:
            return
        self._resend_selected_button.setEnabled(self._manual_resends_enabled and bool(self._selected_resend_packet_ids()))

    def _resend_selected_packets(self) -> None:
        """Call the resend handler for every selected resendable packet."""
        resend_handler = self._resend_handler
        if not self._manual_resends_enabled or resend_handler is None:
            return

        for packet_id in self._selected_resend_packet_ids():
            resend_handler(packet_id)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_body(self,
                    views          : list[PacketTrackingView],
                    resend_handler : O[PacketResendHandler],
                    ) -> None:
        """Build the page body with optional tabs."""
        if len(views) == 1:
            table = self._new_table(views[0], resend_handler)
            self._page_layout.addWidget(table, stretch=1)
            return

        tabs = QTabWidget()
        self._tab_widget = tabs
        for view in views:
            tab = QWidget()
            tab_layout = QVBoxLayout(tab)
            tab_layout.setContentsMargins(0, 12, 0, 0)
            tab_layout.setSpacing(0)
            table = self._new_table(view, resend_handler)
            tab_layout.addWidget(table)
            tabs.addTab(tab, view.label)

        tabs.currentChanged.connect(self._scroll_selected_table_to_bottom)

        self._page_layout.addWidget(tabs, stretch=1)

    def _scroll_selected_table_to_bottom(self, table_index: int) -> None:
        """Keep a followed Relay tab positioned at its newest packet."""
        if 0 <= table_index < len(self._tables):
            self._tables[table_index].scroll_to_bottom_if_following()

    def _new_table(self,
                   view           : PacketTrackingView,
                   resend_handler : O[PacketResendHandler],
                   ) -> PacketTrackingTable:
        """Create an empty table for the view."""
        table = PacketTrackingTable([],
                                    show_resend    = view.show_resend,
                                    show_nick      = view.show_nick,
                                    src_dst_header = view.src_dst_header,
                                    resend_handler = resend_handler)
        if view.show_resend:
            table.selected_resend_packet_ids_changed.connect(self._sync_resend_selected_button)
        self._tables.append(table)
        return table
