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

from datetime import datetime
from functools import partial
from typing import TYPE_CHECKING, cast, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget

from src.common.gateway.serial_receive import decode_and_validate_serial_copy, serial_packet_number
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent
from src.common.statics import DatagramHeader, FieldLength, ProgramID
from src.gui.common.packet_tracking.models import PacketTrackingRow
from src.gui.common.packet_tracking.page import PacketRangeResendPopover, PacketTrackingPage
from src.gui.common.packet_tracking.persistence import persist_packet_tracking_event
from src.gui.local_testing.data_diode_sim import DataDiodeBridge, DataDiodeSimulatorSettings
from tests.end_to_end.infrastructure.simulator_steps import edit_fault_settings, record_simulator_copy
from tests.end_to_end.settings.data_diode_steps import click_button, wait_for_diode


if TYPE_CHECKING:
    from src.backend.transmitter.sender.control import SenderControlBackend
    from tests.end_to_end.infrastructure.redundant_serial_steps import RedundantSerialJourney


LARGE_PACKET_ID = 2 ** 53 + 1

GAP_MESSAGE      = 'Message on the dropped packet'
FOLLOWUP_MESSAGE = 'Message after the dropped packet'


# noinspection PyProtectedMember
def packet_rows(page: PacketTrackingPage) -> list[PacketTrackingRow]:
    """Read the same grouped packet rows displayed by the live packet-log tables."""
    rows = []
    for table in page._tables:
        for index in range(table._model.rowCount()):
            row = table._model.row_at(index)
            if row is not None:
                rows.append(row)
    return rows


# noinspection PyProtectedMember
def open_packet_log(journey: 'RedundantSerialJourney') -> PacketTrackingPage:
    """Open Transmitter's packet log through its visible connection button."""
    shell = journey.window.transmitter
    QTest.mouseClick(shell._conversation_page._info_button, Qt.MouseButton.LeftButton)
    page: PacketTrackingPage = shell._packet_tracking_page
    if not page.isVisible() or not page.has_live_events():
        raise AssertionError('Packet log did not open with real packet history')
    return page


# noinspection PyProtectedMember
def open_resend_range(page: PacketTrackingPage) -> PacketRangeResendPopover:
    """Click Resend Range and require an empty form with disabled confirmation."""
    click_button(page, 'Resend Range')
    popover = page._resend_range_popover.popover
    if not isinstance(popover, PacketRangeResendPopover) or not popover.isVisible():
        raise AssertionError('Resend Range did not open its packet-number form')
    if popover.lowest_packet_number.text() or popover.highest_packet_number.text() or popover._ok_button.isEnabled():
        raise AssertionError('Resend Range did not begin with empty, unconfirmed bounds')
    return popover


def fill_packet_range(popover : PacketRangeResendPopover,
                       first   : str,
                       last    : str,
                       ) -> None:
    """Paste complete bounds into the visible fields so malformed input cannot become a valid typed prefix."""
    for field, value in ((popover.lowest_packet_number, first), (popover.highest_packet_number, last)):
        field.clear()
        QApplication.clipboard().setText(value)
        field.setFocus()
        QTest.keyClick(field, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)


# noinspection PyProtectedMember
def resend_range(page  : PacketTrackingPage,
                  first : int,
                  last  : int,
                  ) -> None:
    """Review the inclusive packet count and confirm a real range resend."""
    popover = open_resend_range(page)
    fill_packet_range(popover, str(first), str(last))
    if not popover._ok_button.isEnabled() or f'{first}–{last} (inclusive)' not in popover._range_error.text():
        raise AssertionError('The valid range did not show its exact inclusive bounds')
    QTest.mouseClick(popover._ok_button, Qt.MouseButton.LeftButton)
    if page._resend_range_popover.popover is not None:
        raise AssertionError('A confirmed range left its popover open')


# noinspection PyProtectedMember
def recover_missing_range(journey: 'RedundantSerialJourney') -> None:
    """Drop three consecutive real messages, read their grouped missing range, and resend it twice without duplicates."""
    window = journey.window
    panel = next(panel for panel in window._diode_panels if panel._key == 'source_to_relay')
    bridge: DataDiodeBridge = panel._bridge
    records: list[tuple[bytes, str, bytes, bool]] = []
    QTest.qWait(500)
    edit_fault_settings(panel, DataDiodeSimulatorSettings(packet_drop_rate=100.0), save=True)
    with patch.object(bridge, '_prepare_packet', side_effect=partial(record_simulator_copy, bridge._prepare_packet, records)):
        journey.queue_serial_messages('Lost range message')
        wait_for_diode('three dropped logical packets', lambda: len(records) >= 3)
        QTest.qWait(300)
    edit_fault_settings(panel, DataDiodeSimulatorSettings(), save=True)
    backend = window.relay.backend
    if backend is None:
        raise AssertionError('Range recovery requires the live Relay backend')
    numbers = []
    for packet, action, _wire, _manual in records:
        if action != 'Dropped':
            raise AssertionError('The real simulator did not drop the selected packets')
        decoded = decode_and_validate_serial_copy(backend.gateway, packet)
        number  = serial_packet_number(decoded) if decoded is not None else None
        if number is None:
            raise AssertionError('A dropped packet lost its real packet number')
        numbers.append(number)
    if len(numbers) != 3 or numbers != list(range(numbers[0], numbers[0] + 3)):
        raise AssertionError(f'Expected exactly three consecutive lost packets, got {numbers}')
    first, last = numbers[0], numbers[-1]
    journey.queue_message('Message after the missing range')
    relay_page = window.relay._packet_tracking_page
    wait_for_diode('one grouped missing range in the real Relay packet log',
                   lambda: any(row.packet_id == first and row.packet_id_end == last
                               and row.observations == 3 and row.status == 'MISSING'
                               for row in packet_rows(relay_page)))
    wait_for_diode('Relay marks the later Source packet as blocked by the missing range',
                   lambda: any(row.packet_id is not None and row.packet_id > last
                               and row.status == f'Blocked by {first}' for row in packet_rows(relay_page)))
    if any(row.content.startswith('Lost range message') for row in journey.plaintext_rows()):
        raise AssertionError('Dropped messages reached Receiver before the resend request')
    if any(row.content == 'Message after the missing range' for row in journey.plaintext_rows()):
        raise AssertionError('Relay forwarded the later message before the missing range was resent')
    page = open_packet_log(journey)
    resend_range(page, first, last)
    wait_for_diode('recovered messages reach the local Receiver',
                   lambda: sum(row.content.startswith('Lost range message') for row in journey.plaintext_rows()) == 3)
    wait_for_diode('recovered Relay packet errors clear',
                   lambda: not any(row.is_error and row.packet_id is not None and first <= row.packet_id <= last
                                   for row in packet_rows(relay_page)))
    resend_range(page, first, last)
    QTest.qWait(700)
    click_button(page, 'Close')


# noinspection PyProtectedMember
def deliver_past_a_chat_gap(journey: 'RedundantSerialJourney', *, drop_before_relay: bool) -> None:
    """Drop a chat frame on one data diode and require delivery past the recorded gap."""
    window = journey.window
    shell  = window.relay if drop_before_relay else window.receiver
    link   = 'source_to_relay' if drop_before_relay else 'relay_to_destination'
    relay  = window.relay.backend
    if shell.backend is None or relay is None:
        raise AssertionError('The program receiving the gapped stream must be running')

    gateway = shell.backend.gateway
    panel   = next(panel for panel in window._diode_panels if panel._key == link)

    bridge: DataDiodeBridge = panel._bridge
    prepare = bridge._prepare_packet

    resend_state = 'Disabled' if drop_before_relay else 'Enabled'
    wait_for_diode(f'Relay reports Resend tracking {resend_state}',
                   lambda: ('Resend tracking', resend_state) in relay.relay_setting_lines())

    dropped_number: O[int] = None

    def drop_one_chat_copy(wire_copy: bytes) -> tuple[str, bytes, bool]:
        """Pass background traffic and drop only the next numbered chat frame."""
        nonlocal dropped_number
        if dropped_number is None:
            decoded = decode_and_validate_serial_copy(gateway, wire_copy)
            if decoded is not None and decoded[FieldLength.ENCODED_INTEGER:].startswith(DatagramHeader.MESSAGE):
                dropped_number = serial_packet_number(decoded)
                if dropped_number is not None:
                    return 'Dropped', wire_copy, False
        return prepare(wire_copy)

    with patch.object(bridge, '_prepare_packet', side_effect=drop_one_chat_copy):
        journey.queue_message(GAP_MESSAGE)
        wait_for_diode(f'{link} drops the first message', lambda: dropped_number is not None)

    journey.queue_message(FOLLOWUP_MESSAGE)
    wait_for_diode(f'{link} gap appears in the packet log',
                   lambda: any(row.packet_id == dropped_number and row.is_error
                               for row in packet_rows(shell._packet_tracking_page)))
    wait_for_diode('the next message reaches Receiver without a resend',
                   lambda: any(row.content == FOLLOWUP_MESSAGE and row.is_from_user for row in journey.plaintext_rows()))
    if any(row.content == GAP_MESSAGE for row in journey.plaintext_rows()):
        raise AssertionError('The dropped message appeared in the local Receiver conversation')


# noinspection PyProtectedMember
def send_range_probe(journey: 'RedundantSerialJourney') -> int:
    """Send a real message and identify its new, resendable Source packet in the live log."""
    page   = journey.window.transmitter._packet_tracking_page
    before = {row.packet_id for row in packet_rows(page)}
    journey.queue_message('Packet range controls probe')
    wait_for_diode('new sent message in packet history',
                   lambda: any(row.packet_id not in before and row.packet_type == 'Message' and row.status == 'Sent'
                               for row in packet_rows(page)))
    row = next(row for row in packet_rows(page)
               if row.packet_id not in before and row.packet_type == 'Message' and row.status == 'Sent')
    if row.packet_id is None:
        raise AssertionError('A sent message has no resendable packet number')
    return row.packet_id


# noinspection PyProtectedMember
def reject_invalid_ranges(journey: 'RedundantSerialJourney') -> None:
    """Reject whole malformed edits and invalid bounds without queueing resends, then accept a corrected range."""
    number = send_range_probe(journey)
    shell  = journey.window.transmitter

    backend: O[SenderControlBackend] = shell.backend
    if backend is None:
        raise AssertionError('Range validation requires a live Transmitter backend')
    page = open_packet_log(journey)
    with patch.object(backend, 'resend_packet_range', wraps=backend.resend_packet_range) as resend:
        popover = open_resend_range(page)
        for first, last in (('0', '1'), ('9', '2'), ('1000000', '1000000'), ('1', '12345678'),
                            ('letters', '4'), ('-1', '4'), ('1e2', '4'), ('1.5', '4'), ('', '4')):
            fill_packet_range(popover, first, last)
            QTest.keyClick(popover.highest_packet_number, Qt.Key.Key_Return)
            if popover._ok_button.isEnabled() or not popover.isVisible() or resend.called:
                raise AssertionError(f'Invalid range {first!r}–{last!r} queued a resend or closed its error form')
        fill_packet_range(popover, str(number), str(number))
        click_button(popover, 'Cancel')
        if resend.called:
            raise AssertionError('Cancel queued the unapproved packet range')
        resend_range(page, number, number)
        resend.assert_called_once_with(number, number)
    click_button(page, 'Close')


def store_large_packet_history() -> None:
    """Seed display-only history through its production writer without changing ciphertext or packet counters."""
    persist_packet_tracking_event(ProgramID.TX,
                                  PacketTrackingEvent(PacketDirection.TX_TO_RELAY, PacketStatus.SENT,
                                                      datetime.now(), packet_id=LARGE_PACKET_ID))
    for number in range(LARGE_PACKET_ID, LARGE_PACKET_ID + 3):
        persist_packet_tracking_event(ProgramID.RX,
                                      PacketTrackingEvent(PacketDirection.RECEIVER_FROM_RELAY, PacketStatus.MISSED,
                                                          datetime.now(), packet_id=number))


# noinspection PyProtectedMember
def check_large_packet_history(journey: 'RedundantSerialJourney') -> None:
    """Read exact large packet IDs and grouped range labels from restored GUI tables after a full restart."""
    for shell, expected in ((journey.window.transmitter, str(LARGE_PACKET_ID)),
                            (journey.window.receiver, f'{LARGE_PACKET_ID}–{LARGE_PACKET_ID + 2}')):
        QTest.mouseClick(shell._conversation_page._info_button, Qt.MouseButton.LeftButton)
        page  = shell._packet_tracking_page
        found = False
        for table in page._tables:
            for index in range(table._model.rowCount()):
                row = table._model.row_at(index)
                if row is not None and row.packet_id == LARGE_PACKET_ID:
                    if table._model.data(table._model.index(index, 0), Qt.ItemDataRole.DisplayRole) != expected:
                        raise AssertionError('The restored packet ID or range label lost integer precision')
                    found = True
        if not found:
            raise AssertionError(f'Restored packet history lost {expected}')
        click_button(page, 'Close')


# noinspection PyProtectedMember
def check_resend_controls(journey : 'RedundantSerialJourney',
                           *,
                           masked  : bool,
                           ) -> None:
    """Check range, bulk, and per-row resend controls against actual masking state and backend calls."""
    shell = journey.window.transmitter

    backend: O[SenderControlBackend] = shell.backend
    if backend is None or bool(backend.settings.traffic_masking) != masked:
        raise AssertionError('The real Transmitter masking state does not match the requested check')
    page  = open_packet_log(journey)
    table = page._tables[0]

    # Live masking events can scroll the inspected packet out of view.
    table.deactivate_auto_scroll()
    for index in range(table._model.rowCount()):
        row = table._model.row_at(index)
        if row is not None and row.can_resend:
            break
    else:
        raise AssertionError('Packet log has no cached packet available for manual resend')
    table.scrollTo(table._model.index(index, 0))
    QTest.qWait(100)
    QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=table.visualRect(table._model.index(index, 0)).center())
    column = table._model.resend_column
    if column is None:
        raise AssertionError('Transmitter packet table has no per-packet resend column')
    cell = cast(O[QWidget], table.indexWidget(table._model.index(index, column)))
    if cell is None:
        raise AssertionError('The visible packet row has no resend control')
    buttons = cell.findChildren(QPushButton)
    if len(buttons) != 1 or page._resend_range_button is None or page._resend_selected_button is None:
        raise AssertionError('Packet log is missing one of its three resend actions')
    for button in (buttons[0], page._resend_range_button, page._resend_selected_button):
        if button.isEnabled() == masked:
            raise AssertionError('A packet resend control did not follow traffic masking')
    with patch.object(backend, 'resend_packet', wraps=backend.resend_packet) as single, \
         patch.object(backend, 'resend_packet_range', wraps=backend.resend_packet_range) as ranges:
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        QTest.mouseClick(page._resend_selected_button, Qt.MouseButton.LeftButton)
        QTest.mouseClick(page._resend_range_button, Qt.MouseButton.LeftButton)
        if masked:
            if single.called or ranges.called or page._resend_range_popover.popover is not None:
                raise AssertionError('A disabled packet resend action reached the backend during masking')
        else:
            if single.call_count != 2:
                raise AssertionError('Restored per-row and selected-row controls did not queue real resends')
            popover = page._resend_range_popover.popover
            if not isinstance(popover, PacketRangeResendPopover):
                raise AssertionError('Restored range resend did not open its normal form')
            row = table._model.row_at(index)
            if row is None or row.packet_id is None:
                raise AssertionError('Selected resend packet disappeared')
            fill_packet_range(popover, str(row.packet_id), str(row.packet_id))
            QTest.mouseClick(popover._ok_button, Qt.MouseButton.LeftButton)
            ranges.assert_called_once_with(row.packet_id, row.packet_id)
    click_button(page, 'Close')


def exercise_packet_range(journey: 'RedundantSerialJourney', scenario: str) -> None:
    """Run the requested packet-log user journey on the existing live application stack."""
    if scenario == 'recover':
        recover_missing_range(journey)
    elif scenario == 'source-gap':
        deliver_past_a_chat_gap(journey, drop_before_relay=True)
    elif scenario == 'receiver-gap':
        deliver_past_a_chat_gap(journey, drop_before_relay=False)
    elif scenario == 'invalid':
        reject_invalid_ranges(journey)
    elif scenario == 'store-large':
        store_large_packet_history()
    elif scenario == 'check-large':
        check_large_packet_history(journey)
    elif scenario == 'masked':
        check_resend_controls(journey, masked=True)
    elif scenario == 'unmasked':
        check_resend_controls(journey, masked=False)
    else:
        raise AssertionError('Unknown packet range scenario')
