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

from queue import Empty
from typing import TYPE_CHECKING

from src.backend.transmitter.queue_packet.cancel_packet import cancel_file, cancel_message, cancel_traffic_masking_batch, CancellationWindow
from src.backend.transmitter.queue_packet.queue_packet import queue_command, TM_CANCEL_BATCH_ID_LENGTH
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import raise_if_traffic_masking, SoftError
from src.common.packet_tracking import PacketTrackingEvent, PacketTrackingSignal
from src.common.statics import PayloadType, RxCommand
from src.datagrams.tx_rp.command.command_security import DatagramRelayCommandClearPacketHistory

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_settings import Settings


class SenderControlBackend:
    """Own sender replay, cancellation, and packet-history control."""
    settings : 'Settings'
    queues   : 'TxQueue'
    window   : CancellationWindow

    _packet_tracking_history_cleared : bool

    def cancel_traffic_masked_batch(self,
                                    batch_id_hex : str,
                                    payload_type : PayloadType,
                                    ) -> tuple[bool, str]:
        """Cancel a traffic-masked batch identified by its trusted GUI token."""
        if not self.settings.traffic_masking:
            return False, 'Traffic masking is not enabled.'

        try:
            batch_id = bytes.fromhex(batch_id_hex)
        except ValueError:
            return False, 'Invalid traffic-masking cancellation ID.'

        if len(batch_id) != TM_CANCEL_BATCH_ID_LENGTH:
            return False, 'Invalid traffic-masking cancellation ID.'
        return cancel_traffic_masking_batch(payload_type, self.queues, batch_id)

    def drain_traffic_masking_batch_acks(self) -> list[str]:
        """Return batch IDs that have crossed the sender cancellation boundary."""
        batch_ids : list[str]  = []
        seen      : set[bytes] = set()
        while True:
            try:
                batch_id = self.queues.tm_no_longer_cancelable.get_nowait()
            except Empty:
                break

            if batch_id in seen:
                continue
            seen.add(batch_id)
            batch_ids.append(batch_id.hex())

        return batch_ids

    def drain_packet_tracking_events(self) -> list[PacketTrackingEvent]:
        """Return packet-tracking events emitted by Transmitter workers."""
        events: list[PacketTrackingEvent] = []
        while True:
            try:
                item = self.queues.packet_tracking_events.get_nowait()
            except Empty:
                return events

            if item is PacketTrackingSignal.CLEAR_HISTORY:
                events.clear()
                self._packet_tracking_history_cleared = True
            elif isinstance(item, PacketTrackingEvent):
                events.append(item)

    def take_packet_tracking_history_cleared(self) -> bool:
        """Return and reset the completed local history-clear signal."""
        cleared = self._packet_tracking_history_cleared
        self._packet_tracking_history_cleared = False
        return cleared

    def resend_packet(self, packet_id: int) -> str:
        """Queue one cached-packet resend request for the sender process."""
        raise_if_traffic_masking(self.settings)
        if packet_id <= 0:
            raise ValueError('Packet ID must be positive.')

        self.queues.resend_packet_numbers.put([packet_id])
        return f'Queued packet {packet_id} for resend.'

    def resend_packet_range(self,
                            lowest_packet_id  : int,
                            highest_packet_id : int,
                            ) -> str:
        """Queue an inclusive range of cached Source-to-Relay packets for resend."""
        raise_if_traffic_masking(self.settings)
        if not 1 <= lowest_packet_id <= highest_packet_id < 2 ** 64:
            raise ValueError('Enter positive packet numbers with the lowest number first.')

        # A range stays compact across IPC and is consumed incrementally by the sender.
        self.queues.resend_packet_numbers.put(range(lowest_packet_id, highest_packet_id + 1))
        return f'Queued packets {lowest_packet_id}\u2013{highest_packet_id} for resend.'

    def clear_packet_histories(self) -> None:
        """Order Receiver and Relay clears before local history removal."""
        raise_if_traffic_masking(self.settings)
        self.drain_packet_tracking_events()
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.CLEAR_PACKET_HISTORY))
        queue_relay_datagram(self.queues, DatagramRelayCommandClearPacketHistory())
        self.queues.packet_tracking_history_clear_requests.put(True)

    def cancel_file_transfer(self) -> str:
        """Cancel queued traffic-masked file packets for the selected window."""
        try:
            cancel_file(self.settings, self.queues, self.window)
        except SoftError as error:
            return error.message
        return 'No files to cancel.'

    def cancel_message_transfer(self) -> str:
        """Cancel queued message packets for the selected window."""
        try:
            cancel_message(self.settings, self.queues, self.window)
        except SoftError as error:
            return error.message
        return 'No messages to cancel.'
