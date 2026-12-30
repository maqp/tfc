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

import unittest

from datetime import datetime
from queue import Queue
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

from src.backend.transmitter.sender.sender_normal import process_packet_history_clear
from src.common.gateway.gateway import Gateway
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingSignal
from src.common.queues import TxQueue
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend

_checks = unittest.TestCase()


def _sender_queues() -> SimpleNamespace:
    return SimpleNamespace(command_packet=Queue(),
                           relay_packet=Queue(),
                           packet_tracking_events=Queue(),
                           packet_tracking_history_clear_requests=Queue())


def test_transmitter_clear_waits_for_receiver_and_relay_packets() -> None:
    """Local history is not cleared while either outbound clear packet remains."""
    queues = _sender_queues()
    gateway = SimpleNamespace(settings=SimpleNamespace(program_id='tx'))
    queues.packet_tracking_history_clear_requests.put(True)
    queues.command_packet.put(object())
    queues.relay_packet.put(object())

    with patch('src.backend.transmitter.sender.sender_normal.clear_packet_cache') as clear_history:
        process_packet_history_clear(cast(TxQueue, cast(object, queues)), cast(Gateway, cast(object, gateway)))
        clear_history.assert_not_called()

        queues.command_packet.get_nowait()
        process_packet_history_clear(cast(TxQueue, cast(object, queues)), cast(Gateway, cast(object, gateway)))
        clear_history.assert_not_called()

        queues.relay_packet.get_nowait()
        process_packet_history_clear(cast(TxQueue, cast(object, queues)), cast(Gateway, cast(object, gateway)))
        clear_history.assert_called_once_with('tx')

    _checks.assertIs(queues.packet_tracking_events.get_nowait(), PacketTrackingSignal.CLEAR_HISTORY)


def test_transmitter_clear_signal_discards_clear_action_rows() -> None:
    """Events for the two clear packets preceding the signal do not remain visible."""
    queues = SimpleNamespace(packet_tracking_events=Queue())
    queues.packet_tracking_events.put(PacketTrackingEvent(direction=PacketDirection.TX_TO_RELAY,
                                                           status=PacketStatus.SENT,
                                                           timestamp=datetime.now(),
                                                           packet_id=1))
    queues.packet_tracking_events.put(PacketTrackingSignal.CLEAR_HISTORY)

    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.queues = cast(TxQueue, cast(object, queues))
    backend._packet_tracking_history_cleared = False

    _checks.assertEqual(backend.drain_packet_tracking_events(), [])
    _checks.assertTrue(backend.take_packet_tracking_history_cleared())
    _checks.assertFalse(backend.take_packet_tracking_history_cleared())
