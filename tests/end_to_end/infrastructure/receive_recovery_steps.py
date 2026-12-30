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

from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator
from unittest.mock import patch

from src.common.statics import ReceiverLimits
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.message import DatagramIncomingMessage


@contextmanager
def receive_fault_conditions(fault: str, corrupt_message: Path) -> Iterator[None]:
    """Fault Relay's outgoing traffic or lower Receiver's fragment budget before forking."""
    if fault == 'message':
        serialize = DatagramIncomingMessage.to_rep_rxp_bytes

        def truncate_message(datagram: DatagramIncomingMessage) -> bytes:
            """Damage just the next real incoming message before Relay frames it."""
            wire = serialize(datagram)
            if corrupt_message.exists():
                corrupt_message.unlink()
                return wire[:-1]
            return wire

        with patch.object(DatagramIncomingMessage, 'to_rep_rxp_bytes', truncate_message):
            yield
        return

    to_fragments     = DatagramFileMulticast.to_fragments
    split_first_file = fault == 'cache'

    def file_fragments(datagram: DatagramFileMulticast) -> list[DatagramFileMulticastFragment]:
        """Split the real attachment into small fragments and apply the requested ordering."""
        nonlocal split_first_file
        if fault == 'cache' and not split_first_file:
            return to_fragments(datagram)
        split_first_file = False

        fragment_size = 32 if fault == 'paused' else 160
        fragments     = to_fragments(datagram, fragment_size)
        if fault == 'reordered':
            return fragments[1:] + fragments[:1]
        return fragments

    with patch.object(DatagramFileMulticast, 'to_fragments', file_fragments):
        if fault == 'cache':
            # Leave the byte budget intact so a third small fragment hits the count limit.
            limits = SimpleNamespace(FILE_FRAGMENT_CACHE_COUNT = 2,
                                     FILE_FRAGMENT_CACHE_BYTES = ReceiverLimits.FILE_FRAGMENT_CACHE_BYTES)
            with patch('src.backend.receiver.process_gateway_dispatcher_rx.ReceiverLimits', limits):
                yield
        else:
            yield
