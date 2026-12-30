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

import hashlib

from contextlib import ExitStack
from unittest.mock import patch

from src.backend.transmitter.commands.management import contact_backend, manage_profiles
from src.backend.transmitter.key_exchanges import hybrid_key_exchange, pre_shared_key
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.entities.serialized_command import SerializedCommand
from src.common.queues import TxQueue
from src.common.statics import RxCommand
from src.database.db_settings import Settings
from src.datagrams.datagram import Datagram
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey


RECEIVER_COMMANDS = {
    'pending-contact': (hybrid_key_exchange, RxCommand.ADD_PENDING_CONTACT),
    'hybrid-keys': (hybrid_key_exchange, RxCommand.KEY_EX_ECDHE),
    'psk-setup': (pre_shared_key, RxCommand.KEY_EX_PSK_TX),
    'psk-import': (pre_shared_key, RxCommand.KEY_EX_PSK_RX),
    'address-change': (contact_backend, RxCommand.CH_CONTACT_ACCOUNT),
    'migration': (manage_profiles, RxCommand.MIGRATE_CONTACT),
}


def drop_first_local_key(patches: ExitStack) -> list[bytes]:
    """Omit the first local key at the outbound queue and fingerprint its later deliveries."""
    deliveries: list[bytes] = []

    def queue_after_loss(queues: TxQueue, datagram: Datagram) -> None:
        """Record local-key ciphertext without interrupting other Relay datagrams."""
        if isinstance(datagram, DatagramReceiverLocalKey):
            deliveries.append(datagram.datagram_hash)
            if len(deliveries) == 1:
                return
        queue_relay_datagram(queues, datagram)

    patches.enter_context(patch('src.backend.transmitter.commands.security.local_key_setup.queue_relay_datagram',
                                new=queue_after_loss))
    return deliveries


def drop_first_receiver_command(patches: ExitStack, delivery: str) -> list[bytes]:
    """Omit one matching command while recording fingerprints of each attempted delivery."""
    module, header = RECEIVER_COMMANDS[delivery]
    queue_command  = module.queue_command

    deliveries: list[bytes] = []

    def queue_after_loss(settings : Settings,
                         queues   : TxQueue,
                         command  : SerializedCommand,
                         ) -> None:
        """Forward unrelated commands and all retries through the real outbound queue."""
        if command.raw_bytes.startswith(header.value):
            deliveries.append(hashlib.sha256(command.raw_bytes).digest())
            if len(deliveries) == 1:
                return
        queue_command(settings, queues, command)

    target = f'{module.__name__}.queue_command'
    patches.enter_context(patch(target, new=queue_after_loss))
    return deliveries
