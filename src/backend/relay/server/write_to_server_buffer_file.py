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
import shutil

from typing import Optional as O, TYPE_CHECKING, TypeAlias

from src.backend.relay.gui_events import queue_relay_gui_log
from src.backend.relay.server.pending_delivery import lock_contact_buffer
from src.common.exceptions import ValidationError
from src.common.statics import BufferFileDir, BufferFileName, MLKEMKeyMaterialType
from src.common.utils.io import ensure_private_dir, get_working_dir, store_unique
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rp.group_management.group_msg import DatagramGroupMessage
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue
    from src.datagrams.datagram import DatagramShared
    from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
    from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
    from src.datagrams.tx_rx.message import DatagramOutgoingMessage

    ServerBufferDatagram: TypeAlias = (DatagramHybridPublicKey | DatagramRelayContactCard
                                      | DatagramGroupMessage | DatagramMigrationRequest | DatagramMigrationResponse
                                      | DatagramOutgoingMessage | DatagramFileMulticast)


def write_to_server_buffer_file(datagram        : 'ServerBufferDatagram',
                                pub_key_contact : 'OnionPublicKeyContact',
                                buffer_key      : 'BufferKey',
                                queues          : 'O[RelayQueue]' = None
                                ) -> None:
    """Write an outgoing packet to server's buffer directory.

    Caching the ciphertexts on disk massively reduces packet drops if
    user closers TFC while there is still packets to be delivered to
    contacts.
    """
    profile_pub_key = datagram.profile_pub_key
    if profile_pub_key is None:
        raise ValidationError('Server buffer requires profile ownership.')

    file_name = (BufferFileName.RELAY_BUF_OUTGOING_FILE if isinstance(datagram, DatagramFileMulticast) else BufferFileName.RELAY_BUF_OUTGOING_MESSAGE)
    file_dir  = (BufferFileDir.RELAY_BUF_OUTGOING_FILES if isinstance(datagram, DatagramFileMulticast) else BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES)

    sub_dir    = pub_key_contact.derive_relay_buffer_sub_dir(buffer_key, profile_pub_key)
    buffer_dir = os.path.join(get_working_dir(), file_dir, sub_dir)

    if isinstance(datagram, DatagramFileMulticast):
        file_datagram = DatagramFileMulticast(datagram.file_ct, pub_key_contact=pub_key_contact, timestamp=datagram.ts)
        packet        = file_datagram.to_server_b85()
    else:
        packet = datagram.to_server_b85()

    ciphertext = buffer_key.encrypt_and_sign(packet)
    ensure_private_dir(buffer_dir)
    with lock_contact_buffer(buffer_dir):
        # A poll may list the contact's buffer while Relay queues an outgoing packet.
        store_unique(file_dir=buffer_dir, file_name=file_name, file_data=ciphertext, atomic=True)
        if isinstance(datagram, DatagramMigrationResponse):
            _sync_migration_buffer_directories(buffer_dir)

    datagram_type = relay_log_datagram_type(datagram)
    message       = f"{datagram_type:<19} {'to':<4} contact {pub_key_contact.short_address}"
    if isinstance(datagram, DatagramGroupMessage):
        message = f'Group management message to {pub_key_contact.short_address}'
    if queues is not None:
        queue_relay_gui_log(queues, message, datagram.ts)


def _sync_migration_buffer_directories(buffer_dir: str) -> None:
    """Keep the published response reachable after restarting Relay."""
    for directory in (buffer_dir, os.path.dirname(buffer_dir), get_working_dir()):
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def remove_contact_server_buffer_files(pub_key_contact : 'OnionPublicKeyContact',
                                       buffer_key      : 'BufferKey',
                                       profile_pub_key : 'OnionPublicKeyProfile',
                                       ) -> None:
    """Remove all queued outgoing Relay buffer files for a contact."""
    sub_dir = pub_key_contact.derive_relay_buffer_sub_dir(buffer_key, profile_pub_key)

    for file_dir in (BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES,
                     BufferFileDir.RELAY_BUF_OUTGOING_FILES):
        buffer_dir = os.path.join(get_working_dir(), file_dir, sub_dir)
        shutil.rmtree(buffer_dir, ignore_errors=True)


def relay_log_datagram_type(datagram: 'DatagramShared') -> str:
    """Return a user-facing Relay log name for an outgoing datagram."""
    if isinstance(datagram, DatagramHybridPublicKey):
        material_type = MLKEMKeyMaterialType(datagram.ml_kem_key_material[:1])
        if material_type == MLKEMKeyMaterialType.PUBLIC_KEY:
            return 'Request public key'

        return 'Response public key'

    return str(datagram.DATAGRAM_TYPE_HR)
